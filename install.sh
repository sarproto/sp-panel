#!/usr/bin/env bash
set -euo pipefail

repository=https://github.com/sarproto/sp-panel
panel=/opt/sp
endpoint=/opt/sp/sp_endpoint
units=/etc/systemd/system
sudoers=/etc/sudoers.d/sp
launcher=/usr/local/bin/sp
managed_units=(sp.service sp-endpoint.service sp-router.service)
support_units=(sp-acme.service sp-acme.timer sp-metrics.service sp-metrics.timer sp-backups.service sp-backups.timer sp-update.service)
endpoint_tag=v1.3.1
client_tag=v1.3.0
xray_tag=v26.11.9
# Releases are named by publication date: YY.MM.DD.
version_re='[0-9]{2}\.[0-9]{2}\.[0-9]{2}'

release_info() {
    local version
    version=$(cat "$1/VERSION")
    [[ $version =~ ^$version_re$ ]]
    cat <<EOF
{"format":1,"version":"$version","components":{"endpoint":"$endpoint_tag","client":"$client_tag","xray":"$xray_tag"},"systems":["debian","ubuntu"],"architectures":["x86_64","aarch64"],"minimum_python":[3,9]}
EOF
}

start_queued_update() {
    local version installed
    version=$(runuser -u sp -- /usr/bin/python3 -I -c '
import os, stat, sys

with os.fdopen(os.open("/var/lib/sp/update-request", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as request:
    if not stat.S_ISREG(os.fstat(request.fileno()).st_mode):
        sys.exit("Skip an invalid update request file.")
    version = request.read(65)
    if len(version) > 64:
        sys.exit("Skip an oversized update request.")
    sys.stdout.write(version.decode("ascii"))
')
    if [[ ! $version =~ ^$version_re$ ]]; then
        echo "Invalid update request version." >&2
        return 1
    fi
    installed=$(cat "$panel/VERSION")
    if ! dpkg --compare-versions "$version" gt "$installed"; then
        echo "The requested release is already installed or older." >&2
        return 1
    fi
    main update --version "$version" --newer-only
}

check_public_domain() {
    local domain=$1 label='[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?'
    if [[ ${#domain} -gt 253 || ! $domain =~ ^$label(\.$label)+$ ]] ||
        ! getent ahosts "$domain" >/dev/null; then
        echo "Set a DNS record for the panel and pass its hostname with --domain." >&2
        return 1
    fi
    if [[ -e /etc/caddy/Caddyfile ]] || systemctl is-active --quiet caddy.service; then
        echo "Existing Caddy installation detected. Use --external-proxy with your own configuration." >&2
        return 1
    fi
    if command -v ss >/dev/null && [[ -n $(ss -H -ltn 'sport = :80 or sport = :443') ]]; then
        echo "TCP ports 80 and 443 must be free for Caddy." >&2
        return 1
    fi
}

check_panel_port() {
    local port=$1
    if [[ -n $(ss -H -ltn "sport = :$port") ]]; then
        echo "TCP port $port is already in use. Choose another port with --port." >&2
        return 1
    fi
}

public_ip() {
    local ip=''
    ip=$(curl -4 -fsS --max-time 4 https://api.ipify.org 2>/dev/null) || true
    [[ -n $ip ]] || ip=$(hostname -I 2>/dev/null | awk '{print $1}')
    [[ -n $ip ]] || ip=$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{print $7; exit}')
    printf '%s' "${ip:-SERVER-IP}"
}

start_panel_https() {
    local domain=$1 port=$2 panel_path=${3:-/sp}
    cat >/etc/caddy/Caddyfile <<EOF
$domain {
    encode zstd gzip
    header Strict-Transport-Security "max-age=31536000; includeSubDomains"
    reverse_proxy 127.0.0.1:$port
}

http:// {
    handle /.well-known/acme-challenge/* {
        reverse_proxy 127.0.0.1:$port
    }
    handle {
        respond 404
    }
}
EOF
    caddy validate --config /etc/caddy/Caddyfile --adapter caddyfile
    systemctl enable caddy.service
    systemctl restart caddy.service
    systemctl enable --now sp-acme.timer
    if ! curl -fsS --retry 12 --retry-all-errors --retry-delay 5 --max-time 5 \
        --resolve "$domain:443:127.0.0.1" "https://$domain${panel_path}/login" -o /dev/null; then
        echo "Panel is installed, but HTTPS verification failed. Check DNS, ports 80/443, and journalctl -u caddy." >&2
        return 1
    fi
    local status
    status=$(curl -fsS --max-time 5 --resolve "$domain:443:127.0.0.1" -o /dev/null \
        -w '%{http_code}' "https://$domain${panel_path}/")
    if [[ $status != 302 ]]; then
        echo "HTTPS panel did not redirect the unauthenticated request to sign-in." >&2
        return 1
    fi
}

fetch_release() (
    local version=$1 work base digest filename extra
    shift
    if [[ $version == latest ]]; then
        base="$repository/releases/latest/download"
    elif [[ $version =~ ^$version_re$ ]]; then
        base="$repository/releases/download/$version"
    else
        echo "Expected latest or a release date such as 26.11.26." >&2
        exit 2
    fi
    work=$(mktemp -d)
    trap 'rm -rf -- "$work"' EXIT
    curl -fLSs --retry 3 --retry-all-errors --connect-timeout 20 "$base/sp.tar.xz" -o "$work/sp.tar.xz"
    curl -fLSs --retry 3 --retry-all-errors --connect-timeout 20 "$base/sp.tar.xz.sha256" -o "$work/sp.tar.xz.sha256"
    read -r digest filename extra < "$work/sp.tar.xz.sha256"
    filename=${filename#\*}
    if [[ ! $digest =~ ^[a-f0-9]{64}$ || $filename != sp.tar.xz || -n $extra ]]; then
        echo "Invalid release checksum." >&2
        exit 1
    fi
    printf '%s *%s\n' "$digest" "$work/sp.tar.xz" | sha256sum --check --status
    mkdir "$work/source"
    tar -xJf "$work/sp.tar.xz" -C "$work/source"
    if [[ $version != latest && "$(cat "$work/source/VERSION")" != "$version" ]]; then
        echo "Release asset version mismatch." >&2
        exit 1
    fi
    bash "$work/source/install.sh" --source "$work/source" "$@"
)

download() {
    local url=$1 digest=$2 target=$3
    curl -fLSs --retry 3 --retry-all-errors --connect-timeout 20 "$url" -o "$target"
    printf '%s  %s\n' "$digest" "$target" | sha256sum --check --status
}

seed_geofile() {
    # shellcheck disable=SC2016
    runuser -u sp -- bash -c '
        set -e
        umask 077
        target=$1
        if [[ -e $target || -L $target ]]; then exit 0; fi
        temporary=$(mktemp -- "$(dirname -- "$target")/.seed.XXXXXX")
        trap '\''rm -f -- "$temporary"'\'' EXIT
        cat > "$temporary"
        if ! ln -T -- "$temporary" "$target"; then
            [[ -e $target || -L $target ]]
        fi
    ' bash "$1" < "$2"
}

wait_service() {
    local unit=$1 state stable=0
    for _ in {1..60}; do
        state=$(systemctl is-active "$unit" 2>/dev/null || true)
        case "$state" in
            active)
                stable=$((stable + 1))
                if (( stable >= 2 )); then return 0; fi
                ;;
            failed)
                return 1
                ;;
            *)
                stable=0
                ;;
        esac
        sleep 0.5
    done
    return 1
}

restore_install() {
    local backup=$1 unit file failed=0
    shift
    systemctl stop "${managed_units[@]}" || failed=1
    mv -- "$panel" "$backup/rejected-panel" || failed=1
    cp -a -- "$backup/panel" "$panel" || failed=1
    for file in "$endpoint" "$sudoers" "${support_units[@]/#/$units/}" "${managed_units[@]/#/$units/}"; do
        if [[ -e $backup/$file ]]; then
            cp -a -- "$backup/$file" "$file" || failed=1
        else
            if [[ -e $file && $file == "$units/sp-"*.timer ]]; then
                systemctl disable --now "${file##*/}" || failed=1
            fi
            rm -f -- "$file" || failed=1
        fi
    done
    systemctl daemon-reload || failed=1
    for unit in "$@"; do
        if ! systemctl start "$unit" || ! wait_service "$unit"; then failed=1; fi
    done
    return "$failed"
}

backup_before_update() (
    local source_dir=$1 state=$2 version=$3 snapshot_tool
    snapshot_tool=$(mktemp -d "$panel/.snapshot-tool.XXXXXX")
    trap 'rm -rf -- "$snapshot_tool"' EXIT
    chmod 0755 "$snapshot_tool"
    install -m 0644 "$source_dir/"{auth,backend,backups,certificates,routing}.py "$snapshot_tool/"
    cd "$snapshot_tool"
    runuser -u sp -- env SP_STATE="$state" "$panel/venv/bin/python" -c '
import sys
import backend
import backups

with backend.configuration_change():
    archive = backups.create(backups.COMPONENTS, sys.argv[1], reason="pre-update")
print("Configuration backup: " + archive)
' "$version"
)

finish_update() {
    local status=$1 backup=$2 recovery
    shift 2
    if (( status )); then
        echo "Update failed. Restoring previous installation." >&2
        for unit in "$@"; do
            echo "--- systemctl status $unit ---" >&2
            systemctl status --no-pager --lines=3 "$unit" >&2 || true
            journalctl -u "$unit" -n 8 --no-pager >&2 || true
        done
        if ! restore_install "$backup" "$@"; then
            recovery=$(mktemp -d /var/tmp/sp-recovery.XXXXXX)
            cp -a -- "$backup"/. "$recovery"
            echo "Automatic recovery failed. Backup: $recovery" >&2
        fi
    fi
    return "$status"
}

main() {
    local source_dir='' version=latest newer_only=0 updating=0 target current=unknown
    local domain='' access='' adding_https=0 panel_port=8080 port_set=0
    local -a packages=(ca-certificates curl iproute2 openssl python3 python3-venv sudo unzip util-linux xz-utils)
    local architecture xray_arch endpoint_sha client_sha xray_sha
    local config=/etc/sp state=/var/lib/sp
    local -a forwarded=() active=()
    local unit file directory credentials bind port recovery
    if [[ $# == 1 && $1 == --release-info ]]; then
        release_info "$(dirname "$(realpath "${BASH_SOURCE[0]}")")"
        return
    fi
    if [[ $# == 1 && $1 == --queued-update ]]; then
        if [[ $EUID != 0 ]]; then echo "Run as root." >&2; return 1; fi
        start_queued_update
        return
    fi
    if [[ ${1:-} == version || ( $# == 1 && ${1:-} == --version ) ]]; then
        if [[ -r $panel/VERSION ]]; then cat "$panel/VERSION"; else echo "sp version unavailable." >&2; return 1; fi
        return
    fi
    if [[ ${1:-} == info || ( $# == 1 && ${1:-} == --info ) ]]; then
        if [[ ! -r $panel/VERSION ]]; then echo "sp is not installed." >&2; return 1; fi
        local panel_path caddy_host scheme=http
        bind=$(sed -n 's/^SP_BIND=//p' /etc/default/sp 2>/dev/null | tail -n 1) || true
        port=$(sed -n 's/^SP_PORT=//p' /etc/default/sp 2>/dev/null | tail -n 1) || true
        panel_path=$(python3 -c 'import json, sys; print(json.load(open(sys.argv[1])).get("path", "/sp"))' "$state/panel.json" 2>/dev/null || echo "/sp")
        caddy_host=$(awk 'NR==1 && $2 == "{" && $1 !~ /^http:/ {print $1}' /etc/caddy/Caddyfile 2>/dev/null || true)
        bind=${bind:-0.0.0.0}
        port=${port:-8080}
        echo "sp $(cat "$panel/VERSION")"
        if [[ -n $caddy_host ]]; then
            echo "Panel: https://${caddy_host}${panel_path}/"
        elif [[ $bind == 127.0.0.1 || $bind == ::1 ]]; then
            if [[ -f /etc/systemd/system/sp.service.d/10-https.conf ]]; then scheme=https; fi
            echo "Panel: ${scheme}://127.0.0.1:$port${panel_path}/"
            echo "SSH tunnel: ssh -L $port:127.0.0.1:$port USER@SERVER"
        elif [[ $bind == 0.0.0.0 || $bind == :: ]]; then
            echo "Panel: http://$(public_ip):$port${panel_path}/"
            echo "Open TCP $port in the cloud/host firewall if it is unreachable."
        else
            echo "Panel: http://$bind:$port${panel_path}/"
        fi
        if [[ -r /root/sp-signin.txt ]]; then
            echo "Credentials: sudo cat /root/sp-signin.txt"
        fi
        return
    fi
    if [[ ${1:-} == recover ]]; then
        if [[ $EUID != 0 ]]; then echo "Run as root." >&2; return 1; fi
        recovery=''
        if [[ -n ${2:-} ]]; then
            recovery=$2
        else
            recovery=$(ls -dt /var/tmp/sp-recovery.* 2>/dev/null | head -n 1) || true
        fi
        if [[ -z $recovery || ! -d $recovery/panel ]]; then
            echo "No recovery backup found. Pass the directory printed in the update log." >&2
            return 1
        fi
        systemctl stop sp.service sp-router.service sp-endpoint.service 2>/dev/null || true
        rm -rf -- "$panel.rejected"
        mv -- "$panel" "$panel.rejected" 2>/dev/null || true
        cp -a -- "$recovery/panel" "$panel"
        if [[ -d $recovery/etc/systemd/system ]]; then
            cp -a -- "$recovery/etc/systemd/system/." /etc/systemd/system/
        fi
        if [[ -f $recovery/etc/sudoers.d/sp ]]; then
            install -m 0440 -- "$recovery/etc/sudoers.d/sp" /etc/sudoers.d/sp
        fi
        if [[ -f $recovery/opt/sp/sp_endpoint ]]; then
            install -m 0755 -- "$recovery/opt/sp/sp_endpoint" "$endpoint"
        fi
        systemctl daemon-reload
        local recovered_ok=1
        if ! systemctl start sp.service || ! wait_service sp.service; then
            recovered_ok=0
        fi
        if [[ -f "$config/vpn.toml" && -f "$config/hosts.toml" ]] && systemctl is-enabled --quiet sp-endpoint.service 2>/dev/null; then
            systemctl start sp-endpoint.service && wait_service sp-endpoint.service || echo "Warning: sp-endpoint.service did not restart." >&2
        fi
        if systemctl is-enabled --quiet sp-router.service 2>/dev/null; then
            systemctl start sp-router.service && wait_service sp-router.service || echo "Warning: sp-router.service did not restart." >&2
        fi
        if (( recovered_ok )); then
            echo "Recovered sp $(cat "$panel/VERSION" 2>/dev/null || true). Open it with: sudo sp info"
        else
            echo "Files restored, but the panel did not start. Check: journalctl -u sp.service" >&2
            return 1
        fi
        return
    fi
    if [[ ${1:-} == update ]]; then shift; fi
    while (( $# )); do
        case "$1" in
            --source) source_dir=$(realpath "${2:?Missing source directory}"); shift ;;
            --version) version=${2:?Missing release version}; shift ;;
            --domain) domain=${2:?Missing panel domain}; forwarded+=(--domain "$domain"); shift ;;
            --port) panel_port=${2:?Missing panel port}; port_set=1; forwarded+=(--port "$panel_port"); shift ;;
            --local) access=local; forwarded+=(--local) ;;
            --external-proxy) access=external; forwarded+=(--external-proxy) ;;
            --newer-only) newer_only=1; forwarded+=(--newer-only) ;;
            *) echo "Usage: sp [info|version|update|recover [DIR]] [--version YY.MM.DD | --source DIR] [--domain HOST | --local | --external-proxy] [--port PORT]" >&2; return 2 ;;
        esac
        shift
    done
    if [[ $EUID != 0 || ! -d /run/systemd/system ]] || ! command -v apt-get >/dev/null; then
        echo "Run as root on Debian or Ubuntu with systemd." >&2
        return 1
    fi
    umask 022
    if [[ -z $source_dir ]]; then
        fetch_release "$version" "${forwarded[@]}"
        return
    fi
    if [[ $version != latest ]]; then echo "Choose --version or --source." >&2; return 2; fi
    exec 9>/run/lock/sp-install.lock
    flock -n 9 || { echo "Another sp installation is in progress." >&2; return 1; }
    target=$(cat "$source_dir/VERSION")
    [[ $target =~ ^$version_re$ ]] || {
        echo "Invalid VERSION file." >&2; return 1;
    }
    echo "Installing sp $target (web panel and Sp tools)."
    if [[ -f $state/panel.json && -f $panel/app.py && -x $panel/venv/bin/python ]]; then
        updating=1
        if [[ -f $panel/VERSION ]]; then
            current=$(cat "$panel/VERSION")
            if dpkg --compare-versions "$target" lt "$current"; then
                echo "Release $target is older than the installed $current." >&2
                return 1
            fi
            if (( newer_only )) && ! dpkg --compare-versions "$target" gt "$current"; then
                echo "The requested release is already installed or older." >&2
                return 1
            fi
        fi
    fi
    if (( newer_only && ! updating )); then
        echo "An existing sp installation is required." >&2
        return 1
    fi
    if [[ ! $panel_port =~ ^[1-9][0-9]{0,4}$ ]] || (( 10#$panel_port < 1024 || 10#$panel_port > 65535 )); then
        echo "Choose an internal panel port from 1024 to 65535." >&2
        return 2
    fi
    if (( updating && port_set )); then
        echo "Updates keep the existing panel port. Change SP_PORT in /etc/default/sp and the proxy configuration instead." >&2
        return 2
    fi
    if [[ -n $domain && -n $access ]]; then
        echo "Choose one panel access mode." >&2; return 2
    fi
    if (( updating )) && [[ -n $domain || -n $access ]]; then
        echo "Updates preserve the existing access mode. Omit access options when updating." >&2; return 2
    fi
    if (( ! updating )) && [[ -z $access && -z $domain ]]; then
        # No domain: serve the panel on the server address over HTTP, with no prompts.
        access=ip
    fi
    if [[ -n $domain ]]; then
        check_public_domain "$domain"
        packages+=(caddy certbot)
        adding_https=1
    elif [[ $access == external ]]; then
        adding_https=1
    elif (( ! updating )) && [[ $access == ip ]]; then
        echo "No domain given: installing the panel on port $panel_port over HTTP."
    fi
    if [[ ( -e $launcher || -L $launcher ) && $(readlink "$launcher") != "$panel/install.sh" ]]; then
        echo "An unmanaged $launcher already exists." >&2
        return 1
    fi
    for unit in sp.service sp-endpoint.service; do
        if systemctl cat "$unit" >/dev/null 2>&1 \
            && ! grep -Fxq '# Managed by sp' "$units/$unit" 2>/dev/null; then
            echo "An existing unmanaged $unit was found. See the migration notes." >&2
            return 1
        fi
    done
    if (( ! updating )) && [[ ! -f "$config/vpn.toml" || ! -f "$config/hosts.toml" ]]; then
        echo "You will configure Sp in the web panel after signing in."
    fi
    architecture=$(uname -m)
    case "$architecture" in
        x86_64)
            xray_arch=64
            endpoint_sha=29fd330eafab37eb8ab668dcbd57aa8f99b46e26b268e5dc9b416a483fadca97
            client_sha=99e764bb2c080f7a60c441b51ad75fa7ec00e6c8a80afe36030af37201ba32f7
            xray_sha=b651f7e1d9966ee2c1b1ee1bf8b52c72771824d3065dce96bbc8bcc19ed95f82 ;;
        aarch64)
            xray_arch=arm64-v8a
            endpoint_sha=b82795893d50ea1ffe92fe5712d14282a024e87ee968cca25afdc4cb0aae6238
            client_sha=837ec64520d546cdf8e7a327614589f64dc6c4f30e408e3788de7bfaef05b52b
            xray_sha=64ed6858982a7f5eb85d88b811089063bd4f17561f4c8f44e0f1dc8e6f6430be ;;
        *) echo "Unsupported architecture: $architecture" >&2; return 1 ;;
    esac
    if (( ! updating )); then
        apt-get update
        DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends "${packages[@]}"
    fi
    if ! python3 -c 'import sys; sys.exit(sys.version_info < (3, 9))'; then
        echo "Python 3.9 or newer is required." >&2
        return 1
    fi
    if (( ! updating )) && ! check_panel_port "$panel_port"; then
        return 1
    fi
    local work
    work=$(mktemp -d)
    # Capture the path now because work is local to main.
    # shellcheck disable=SC2064
    trap "rm -rf -- $(printf '%q' "$work")" EXIT
    mkdir "$work/endpoint" "$work/client" "$work/xray"
    download "https://github.com/TrustTunnel/TrustTunnel/releases/download/$endpoint_tag/trusttunnel-$endpoint_tag-linux-$architecture.tar.gz" \
        "$endpoint_sha" "$work/endpoint.tar.gz"
    download "https://github.com/TrustTunnel/TrustTunnelClient/releases/download/$client_tag/trusttunnel_client-$client_tag-linux-$architecture.tar.gz" \
        "$client_sha" "$work/client.tar.gz"
    download "https://github.com/XTLS/Xray-core/releases/download/$xray_tag/Xray-linux-$xray_arch.zip" \
        "$xray_sha" "$work/xray.zip"
    tar -xzf "$work/endpoint.tar.gz" -C "$work/endpoint"
    tar -xzf "$work/client.tar.gz" -C "$work/client"
    unzip -q "$work/xray.zip" -d "$work/xray"
    test -f "$source_dir/app.py"
    if (( updating )); then backup_before_update "$source_dir" "$state" "$current"; fi
    (
    if (( updating )); then
        local backup="$work/backup"
        mkdir "$backup"
        cp -a -- "$panel" "$backup/panel"
        for file in "$endpoint" "$sudoers" "${support_units[@]/#/$units/}" "${managed_units[@]/#/$units/}"; do
            if [[ -e $file ]]; then
                (cd / && cp -a --parents -- "${file#/}" "$backup")
            fi
        done
        for unit in sp-router.service sp.service sp-endpoint.service; do
            if systemctl is-active --quiet "$unit"; then active+=("$unit"); fi
        done
        trap 'finish_update "$?" "$backup" "${active[@]}"' EXIT
        trap 'exit 130' INT
        trap 'exit 143' TERM
    fi
    id sp >/dev/null 2>&1 || useradd --system --user-group --home-dir "$state" --shell /usr/sbin/nologin sp
    for directory in "$state" "$config"; do
        if [[ -L $directory ]]; then
            echo "Expected a regular directory at $directory." >&2
            exit 1
        fi
        if [[ ! -d $directory ]]; then install -d -m 0750 -o sp -g sp "$directory"; fi
    done
    runuser -u sp -- mkdir -m 0750 -p -- "$state/geo"
    install -d -m 0755 "$panel" "$panel/xray" "$panel/templates" "$panel/static"
    install -m 0755 "$(find "$work/endpoint" -type f -name trusttunnel_endpoint -print -quit)" "$endpoint"
    install -m 0755 "$(find "$work/client" -type f -name trusttunnel_client -print -quit)" "$panel/sp_client"
    install -m 0755 "$work/xray/xray" "$panel/xray/xray"
    for file in geoip.dat geosite.dat; do
        seed_geofile "$state/geo/$file" "$work/xray/$file"
    done
    install -m 0644 "$source_dir/"*.py "$source_dir/"{requirements.txt,VERSION} "$panel/"
    install -m 0755 "$source_dir/install.sh" "$panel/install.sh"
    release_info "$source_dir" >"$panel/release-info.json"
    install -m 0644 "$source_dir"/templates/*.html "$panel/templates/"
    install -m 0644 "$source_dir"/static/* "$panel/static/"
    python3 -m venv "$panel/venv"
    "$panel/venv/bin/python" -m pip install --disable-pip-version-check --no-compile -r "$panel/requirements.txt"
    chmod -R a+rX "$panel/venv"
    install -m 0644 "$source_dir"/systemd/*.service "$units/"
    install -m 0644 "$source_dir"/systemd/*.timer "$units/"
    install -m 0440 "$source_dir/systemd/sp.sudoers" /etc/sudoers.d/sp
    visudo -cf /etc/sudoers.d/sp
    if (( adding_https )); then
        install -d -m 0755 "$units/sp.service.d"
        printf '[Service]\nEnvironment=SP_REQUIRE_HTTPS=1\n' >"$units/sp.service.d/10-https.conf"
        if [[ -n $domain ]]; then
            printf 'Environment=SP_ACME=1\n' >>"$units/sp.service.d/10-https.conf"
        fi
    fi
    systemctl daemon-reload

    if (( ! updating )); then
        bind_address=0.0.0.0
        [[ $access == ip ]] || bind_address=127.0.0.1
        touch /etc/default/sp
        awk -v port="$panel_port" -v bind="$bind_address" \
            '!/^SP_PORT=/ && !/^SP_BIND=/{print} END{print "SP_PORT=" port; print "SP_BIND=" bind}' \
            /etc/default/sp >"$work/sp.default"
        install -m 0644 "$work/sp.default" /etc/default/sp
        credentials=$(runuser -u sp -- env SP_STATE="$state" "$panel/venv/bin/python" "$panel/app.py" --init)
        panel_url=''
        if [[ -n $domain ]]; then
            panel_url="https://$domain/sp/"
        elif [[ $access == ip ]]; then
            panel_url="http://$(public_ip):$panel_port/sp/"
        elif [[ $access == local ]]; then
            panel_url="http://127.0.0.1:$panel_port/sp/"
        fi
        runuser -u sp -- env SP_STATE="$state" "$panel/venv/bin/python" "$panel/app.py" --panel-info
        echo
        systemctl enable sp.service sp-endpoint.service
        panel_state=ok
        if ! systemctl restart sp.service || ! wait_service sp.service; then
            panel_state=failed
        fi
        ln -sfn "$panel/install.sh" "$launcher"
        if [[ -n $domain ]]; then
            local current_path
            current_path=$(runuser -u sp -- env SP_STATE="$state" "$panel/venv/bin/python" -c 'import json,os; print(json.load(open(os.environ["SP_STATE"]+"/panel.json")).get("path","/sp"))' 2>/dev/null || echo "/sp")
            if ! start_panel_https "$domain" "$panel_port" "$current_path"; then
                panel_state=failed
            fi
        fi
        if [[ -f "$config/vpn.toml" && -f "$config/hosts.toml" ]]; then
            if ! systemctl restart sp-endpoint.service || ! wait_service sp-endpoint.service; then
                echo "Sp Endpoint failed to start. The panel is still running. Check journalctl -u sp-endpoint.service." >&2
            fi
        fi
        (
            umask 077
            {
                echo "sp $target"
                if [[ -n $panel_url ]]; then echo "Panel: $panel_url"; fi
                if [[ $access == external ]]; then echo "Panel: /sp/ on your HTTPS origin (proxy to http://127.0.0.1:$panel_port)"; fi
                if [[ -n $credentials ]]; then printf '%s\n' "$credentials"; else echo "Existing administrator password kept."; fi
            } >/root/sp-signin.txt
        )
        chmod 600 /root/sp-signin.txt
        echo
        echo "============================================================"
        echo " sp $target is installed"
        if [[ -n $panel_url ]]; then
            echo " Open in a browser:  $panel_url"
        elif [[ $access == external ]]; then
            echo " Open /sp/ on your HTTPS origin (proxy -> 127.0.0.1:$panel_port)."
        fi
        if [[ -n $credentials ]]; then
            echo " Username:           admin"
            echo " Password:           ${credentials##*| }"
        else
            echo " Sign-in:            existing administrator password kept."
        fi
        echo " Saved to:           /root/sp-signin.txt"
        if [[ $panel_state == failed ]]; then
            echo " ERROR: the panel service did not start or HTTPS verification failed." >&2
            echo " Check: journalctl -u sp.service" >&2
            echo "============================================================"
            return 1
        fi
        if [[ $access == ip ]]; then
            echo " Not reachable? Open TCP $panel_port in the cloud/host firewall,"
            echo " or reinstall with --local and use: ssh -L $panel_port:127.0.0.1:$panel_port USER@SERVER"
        elif [[ $access == local ]]; then
            echo " SSH tunnel: ssh -L $panel_port:127.0.0.1:$panel_port USER@SERVER"
        fi
        echo "============================================================"
        echo " Later: sudo sp info"
        echo
    fi
    for unit in "${active[@]}"; do
        if systemctl restart "$unit" && wait_service "$unit"; then
            continue
        fi
        if [[ $unit == sp.service ]]; then
            echo "The panel failed to start after the update." >&2
            exit 1
        fi
        echo "Warning: $unit did not restart. Check: journalctl -u $unit" >&2
    done
    ln -sfn "$panel/install.sh" "$launcher"
    systemctl enable --now sp-metrics.timer sp-backups.timer
    )
    echo "sp $target installed. Open the panel with: sudo sp info"
}

main "$@"
