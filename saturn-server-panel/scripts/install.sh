#!/usr/bin/env bash
set -euo pipefail
umask 077

service=saturn-server-panel
program=/opt/$service
state=/var/lib/$service
config=/etc/$service
unit=/etc/systemd/system/$service.service
command_path=/usr/local/bin/saturn

[[ $EUID == 0 && $# == 1 ]] || { echo 'Usage: sudo bash install.sh PATH_TO_PANEL_ARCHIVE' >&2; exit 2; }
[[ -d /run/systemd/system ]] || { echo 'A running systemd instance is required.' >&2; exit 1; }
for cmd in curl sha256sum tar xz systemctl runuser useradd flock ss; do
  command -v "$cmd" >/dev/null || { echo "Missing command: $cmd" >&2; exit 1; }
done
case "$(uname -m)" in
  x86_64)
    arch=amd64 upstream=x86_64
    digest=29fd330eafab37eb8ab668dcbd57aa8f99b46e26b268e5dc9b416a483fadca97 ;;
  aarch64)
    arch=arm64 upstream=aarch64
    digest=b82795893d50ea1ffe92fe5712d14282a024e87ee968cca25afdc4cb0aae6238 ;;
  *) echo 'Unsupported architecture.' >&2; exit 1 ;;
esac

exec 9>/run/saturn-server-panel-install.lock
flock -n 9
archive=$(realpath "$1")
[[ ${archive##*/} == "saturn-linux-$arch.tar.xz" && -f "$archive.sha256" ]] || {
  echo 'Expected a matching panel archive and adjacent checksum file.' >&2; exit 1;
}
read -r expected _ < "$archive.sha256"
[[ $expected =~ ^[[:xdigit:]]{64}$ ]]
for path in "$program" "$state" "$config" "$unit"; do
  [[ ! -L $path ]] || { echo "Refusing symbolic link: $path" >&2; exit 1; }
done
if [[ -e $command_path || -L $command_path ]]; then
  [[ -L $command_path && $(readlink "$command_path") == "$program/saturn" ]] || {
    echo "Command already owned by another installation: $command_path" >&2; exit 1;
  }
fi

if [[ -f $config/port && -f $unit && -f $program/saturn && -f $state/state.json ]]; then
  port=$(cat "$config/port")
  upgrade_work=$(mktemp -d)
  trap 'rm -rf -- "$upgrade_work"' EXIT
  chmod 0700 "$upgrade_work"
  cp -- "$archive" "$upgrade_work/panel.tar.xz"
  printf '%s  %s\n' "$expected" "$upgrade_work/panel.tar.xz" | sha256sum -c --status
  tar -xJOf "$upgrade_work/panel.tar.xz" saturn > "$upgrade_work/saturn"
  chmod 0755 "$upgrade_work/saturn"
  if ! cmp -s "$upgrade_work/saturn" "$program/saturn"; then
    systemctl stop "$service.service"
    install -m 0755 "$upgrade_work/saturn" "$program/saturn"
  fi
  systemctl start "$service.service"
  ready=0
  for ((i=0; i<30; i++)); do
    if curl --fail --silent --noproxy '*' --max-time 1 "http://127.0.0.1:$port/login" >/dev/null &&
        systemctl is-active --quiet "$service.service"; then
      ready=1
      break
    fi
    sleep 0.2
  done
  (( ready )) || { echo 'The panel did not become ready.' >&2; exit 1; }
  printf 'Saturn is running on http://127.0.0.1:%s\n' "$port"
  exit
fi
for path in "$program" "$state" "$config" "$unit"; do
  [[ ! -e $path ]] || { echo "Existing installation files require inspection: $path" >&2; exit 1; }
done
if getent passwd "$service" >/dev/null || getent group "$service" >/dev/null; then
  echo "System account or group already exists: $service" >&2; exit 1
fi

work=$(mktemp -d)
created=0
cleanup() {
  code=$?
  trap - EXIT
  if (( code && created )); then
    systemctl disable --now "$service.service" >/dev/null 2>&1 || true
    rm -f -- "$unit" "$command_path"
    rm -rf -- "$program" "$state" "$config"
    systemctl daemon-reload || true
    userdel "$service" || true
  fi
  rm -rf -- "$work"
  exit "$code"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
chmod 0700 "$work"
cp -- "$archive" "$work/panel.tar.xz"
printf '%s  %s\n' "$expected" "$work/panel.tar.xz" | sha256sum -c --status
tar -xJOf "$work/panel.tar.xz" saturn > "$work/saturn"
asset="trusttunnel-v1.3.1-linux-$upstream.tar.gz"
curl -fsSL --retry 2 --max-time 120 \
  "https://github.com/TrustTunnel/TrustTunnel/releases/download/v1.3.1/$asset" -o "$work/$asset"
printf '%s  %s\n' "$digest" "$work/$asset" | sha256sum -c --status
member=$(tar -tzf "$work/$asset" | awk '/^[^/]+\/trusttunnel_endpoint$/ {print}')
[[ -n $member ]]
tar -xzOf "$work/$asset" "$member" > "$work/endpoint"

port=
for ((candidate=8080; candidate<=8180; candidate++)); do
  if [[ -z $(ss -H -ltn "sport = :$candidate") ]]; then
    port=$candidate
    break
  fi
done
[[ -n $port ]] || { echo 'No available port in 8080–8180.' >&2; exit 1; }

useradd --system --user-group --no-create-home --home-dir "$state" --shell /usr/sbin/nologin "$service"
created=1
install -d -m 0755 "$program"
install -d -m 0700 "$config"
install -d -m 0700 -o "$service" -g "$service" "$state"
install -m 0755 "$work/saturn" "$program/saturn"
install -m 0755 "$work/endpoint" "$program/saturn_endpoint"
runuser -u "$service" -- "$program/saturn" init -state "$state" > "$config/sign-in"
printf '%s\n' "$port" > "$config/port"
ln -s "$program/saturn" "$command_path"
cat > "$unit" <<EOF
[Unit]
Description=Saturn Server Panel
After=network.target

[Service]
Type=exec
User=$service
Group=$service
ExecStart=$program/saturn serve -state $state -endpoint $program/saturn_endpoint -listen 127.0.0.1:$port
Restart=on-failure
RestartSec=2s
UMask=0077
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
ReadWritePaths=$state

[Install]
WantedBy=multi-user.target
EOF
chmod 0644 "$unit"
systemctl daemon-reload
systemctl enable --now "$service.service"
ready=0
for ((i=0; i<30; i++)); do
  if curl --fail --silent --noproxy '*' --max-time 1 "http://127.0.0.1:$port/login" >/dev/null &&
      systemctl is-active --quiet "$service.service"; then
    ready=1
    break
  fi
  sleep 0.2
done
(( ready )) || { echo 'The panel did not become ready.' >&2; exit 1; }
printf 'Saturn is running on http://127.0.0.1:%s\n' "$port"
printf 'For remote access: ssh -L %s:127.0.0.1:%s USER@SERVER\n' "$port" "$port"
printf 'CLI: saturn version\n'
cat "$config/sign-in"
