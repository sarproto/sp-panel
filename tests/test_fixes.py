"""Regression tests for security, IPv6, CSP, HSTS, and export fixes."""
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import backend
import app as panel_app


class PanelFixesTest(unittest.TestCase):
    def test_logfile_validation_blocks_state_overwrite_and_traversal(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp).resolve()
            with patch.object(backend, "STATE", state):
                cmd = backend.endpoint_command({"loglvl": "info", "logfile": "endpoint.log"})
                expected = str((state / "logs" / "endpoint.log").resolve())
                self.assertIn(f"--logfile={expected}", cmd)

                for bad in (
                    str(state / "panel.json"),
                    "../panel.json",
                    "../../etc/passwd",
                    "sub/../../panel.json",
                    str(state / "logs"),
                ):
                    with self.assertRaises(ValueError, msg=f"Should reject {bad}"):
                        backend.endpoint_command({"loglvl": "info", "logfile": bad})

    def test_csp_allows_data_images_and_hsts_set_when_https(self):
        with tempfile.TemporaryDirectory() as tmp:
            settings_path = Path(tmp) / "panel.json"
            settings_path.write_text(
                '{"path":"/saturn","secret":"test-secret","password_hash":"x","username":"admin","secure_cookie":false,"ip_allowlist":[]}',
                encoding="utf-8",
            )
            client = panel_app.app.test_client()
            with patch.dict(panel_app.app.config, SECRET_KEY="test-secret"), \
                    patch.object(panel_app, "SETTINGS", settings_path), \
                    patch.object(panel_app, "_settings_cache", None), \
                    patch.object(panel_app, "PUBLIC_HTTPS", True):
                resp = client.get("/saturn/login")
                self.assertEqual(resp.status_code, 200)
                csp = resp.headers.get("Content-Security-Policy", "")
                self.assertIn("img-src 'self' data:", csp)
                self.assertIn("Strict-Transport-Security", resp.headers)

    def test_quick_setup_brackets_ipv6_addresses(self):
        with panel_app.app.test_request_context("/saturn/endpoint", base_url="http://[2001:db8::1]:8080"):
            with patch.object(panel_app, "PUBLIC_HTTPS", False):
                setup = panel_app.quick_setup()
                self.assertIsNotNone(setup)
                self.assertEqual(setup["address"], "[2001:db8::1]:443")
                self.assertEqual(setup["target"], "[2001:db8::1]:443")

    def test_export_client_accepts_saturn_v1_links_and_rejects_legacy(self):
        with tempfile.TemporaryDirectory() as tmp:
            with patch.object(backend, "STATE", Path(tmp)):
                for scheme in ("saturn://v1?addr=1.2.3.4:443&sni=example.com", "saturn://?def=789"):
                    with patch.object(backend, "command", return_value=f"{scheme}\nhttps://qr.example\n"):
                        result = backend.export_client("alice", {"format": "deeplink"})
                        self.assertEqual(result, scheme)
                legacy = "t" + "t://?abc=123"
                with patch.object(backend, "command", return_value=f"{legacy}\n"):
                    with self.assertRaises(ValueError):
                        backend.export_client("alice", {"format": "deeplink"})

    def test_ed25519_util_matches_rfc8032_and_builds_saturn_uri(self):
        import ed25519_util
        seed = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"
        expected_pub = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
        self.assertEqual(ed25519_util.derive_public_key(seed), expected_pub)
        priv, pub = ed25519_util.generate_keypair()
        self.assertEqual(len(priv), 64)
        self.assertEqual(ed25519_util.derive_public_key(priv), pub)
        uri = ed25519_util.build_saturn_uri(["1.2.3.4:443"], "cdn.example.com", "a" * 64, priv, name="EU Node")
        self.assertTrue(uri.startswith("saturn://v1?"))
        self.assertIn("#EU%20Node", uri)

    def test_sync_saturn_configs_export_and_name_metrics(self):
        import json
        import subprocess
        import tomlkit
        from client_manager import client_statistics

        with tempfile.TemporaryDirectory() as tmp:
            cfg_dir = Path(tmp) / "cfg"
            state_dir = Path(tmp) / "state"
            cfg_dir.mkdir()
            state_dir.mkdir()
            vpn_path = cfg_dir / "vpn.toml"
            hosts_path = cfg_dir / "hosts.toml"
            creds_path = cfg_dir / "clients.toml"
            server_path = cfg_dir / "server.toml"
            devices_path = cfg_dir / "devices.toml"
            vpn_path.write_text(
                'listen_address = "127.0.0.1:4433"\n'
                'credentials_file = "clients.toml"\n'
                'allow_private_network_connections = false\n'
                '[metrics]\naddress = "127.0.0.1:1987"\nper_client_metrics = true\n',
                encoding="utf-8",
            )
            hosts_path.write_text(
                '[[main_hosts]]\nhostname = "vpn.example.com"\n',
                encoding="utf-8",
            )
            creds_path.write_text(
                '[[client]]\nusername = "alice"\npassword = "secret-password"\n',
                encoding="utf-8",
            )
            with patch.object(backend, "CONFIG", cfg_dir), \
                    patch.object(backend, "STATE", state_dir), \
                    patch.object(backend, "VPN", vpn_path), \
                    patch.object(backend, "HOSTS", hosts_path), \
                    patch.object(backend, "SERVER_TOML", server_path), \
                    patch.object(backend, "DEVICES_TOML", devices_path):
                out_server, out_devices = backend.sync_saturn_configs()
                self.assertTrue(out_server.is_file())
                self.assertTrue(out_devices.is_file())
                parsed_server = tomlkit.parse(out_server.read_text(encoding="utf-8"))
                parsed_devices = tomlkit.parse(out_devices.read_text(encoding="utf-8"))
                self.assertEqual(parsed_server["listen_udp"], "127.0.0.1:4433")
                self.assertEqual(parsed_server["tls"]["sni"], "vpn.example.com")
                self.assertEqual(parsed_server["metrics"]["listen"], "127.0.0.1:1987")
                self.assertEqual(parsed_devices["devices"][0]["name"], "alice")
                self.assertEqual(len(parsed_devices["devices"][0]["public_key"]), 64)

                cmd = backend.endpoint_command({"loglvl": "info"})
                self.assertIn("--config", cmd)
                self.assertIn(str(server_path), cmd)

                uri = backend.export_client("alice", {"format": "deeplink", "address": "1.2.3.4:4433", "name": "Alice"})
                self.assertTrue(uri.startswith("saturn://v1?"))
                self.assertIn("sni=vpn.example.com", uri)
                self.assertIn("#Alice", uri)

                toml_export = backend.export_client("alice", {"format": "toml", "address": "1.2.3.4:4433"})
                parsed_client = tomlkit.parse(toml_export)
                self.assertEqual(parsed_client["server"]["addresses"], ["1.2.3.4:4433"])
                self.assertEqual(parsed_client["server"]["sni"], "vpn.example.com")
                self.assertEqual(len(parsed_client["server"]["device_key"]), 64)

                server_bin = Path(__file__).resolve().parents[2] / "saturn" / "target" / "release" / "saturn-server.exe"
                if server_bin.is_file():
                    proc = subprocess.run(
                        [str(server_bin), "check-config", "--config", str(server_path)],
                        capture_output=True,
                        text=True,
                        timeout=15,
                    )
                    self.assertEqual(proc.returncode, 0, msg=proc.stderr + proc.stdout)
                    self.assertIn("ok: 1 device(s)", proc.stdout)

        # client_statistics must accept saturn-server's "name" field as well as "username".
        vpn = {"metrics": {"per_client_metrics": True, "address": "127.0.0.1:1987"}, "listen_protocols": {"http1": {}}}
        with patch("client_manager.HTTPConnection") as connect:
            response = connect.return_value.getresponse.return_value.__enter__.return_value
            response.status = 200
            response.read.return_value = json.dumps([
                {"name": "alice", "sessions": 2, "inbound": 512, "outbound": 256, "ip": "127.0.0.1"}
            ]).encode()
            stats = client_statistics(vpn)
            self.assertEqual(stats, {"alice": {"sessions": 2, "inbound": 512, "outbound": 256, "ip": "127.0.0.1"}})


if __name__ == "__main__":
    unittest.main()
