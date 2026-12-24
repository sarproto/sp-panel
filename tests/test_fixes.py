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

    def test_export_client_accepts_both_tt_and_sar_links(self):
        with tempfile.TemporaryDirectory() as tmp:
            with patch.object(backend, "STATE", Path(tmp)):
                for scheme in ("tt://?abc=123", "sar://?xyz=456", "saturn://?def=789"):
                    with patch.object(backend, "command", return_value=f"{scheme}\nhttps://qr.example\n"):
                        result = backend.export_client("alice", {"format": "deeplink"})
                        self.assertEqual(result, scheme)


if __name__ == "__main__":
    unittest.main()
