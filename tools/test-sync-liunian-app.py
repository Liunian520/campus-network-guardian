#!/usr/bin/env python3
"""Offline regression tests for tools/sync-liunian-app.py using a local loopback server."""

from __future__ import annotations

import hashlib
import http.server
import importlib.util
import io
import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest
from contextlib import redirect_stdout
from email.parser import BytesParser
from pathlib import Path

ROOT = Path(__file__).resolve().parent
SYNC_PATH = ROOT / "sync-liunian-app.py"
SPEC = importlib.util.spec_from_file_location("sync_liunian_app", SYNC_PATH)
assert SPEC and SPEC.loader
sync = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(sync)


class MockState:
    def __init__(self, expected_token: str) -> None:
        self.expected_token = expected_token
        self.releases: list[dict] = []
        self.post_count = 0
        self.get_count = 0
        self.next_id = 400
        self.last_headers: list[str] = []


def make_handler(state: MockState):
    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format: str, *args) -> None:  # noqa: A002
            return

        def _send_json(self, status: int, obj: dict) -> None:
            body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:  # noqa: N802
            state.get_count += 1
            if self.path.startswith("/api/v1/agent/apps/campus-network-guardian/releases"):
                auth = self.headers.get("Authorization", "")
                state.last_headers.append(auth)
                if auth != f"Bearer {state.expected_token}":
                    self._send_json(401, {"message": "Unauthorized"})
                    return
                self._send_json(200, {"ok": True, "data": {"items": state.releases}})
                return

            if self.path.startswith("/api/v1/app/check-update"):
                assert "Authorization" not in self.headers, "Public check-update must not send auth token"
                query = self.path.split("?", 1)[1] if "?" in self.path else ""
                params = dict(part.split("=", 1) for part in query.split("&") if "=" in part)
                pkg = params.get("package", "")
                matched = [
                    r for r in state.releases if r["package_name"] == pkg and r["is_published"]
                ]
                if not matched:
                    self._send_json(200, {"has_update": False})
                    return
                latest = max(matched, key=lambda r: r["version_code"])
                self._send_json(
                    200,
                    {
                        "has_update": True,
                        "version_code": latest["version_code"],
                        "version_name": latest["version_name"],
                        "file_size": latest["file_size"],
                        "sha256": latest["sha256"],
                        "download_url": latest["download_url"],
                        "release_id": latest["id"],
                        "min_os_version": latest["min_os_version"],
                    },
                )
                return

            self._send_json(404, {"message": "Not Found"})

        def do_POST(self) -> None:  # noqa: N802
            if self.path != "/api/v1/agent/apps/campus-network-guardian/releases":
                self._send_json(404, {"message": "Not Found"})
                return
            auth = self.headers.get("Authorization", "")
            state.last_headers.append(auth)
            if auth != f"Bearer {state.expected_token}":
                self._send_json(401, {"message": "Unauthorized"})
                return
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length)
            ctype = self.headers.get("Content-Type", "")
            msg = BytesParser().parsebytes(
                f"Content-Type: {ctype}\r\nMIME-Version: 1.0\r\n\r\n".encode("utf-8") + raw
            )
            fields: dict[str, str] = {}
            file_bytes = b""
            for part in msg.get_payload():
                name = part.get_param("name", header="Content-Disposition")
                payload = part.get_payload(decode=True) or b""
                if name == "apk":
                    file_bytes = payload
                elif name:
                    fields[name] = payload.decode("utf-8")

            sha = hashlib.sha256(file_bytes).hexdigest().lower()
            state.post_count += 1
            state.next_id += 1
            release = {
                "id": state.next_id,
                "package_name": fields["package_name"],
                "channel": fields["channel"],
                "version_code": int(fields["version_code"]),
                "version_name": fields["version_name"],
                "changelog": fields["changelog"],
                "min_os_version": fields["min_os_version"],
                "file_size": len(file_bytes),
                "sha256": sha,
                "mirrors": ["r2", "b2"],
                "is_published": fields["publish"] == "1",
                "is_effective": True,
                "download_url": f"http://127.0.0.1/download/{state.next_id}",
            }
            state.releases.append(release)
            self._send_json(200, {"ok": True, "data": {"release": release}})

    return Handler


class SyncLiunianAppTests(unittest.TestCase):
    def _prepare_assets(self, root: Path, version: str = "0.9.0", corrupt_setup: bool = False) -> tuple[bytes, bytes, str, str]:
        setup_name = f"campus-network-guardian-{version}-windows-x64-setup.zip"
        portable_name = f"campus-network-guardian-{version}-windows-x64-portable.zip"
        setup_bytes = b"PK\x03\x04setup-payload-" + version.encode("utf-8")
        portable_bytes = b"PK\x03\x04portable-payload-" + version.encode("utf-8")
        setup_sha = hashlib.sha256(setup_bytes).hexdigest()
        portable_sha = hashlib.sha256(portable_bytes).hexdigest()

        (root / setup_name).write_bytes(b"corrupted" if corrupt_setup else setup_bytes)
        (root / portable_name).write_bytes(portable_bytes)
        (root / "SHA256SUMS.txt").write_text(
            f"{setup_sha}  {setup_name}\n{portable_sha}  {portable_name}\n",
            encoding="utf-8",
        )
        (root / "release-notes.md").write_text("## 本版更新\n\n- 中文更新说明\n", encoding="utf-8")
        return setup_bytes, portable_bytes, setup_sha, portable_sha

    def test_compute_version_code(self) -> None:
        self.assertEqual(sync.compute_version_code("0.9.0"), 9000)
        self.assertEqual(sync.compute_version_code("1.2.3"), 1_002_003)
        for bad in ("0.9", "v0.9.0", "1.1000.0", "1.0.1000"):
            with self.assertRaises(ValueError):
                sync.compute_version_code(bad)

    def test_checksum_mismatch_aborts_before_network_calls(self) -> None:
        state = MockState("lnau_test_secret_token")
        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), make_handler(state))
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with tempfile.TemporaryDirectory() as tmp:
                tmp_path = Path(tmp)
                self._prepare_assets(tmp_path, corrupt_setup=True)
                with self.assertRaises(ValueError):
                    sync.sync_releases(
                        version="0.9.0",
                        assets_dir=tmp_path,
                        token="lnau_test_secret_token",
                        base_url=f"http://127.0.0.1:{server.server_port}",
                        retry_delay=0.0,
                    )
                self.assertEqual(state.get_count, 0)
                self.assertEqual(state.post_count, 0)
        finally:
            server.shutdown()
            server.server_close()

    def test_skip_if_missing_token_exits_zero(self) -> None:
        env = dict(os.environ)
        env.pop(sync.ENV_TOKEN, None)
        with tempfile.TemporaryDirectory() as tmp:
            proc = subprocess.run(
                [
                    sys.executable,
                    str(SYNC_PATH),
                    "--version",
                    "0.9.0",
                    "--assets-dir",
                    tmp,
                    "--skip-if-missing-token",
                ],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertIn("skipping Liunian App sync", proc.stdout)

    def test_upload_idempotency_conflict_and_secret_redaction(self) -> None:
        secret = "lnau_fake_test_never_print_me"
        state = MockState(secret)
        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), make_handler(state))
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        base_url = f"http://127.0.0.1:{server.server_port}"
        try:
            with tempfile.TemporaryDirectory() as tmp:
                tmp_path = Path(tmp)
                _, _, setup_sha, portable_sha = self._prepare_assets(tmp_path)

                buf = io.StringIO()
                with redirect_stdout(buf):
                    actions = sync.sync_releases(
                        version="0.9.0",
                        assets_dir=tmp_path,
                        token=secret,
                        base_url=base_url,
                        retry_delay=0.0,
                    )
                out = buf.getvalue()
                self.assertEqual(state.post_count, 2)
                self.assertEqual(len(actions), 2)
                self.assertNotIn(secret, out)
                self.assertEqual(state.releases[0]["changelog"], "## 本版更新\n\n- 中文更新说明")
                self.assertEqual(state.releases[0]["sha256"], setup_sha)
                self.assertEqual(state.releases[1]["sha256"], portable_sha)

                # Second run with identical SHA-256 is a clean no-op
                buf2 = io.StringIO()
                with redirect_stdout(buf2):
                    actions2 = sync.sync_releases(
                        version="0.9.0",
                        assets_dir=tmp_path,
                        token=secret,
                        base_url=base_url,
                        retry_delay=0.0,
                    )
                self.assertEqual(state.post_count, 2)
                self.assertTrue(all(a.startswith("[SKIP]") for a in actions2))
                self.assertNotIn(secret, buf2.getvalue())

                # Conflict detection when same version_code exists with different SHA-256
                state.releases[0]["sha256"] = "0" * 64
                with self.assertRaises(RuntimeError) as ctx:
                    sync.sync_releases(
                        version="0.9.0",
                        assets_dir=tmp_path,
                        token=secret,
                        base_url=base_url,
                        retry_delay=0.0,
                    )
                self.assertIn("Release conflict", str(ctx.exception))
                self.assertNotIn(secret, str(ctx.exception))
        finally:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    unittest.main()
