"""Real local HTTP/CLI compatibility for the one shared Restore transport."""

import json
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from amiga_reversing.disasm.restoration_client import (
    RestorationClient,
    RestorationClientError,
)


def test_http_cli_effects_errors_and_no_redirect(tmp_path):
    seen = []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            self.answer(200, {"ok": True, "data": {"web_app_contract_version": 7}})

        def answer(self, status, payload):
            data = json.dumps(payload).encode()
            self.send_response(status)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            seen.append((self.path, body, self.headers.get("X-Amiga-Web-App-Contract")))
            if body["operation"] == "redirect":
                self.send_response(307)
                self.send_header("Location", "/redirected")
                self.send_header("Content-Length", "0")
                self.end_headers()
            elif body["operation"] == "refuse":
                self.answer(409, {"ok": False, "error": "stale exact revision"})
            else:
                self.answer(
                    200, {"ok": True, "data": {"echo": body, "path": self.path}}
                )

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        origin = f"http://127.0.0.1:{server.server_port}"
        client = RestorationClient(origin)
        value = client.call(
            "é /name", "state", text="é and original bytes stay private"
        )
        assert value["echo"]["text"] == "é and original bytes stay private"
        assert value["path"] == "/api/projects/%C3%A9%20%2Fname/restoration"
        assert seen[-1][2] == "7"
        with pytest.raises(
            RestorationClientError, match="stale exact revision"
        ) as error:
            client.call("fixture", "refuse")
        assert error.value.status == 409
        command = [
            sys.executable,
            "-m",
            "amiga_reversing.tools.restoration",
            "--server",
            origin,
            "--target",
            "fixture",
            "state",
            "--request",
            "-",
        ]
        actual = subprocess.run(
            command,
            input='{"text":"same normal entry"}',
            capture_output=True,
            text=True,
        )
        assert (
            actual.returncode == 0
            and json.loads(actual.stdout)["echo"]["text"] == "same normal entry"
        )
        with pytest.raises(RestorationClientError):
            client.call("fixture", "redirect")
        assert not any(row[0] == "/redirected" for row in seen)
    finally:
        server.shutdown()
        server.server_close()
        thread.join()


def test_plain_local_client_does_not_load_unused_proxy_transport():
    result = subprocess.run(
        [
            sys.executable,
            "-c",
            'import sys; from amiga_reversing.disasm.restoration_client import RestorationClient; assert "urllib.request" not in sys.modules',
        ],
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, result.stderr
