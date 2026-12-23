"""What a real Traefik sends to the gate when a client forges X-Forwarded-Host.

Runs the deployed version, v3.2.0: the binary named by TRAEFIK_BIN or, in CI, the
release downloaded below. Skipped on a machine with neither. 127.0.0.1 is a trusted IP here, as Google's load balancer is in the
clusters (argocd-gitops-gcp, traefik values.yaml, forwardedHeaders.trustedIPs):
that is what lets a client's own X-Forwarded-* headers past the entry point.
"""
import hashlib
import http.server
import io
import json
import os
import socket
import subprocess
import tarfile
import threading
import time

import httpx
import pytest

TRAEFIK_BIN = os.environ.get("TRAEFIK_BIN")
IN_CI = os.environ.get("CI") == "true"
pytestmark = pytest.mark.skipif(not (TRAEFIK_BIN or IN_CI), reason="TRAEFIK_BIN is not set")

# From the release's own traefik_v3.2.0_checksums.txt.
RELEASE = "https://github.com/traefik/traefik/releases/download/v3.2.0/traefik_v3.2.0_linux_amd64.tar.gz"
RELEASE_SHA256 = "d51bc8928bcaaebec037b49ac13ee91508224b7c71b972a63215bca863c4a355"

REAL, FORGED = "docs.victim.appbox.askii.ai", "docs.own.appbox.askii.ai"


def _traefik_binary(directory) -> str:
    """Fails rather than skips when the download does: in CI these tests guard
    the setting the lock depends on."""
    if TRAEFIK_BIN:
        return TRAEFIK_BIN
    transport = httpx.HTTPTransport(retries=3)
    with httpx.Client(transport=transport, follow_redirects=True, timeout=60) as client:
        archive = client.get(RELEASE).raise_for_status().content
    assert hashlib.sha256(archive).hexdigest() == RELEASE_SHA256
    with tarfile.open(fileobj=io.BytesIO(archive)) as tar:
        tar.extract("traefik", directory, filter="data")
    return str(directory / "traefik")


def _free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture(scope="module")
def traefik(tmp_path_factory):
    """Yields ask(trust, headers) -> the forwarded headers the gate received."""
    received = []

    class Gate(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path == "/api/authz":
                received.append(self.headers)
            self.send_response(200)
            self.end_headers()

        def log_message(self, *_args):
            pass

    gate = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Gate)
    threading.Thread(target=gate.serve_forever, daemon=True).start()
    backend, port = f"http://127.0.0.1:{gate.server_port}", _free_port()

    config = {"http": {
        "routers": {
            f"trust-{trust}": {
                "rule": f"Host(`{REAL}`) && PathPrefix(`/{trust}`)",
                "middlewares": [f"gate-{trust}"], "service": "app",
            } for trust in ("true", "false")
        },
        "middlewares": {
            f"gate-{trust}": {"forwardAuth": {
                "address": f"{backend}/api/authz", "trustForwardHeader": trust == "true",
            }} for trust in ("true", "false")
        },
        "services": {"app": {"loadBalancer": {"servers": [{"url": backend}]}}},
    }}
    # JSON is YAML, so Traefik's file provider reads it.
    directory = tmp_path_factory.mktemp("traefik")
    file = directory / "dynamic.yaml"
    file.write_text(json.dumps(config))
    process = subprocess.Popen([
        _traefik_binary(directory), f"--entryPoints.web.address=127.0.0.1:{port}",
        "--entryPoints.web.forwardedHeaders.trustedIPs=127.0.0.1/32",
        f"--providers.file.filename={file}",
        "--global.checkNewVersion=false", "--global.sendAnonymousUsage=false",
    ], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def ask(trust, headers):
        received.clear()
        # X-Forwarded-For and -Proto as the load balancer adds them.
        httpx.get(f"http://127.0.0.1:{port}/{trust}", headers={
            "Host": REAL, "X-Forwarded-For": "203.0.113.9", "X-Forwarded-Proto": "https",
            **headers,
        })
        return received[0] if received else None

    try:
        deadline = time.monotonic() + 15
        while True:
            try:
                if ask("false", {}) is not None:
                    break
            except httpx.TransportError:
                pass
            assert time.monotonic() < deadline, "Traefik did not start"
            time.sleep(0.1)
        yield ask
    finally:
        process.terminate()
        process.wait(timeout=10)
        gate.shutdown()


FORGERIES = [
    {},
    {"X-Forwarded-Host": FORGED},
    {"x-forwarded-host": FORGED, "Connection": "x-forwarded-host"},
    {"Connection": "X-Forwarded-Host, X-Forwarded-For"},
    {"X-Forwarded-Host": FORGED, "Forwarded": f"host={FORGED}"},
]


@pytest.mark.parametrize("headers", FORGERIES)
def test_with_trust_off_the_gate_gets_the_routed_host(traefik, headers):
    sent = traefik("false", headers)
    assert sent.get_all("X-Forwarded-Host") == [REAL]
    assert sent.get_all("X-Forwarded-For") == ["127.0.0.1"]


def test_with_trust_on_the_client_chooses_the_host_and_the_address_chain_shows_it(traefik):
    """Why smb_refusal answers 503 to more than one X-Forwarded-For address."""
    sent = traefik("true", {"X-Forwarded-Host": FORGED})
    assert sent.get_all("X-Forwarded-Host") == [FORGED]
    assert sent.get_all("X-Forwarded-For") == ["203.0.113.9, 127.0.0.1"]
