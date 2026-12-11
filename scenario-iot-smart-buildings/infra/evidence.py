"""Private, read-only CVM hardware evidence endpoint; no synthetic token fallback."""

import fcntl
import json
import logging
import re
import ssl
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

sys.path.insert(0, "/opt/iot/cvm-attestation-tools/cvm-attestation")
from src.attestation_client import AttestationClient, AttestationClientParameters, Verifier
from src.isolation import IsolationType

CONFIG = json.loads(Path("/etc/iot/evidence-service.json").read_text())
LOGGER = logging.getLogger("cvm-evidence")
LOGGER.setLevel(logging.ERROR)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass  # Avoid logging challenge URLs or signed evidence.

    def respond(self, status, value):
        data = json.dumps(value).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlparse(self.path)
        if url.path == "/config":
            try:
                self.respond(200, json.loads(Path("/etc/iot/evidence-public.json").read_text()))
            except (OSError, ValueError):
                LOGGER.exception("Public deployment evidence is unavailable")
                self.respond(503, {"error": "Deployment evidence unavailable"})
            return
        nonce = parse_qs(url.query).get("nonce", [""])[0]
        if url.path != "/attestation" or not re.fullmatch(r"[a-f0-9-]{36}", nonce):
            self.respond(400, {"error": "A valid attestation challenge is required"})
            return
        try:
            with open("/run/iot/attestation.lock", "w") as lock:
                fcntl.flock(lock, fcntl.LOCK_EX)
                parameters = AttestationClientParameters(
                    endpoint=f"{CONFIG['issuer']}/attest/AzureGuest?api-version=2020-10-01",
                    verifier=Verifier.MAA,
                    isolation_type=IsolationType.SEV_SNP,
                    claims={"nonce": nonce, "purpose": "contoso-sql-cvm"},
                )
                token = AttestationClient(LOGGER, parameters).attest_guest()
            if not token:
                raise RuntimeError("The attestation service returned no token")
            self.respond(200, {"token": token.decode().strip() if isinstance(token, bytes) else token.strip()})
        except Exception:
            LOGGER.exception("Hardware attestation failed")
            self.respond(503, {"error": "Hardware attestation failed; inspect iot-evidence service logs"})


server = ThreadingHTTPServer(("10.50.2.4", 9444), Handler)
context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.minimum_version = ssl.TLSVersion.TLSv1_2
context.load_cert_chain("/etc/iot/tls/sql.crt", "/etc/iot/tls/sql.key")
server.socket = context.wrap_socket(server.socket, server_side=True)
server.serve_forever()
