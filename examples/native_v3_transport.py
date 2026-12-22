"""Local mTLS HTTP binding for the reference deployment's native artifacts."""

from http.client import HTTPSConnection
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
from pathlib import Path
import ssl
import subprocess
from tempfile import TemporaryDirectory
from threading import Thread

import rfc8785

from kinetic_trust_service import Invocation


_BINDING = {
    "release": "v3.0.0",
    "profile": "ktp-json-jws-v1",
    "request_contract": "request-binding-v1",
    "proof_contract": "ktp-trust-proof-v3",
    "association_contract": "request-proof-association-v1",
    "response_contract": "local-decision-geometry-v1",
}
_FIELDS = ("request_bytes", "association_bytes", "decision_bytes", "attestation_bytes", "geometry_body_bytes")
_LIMIT = 2**20


def _certificate(directory, name):
    key, cert = directory / f"{name}.key", directory / f"{name}.pem"
    subprocess.run([
        "openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-384",
        "-nodes", "-days", "1", "-subj", f"/CN={name}",
        "-addext", f"subjectAltName=DNS:{name}", "-keyout", str(key), "-out", str(cert),
    ], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10)
    return key, cert


def _decode(raw, invocation_evidence):
    envelope = json.loads(raw)
    if (
        rfc8785.dumps(envelope) != raw
        or type(envelope) is not dict
        or set(envelope) != {"binding", "proof", *_FIELDS}
        or envelope["binding"] != _BINDING
        or type(envelope["proof"]) is not str
        or any(type(envelope[name]) is not str for name in _FIELDS)
    ):
        raise ValueError("unexpected installed transport binding")
    return Invocation(
        **{name: envelope[name].encode("utf-8") for name in _FIELDS},
        compact_proof=envelope["proof"],
        invocation_evidence=invocation_evidence,
    )


def _response(result):
    return rfc8785.dumps({
        "supervision": result.supervision,
        "expires_at": result.expires_at,
        "tightenedConstraints": (
            json.loads(result.tightened_constraints_bytes)
            if result.tightened_constraints_bytes is not None else None
        ),
        "geometry": (
            result.canonical_geometry_bytes.decode("utf-8")
            if result.canonical_geometry_bytes is not None else None
        ),
    })


def exercise_authenticated_transport(invocation, *, evaluate, invocation_evidence):
    """Evaluate over loopback mTLS using a locally configured artifact mapping."""
    results = []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_POST(self):
            if self.path != "/evaluate" or self.headers.get("Content-Type") != "application/json":
                self.send_error(415)
                return
            try:
                length = int(self.headers.get("Content-Length", "0"))
                if not 0 < length <= _LIMIT or self.headers.get("Transfer-Encoding") is not None:
                    raise ValueError("unexpected request framing")
                raw = self.rfile.read(length)
                if len(raw) != length:
                    raise ValueError("incomplete request")
                candidate = _decode(raw, invocation_evidence)
            except (ValueError, UnicodeError, RecursionError):
                self.send_error(400)
                return
            result = evaluate(candidate)
            results.append(result)
            response = _response(result)
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(response)))
            self.end_headers()
            self.wfile.write(response)

    envelope = {name: getattr(invocation, name).decode("utf-8") for name in _FIELDS}
    envelope.update(binding=_BINDING, proof=invocation.compact_proof)
    with TemporaryDirectory(prefix="ktp-mtls-demo-") as temporary:
        directory = Path(temporary)
        server_key, server_cert = _certificate(directory, "localhost")
        client_key, client_cert = _certificate(directory, "ktp-reference-client")
        server_tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        server_tls.minimum_version = ssl.TLSVersion.TLSv1_3
        server_tls.load_cert_chain(server_cert, server_key)
        server_tls.load_verify_locations(cafile=str(client_cert))
        server_tls.verify_mode = ssl.CERT_REQUIRED
        client_tls = ssl.create_default_context(cafile=str(server_cert))
        client_tls.minimum_version = ssl.TLSVersion.TLSv1_3
        client_tls.load_cert_chain(client_cert, client_key)

        with HTTPServer(("127.0.0.1", 0), Handler) as server:
            server.socket = server_tls.wrap_socket(server.socket, server_side=True)
            thread = Thread(target=server.serve_forever, daemon=True)
            thread.start()

            def post(body, context=client_tls):
                connection = HTTPSConnection("localhost", server.server_port, context=context, timeout=5)
                try:
                    connection.request("POST", "/evaluate", body=body,
                                       headers={"Content-Type": "application/json"})
                    reply = connection.getresponse()
                    return reply.status, reply.read(_LIMIT + 1)
                finally:
                    connection.close()

            try:
                anonymous = ssl.create_default_context(cafile=str(server_cert))
                try:
                    post(rfc8785.dumps(envelope), anonymous)
                except ssl.SSLError:
                    pass
                else:
                    raise RuntimeError("anonymous peer reached HTTP")
                wrong = dict(envelope, binding=dict(_BINDING, profile="unknown"))
                if post(rfc8785.dumps(wrong))[0] != 400 or results:
                    raise RuntimeError("unknown profile reached the evaluator")
                status, body = post(rfc8785.dumps(envelope))
                if status != 200 or len(results) != 1 or body != _response(results[0]):
                    raise RuntimeError("authenticated response differs from the evaluated artifacts")
                return results[0]
            finally:
                server.shutdown()
                thread.join(timeout=5)
