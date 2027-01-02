"""Local mTLS HTTP binding for the reference deployment's native artifacts."""

import dataclasses
import json
import ssl
import subprocess
from http.client import HTTPSConnection
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Thread

from kinetic_trust_library.v3.canonical_json import canonical_json

from kinetic_trust_service import Invocation

from kinetic_trust_service.server.common.reply import refusal_reply

_BINDING = {
    "release": "v3.0.0",
    "profile": "ktp-json-jws-v1",
    "request_contract": "request-binding-v1",
    "proof_contract": "ktp-trust-proof-v3",
    "association_contract": "request-proof-association-v1",
    "response_contract": "local-decision-geometry-v1",
}
_FIELDS = (
    "request_bytes",
    "association_bytes",
    "decision_bytes",
    "attestation_bytes",
    "geometry_body_bytes",
)
_LIMIT = 2**20
# Longer than any proof lives, so that a slow evaluation can still reply.
_TIMEOUT = 30


def _certificate(directory, name):
    key, cert = directory / f"{name}.key", directory / f"{name}.pem"
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:P-384",
            "-nodes",
            "-days",
            "1",
            "-subj",
            f"/CN={name}",
            "-addext",
            f"subjectAltName=DNS:{name}",
            "-keyout",
            str(key),
            "-out",
            str(cert),
        ],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        timeout=10,
    )
    return key, cert


def unsent_fields(invocation, *, cross_zone):
    """Name the fields that hold something, but have no place in this transport."""
    sent = {"compact_proof", "invocation_evidence", *_FIELDS}
    if cross_zone:
        sent.remove("geometry_body_bytes")
    return [
        field.name
        for field in dataclasses.fields(invocation)
        if field.name not in sent and getattr(invocation, field.name) != field.default
    ]


def _decode(raw, invocation_evidence, binding, *, cross_zone):
    envelope = json.loads(raw)
    fields = tuple(
        name for name in _FIELDS if not cross_zone or name != "geometry_body_bytes"
    )
    expected = {"binding", "proof", *fields}
    if cross_zone:
        expected.add("decision_carrier")
    if (
        canonical_json(envelope) != raw
        or type(envelope) is not dict
        or set(envelope) != expected
        or envelope["binding"] != binding
        or type(envelope["proof"]) is not str
        or any(type(envelope[name]) is not str for name in fields)
        or (cross_zone and type(envelope["decision_carrier"]) is not str)
    ):
        raise ValueError("unexpected installed transport binding")
    return Invocation(
        **{name: envelope[name].encode("utf-8") for name in fields},
        compact_proof=envelope["proof"],
        invocation_evidence=invocation_evidence,
    ), envelope.get("decision_carrier")


def _reply(result, request_bytes, *, cross_zone):
    """Return the status, headers and body for one evaluated action."""
    if result.supervision == "silent_veto":
        return refusal_reply(result, request_bytes)
    if cross_zone:
        # This acknowledges receipt. The receiving product keeps its verified
        # local result and owns the dispatch boundary.
        return 200, {}, canonical_json({"received": True})
    body = canonical_json(
        {
            "supervision": result.supervision,
            "expires_at": result.expires_at,
            "tightenedConstraints": (
                json.loads(result.tightened_constraints_bytes)
                if result.tightened_constraints_bytes is not None
                else None
            ),
            "geometry": (
                result.canonical_geometry_bytes.decode("utf-8")
                if result.canonical_geometry_bytes is not None
                else None
            ),
        }
    )
    return 200, {}, body


def exercise_authenticated_transport(
    invocation, *, evaluate, invocation_evidence, carrier=None
):
    """Evaluate over loopback mTLS using a locally configured artifact mapping."""
    results, replies = [], []
    requests_received = 0
    cross_zone = carrier is not None
    binding = dict(_BINDING)
    if cross_zone:
        binding.update(
            producer_zone="urn:ktp:example:producer",
            receiving_zone="zone:alpha",
            decision_contract="decision-geometry-carrier-v1",
            decision_media_type="application/jose",
            response_contract="reference-receipt-v1",
        )

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_POST(self):
            nonlocal requests_received
            requests_received += 1
            if (
                self.path != "/evaluate"
                or self.headers.get("Content-Type") != "application/json"
            ):
                self.send_error(415)
                return
            try:
                length = int(self.headers.get("Content-Length", "0"))
                if (
                    not 0 < length <= _LIMIT
                    or self.headers.get("Transfer-Encoding") is not None
                ):
                    raise ValueError("unexpected request framing")
                raw = self.rfile.read(length)
                if len(raw) != length:
                    raise ValueError("incomplete request")
                candidate, signed_carrier = _decode(
                    raw, invocation_evidence, binding, cross_zone=cross_zone
                )
            except (ValueError, UnicodeError, RecursionError):
                self.send_error(400)
                return
            result = (
                evaluate(candidate, signed_carrier)
                if cross_zone
                else evaluate(candidate)
            )
            results.append(result)
            replies.append(
                _reply(result, candidate.request_bytes, cross_zone=cross_zone)
            )
            status, headers, response = replies[-1]
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            for name, value in headers.items():
                self.send_header(name, value)
            self.send_header("Content-Length", str(len(response)))
            self.end_headers()
            self.wfile.write(response)

    envelope = {
        name: getattr(invocation, name).decode("utf-8")
        for name in _FIELDS
        if not cross_zone or name != "geometry_body_bytes"
    }
    envelope.update(binding=binding, proof=invocation.compact_proof)
    if cross_zone:
        envelope["decision_carrier"] = carrier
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
                connection = HTTPSConnection(
                    "localhost",
                    server.server_port,
                    context=context,
                    timeout=_TIMEOUT,
                )
                try:
                    connection.request(
                        "POST",
                        "/evaluate",
                        body=body,
                        headers={"Content-Type": "application/json"},
                    )
                    reply = connection.getresponse()
                    return reply.status, reply.read(_LIMIT + 1)
                finally:
                    connection.close()

            try:
                anonymous = ssl.create_default_context(cafile=str(server_cert))
                try:
                    post(canonical_json(envelope), anonymous)
                except (ssl.SSLError, ConnectionResetError, BrokenPipeError):
                    # The server can close the socket before the client finishes
                    # writing or reads the certificate-required alert. Check
                    # HTTP admission below.
                    pass
                else:
                    raise RuntimeError("anonymous peer reached HTTP")
                wrong = dict(envelope, binding=dict(binding, profile="unknown"))
                if post(canonical_json(wrong))[0] != 400 or results:
                    raise RuntimeError("unknown profile reached the evaluator")
                # HTTPServer serves serially. Only the authenticated bad-profile
                # request should have reached the handler at this point.
                if requests_received != 1:
                    raise RuntimeError("anonymous peer reached the HTTP handler")
                if cross_zone:
                    unsigned = dict(envelope, geometry_body_bytes="{}")
                    if post(canonical_json(unsigned))[0] != 400 or results:
                        raise RuntimeError(
                            "unsigned geometry reached the cross-zone evaluator"
                        )
                    # The Trust Proof is valid JWS but has the wrong signing purpose.
                    wrong_carrier = dict(
                        envelope, decision_carrier=invocation.compact_proof
                    )
                    if (
                        post(canonical_json(wrong_carrier))[0] == 200
                        or len(results) != 1
                    ):
                        raise RuntimeError(
                            "wrong-purpose carrier was not refused by verification"
                        )
                status, body = post(canonical_json(envelope))
                if len(results) != (2 if cross_zone else 1):
                    raise RuntimeError("authenticated request was not evaluated")
                if (status, body) != (replies[-1][0], replies[-1][2]):
                    raise RuntimeError(
                        "authenticated response differs from the evaluated artifacts"
                    )
                return tuple(results) if cross_zone else results[0]
            finally:
                server.shutdown()
                thread.join(timeout=5)
