"""Loopback TLS with a throwaway test certificate. No external DNS or HTTP requests."""
import datetime as dt
import http.server
import socket
import ssl
import threading
from pathlib import Path
from unittest.mock import patch

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from awsp.engine import parse
from awsp.errors import IntegrityError
from awsp.sdk import Client, deliver_https, dispatch, https_transport
from awsp.wire import encode
from .support import ProtocolCase


class TLSBoundary(ProtocolCase):
    def setUp(self):
        super().setUp()
        self.requests = []
        self.status = 200
        self.authorize()
        owner = self
        class Endpoint(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):
                raw = self.rfile.read(int(self.headers["Content-Length"]))
                if self.path == "/v1/commands":
                    result = encode(owner.engine.process(parse(raw)))
                    self.send_response(200)
                else:
                    owner.requests.append((self.path, self.headers["Idempotency-Key"], raw))
                    result = b'{"ok":true}'
                    self.send_response(owner.status)
                    if owner.status == 307:
                        self.send_header("Location", "https://merchant.example/other")
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(result)))
                self.end_headers()
                self.wfile.write(result)

        server = http.server.HTTPServer(("127.0.0.1", 0), Endpoint)
        self.addCleanup(server.server_close)
        key = ec.generate_private_key(ec.SECP256R1())
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "AWSP loopback")])
        now = dt.datetime.now(dt.timezone.utc)
        cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject)
                .public_key(key.public_key()).serial_number(x509.random_serial_number())
                .not_valid_before(now-dt.timedelta(minutes=1))
                .not_valid_after(now+dt.timedelta(hours=1))
                .add_extension(x509.SubjectAlternativeName(
                    [x509.DNSName("merchant.example"), x509.DNSName("safety.example")]), False)
                .add_extension(x509.BasicConstraints(ca=True, path_length=0), True)
                .sign(key, hashes.SHA256()))
        crt = Path(self.temp.name)/"local.crt"
        pem = Path(self.temp.name)/"local.key"
        crt.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        pem.write_bytes(key.private_bytes(serialization.Encoding.PEM,
                                          serialization.PrivateFormat.PKCS8,
                                          serialization.NoEncryption()))
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(crt, pem)
        server.socket = tls.wrap_socket(server.socket, server_side=True)
        self.context = ssl.create_default_context(cafile=str(crt))
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": .02},
                                  daemon=True)
        thread.start()
        self.addCleanup(thread.join, 5)
        self.addCleanup(server.shutdown)
        connect = socket.create_connection
        def loopback(address, *args, **kwargs):
            return connect(server.server_address, *args, **kwargs)
        self.enterContext(patch("socket.create_connection", loopback))
        self.client = Client(self.policy.audience, self.keys["edge"],
                             self.keys["service"].public_key(),
                             https_transport("https://safety.example", self.context),
                             self.engine.policy_hash, self.clock)

    def send(self, cmd):
        return dispatch(self.client, self.policy.routes[2], cmd.proposal,
                        {"sku": "shoe-42", "quantity": 1}, "human", cmd.approval,
                        lambda d: deliver_https(d, context=self.context))

    def test_https_order(self):
        cmd = self.s.execute()
        self.assertEqual(self.send(cmd), (200, b'{"ok":true}'))
        path, order, body = self.requests[0]
        self.assertEqual(path, "/checkout")
        self.assertEqual(order, cmd.proposal.body.payment.order_id)
        from awsp.wire import sha
        self.assertEqual(sha(body), cmd.proposal.body.payload_hash)

    def test_redirect_stops(self):
        self.status = 307
        with self.assertRaises(IntegrityError):
            self.send(self.s.execute())
        self.assertEqual(len(self.requests), 1)

    def test_certificate_hostname_mismatch(self):
        with self.assertRaises(ssl.SSLCertVerificationError):
            https_transport("https://other.example", self.context)(b"{}")
        self.assertFalse(self.requests)
