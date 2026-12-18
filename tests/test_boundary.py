import asyncio
import ssl
from dataclasses import replace
from unittest.mock import patch

from awsp.engine import parse
from awsp.errors import Denied, IntegrityError
from awsp.models import Response
from awsp.sdk import Client, dispatch, https_transport, payload, prepare, verify_reply
from awsp.server import create_app
from awsp.wire import MAX_BODY, approval_for, decode, encode
from .support import ProtocolCase


class HTTP(ProtocolCase):
    """Invoke the actual ASGI app, including its streaming request interface."""
    def call(self, body=b"", path="/v1/commands", method="POST", mime=b"application/json"):
        messages = []
        chunks = [body[:20], body[20:]]
        async def receive():
            chunk = chunks.pop(0)
            return {"type": "http.request", "body": chunk, "more_body": bool(chunks)}

        async def send(msg):
            messages.append(msg)

        scope = dict(type="http", asgi={"version": "3.0"}, http_version="1.1", path=path,
                     method=method, scheme="https", query_string=b"", root_path="",
                     headers=[(b"content-type", mime)], server=("service", 443))
        asyncio.run(create_app(self.engine)(scope, receive, send))
        return messages[0]["status"], messages[-1]["body"]

    def test_roundtrip_and_replay(self):
        msg = self.s.signed("operator", self.s.trust())
        status, raw = self.call(encode(msg))
        self.assertEqual(status, 200)
        verify_reply(Response.model_validate(decode(raw)), msg, self.keys["service"].public_key(),
                     self.now, self.engine.policy_hash)
        self.assertEqual(self.call(encode(msg))[0], 401)

    def test_wire_errors(self):
        for data in [b'{"kind":"a","kind":"b"}', b'{"x":NaN}', b'{"x":1.2}', b'\xff', b'[]',
                     b"["*1100+b"]"*1100]:
            self.assertEqual(self.call(data)[0], 400)
        self.assertEqual(self.call(b"a"*(MAX_BODY+1))[0], 413)
        self.assertEqual(self.call(mime=b"text/plain")[0], 415)

    def test_duplicate_keys_in_otherwise_valid_data(self):
        valid = encode(self.s.signed("operator", self.s.trust()))
        self.assertEqual(self.call(b'{"aud":"demo-gateway",'+valid[1:])[0], 400)

    def test_health(self):
        for path in ("/livez", "/readyz"):
            self.assertEqual(self.call(path=path, method="GET")[0], 200)
        self.assertEqual(self.call(method="GET")[0], 405)

    def test_storage_failure_is_closed(self):
        with patch.object(self.engine, "process", side_effect=OSError("secret text")):
            with self.assertLogs("awsp", level="ERROR") as logs:
                status, body = self.call(encode(self.s.signed("operator", self.s.trust())))
        self.assertEqual(status, 503)
        self.assertNotIn(b"secret text", body)
        self.assertNotIn("secret text", str(logs.output))


class Enforcement(ProtocolCase):
    def setUp(self):
        super().setUp()
        self.authorize()
        self.route = self.policy.routes[2]
        self.cart = {"sku": "shoe-42", "quantity": 1}
        self.client = Client(self.policy.audience, self.keys["edge"],
                             self.keys["service"].public_key(),
                             lambda raw: encode(self.engine.process(parse(raw))),
                             self.engine.policy_hash, self.clock)

    def test_dispatch_once(self):
        cmd = self.s.execute()
        delivered = []
        for retry in [False, True]:
            def attempt():
                dispatch(self.client, self.route, cmd.proposal, self.cart, "human",
                         cmd.approval, delivered.append)
            if retry:
                with self.assertRaises(Denied):
                    attempt()
            else:
                attempt()
        self.assertEqual(len(delivered), 1)
        self.assertEqual(delivered[0].idempotency_key, cmd.proposal.body.payment.order_id)
        self.assertEqual(decode(delivered[0].body)["data"], self.cart)

    def test_changed_body_blocks_dispatch(self):
        cmd = self.s.execute()
        with self.assertRaises(IntegrityError):
            dispatch(self.client, self.route, cmd.proposal, self.cart | {"quantity": 2},
                     "human", cmd.approval, lambda _: self.fail("dispatched"))

    def test_no_raw_data_in_envelope(self):
        route = self.policy.routes[1]
        data = {"email": "sample@example.org"}
        p = self.s.proposal("notify", data=data)
        delivery, ev = prepare(route, p, data, "human")
        self.assertIn(data["email"].encode(), delivery.body)
        self.assertNotIn(data["email"].encode(), encode(approval_for(p, ev)))
        self.assertEqual(ev.fields, ["email"])

    def test_data_validation(self):
        for bad in [self.cart | {"password": "dummy"}, self.cart | {"quantity": True},
                    {"sku": "bad data", "quantity": 1}, {}]:
            with self.assertRaises(ValueError):
                payload(self.route, bad, self.s.proposal().body.payment)

    def test_tampered_receipt(self):
        def transport(raw):
            reply = self.client.transport(raw)
            return reply.replace(b'"outcome":"deny"', b'"outcome":"allow"')
        with self.assertRaises(IntegrityError):
            replace(self.client, transport=transport).issue(self.s.execute(approve=False))

    def test_old_receipt_for_new_request(self):
        msg = self.s.signed("edge", self.s.execute())
        receipt = self.client.transport(encode(msg))
        with self.assertRaises(IntegrityError):
            replace(self.client, transport=lambda _: receipt).issue(self.s.execute())

    def test_slow_delivery(self):
        def delayed(raw):
            receipt = self.client.transport(raw)
            self.now += 5
            return receipt
        with self.assertRaises(IntegrityError):
            replace(self.client, transport=delayed).issue(self.s.execute())

    def test_policy_pin(self):
        with self.assertRaises(IntegrityError):
            replace(self.client, policy_hash="0"*64).issue(self.s.execute())

    def test_transport_requires_verified_https(self):
        for origin in ("http://example.org", "https://example.org/path", "https://user@example.org"):
            with self.assertRaises(ValueError):
                https_transport(origin)
        with self.assertRaises(ValueError):
            https_transport("https://example.org", ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER))
