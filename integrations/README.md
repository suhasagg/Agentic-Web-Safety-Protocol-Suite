# Integration profiles

AWSP evaluates local authorization. Implementations using a protocol bridge must independently authenticate the upstream connection and enforce that bridge on every relevant path. The Python [adapters](../awsp/integrations.py) are narrow transformations and checks. They are not complete upstream protocol servers, identity providers or payment processors.

| Source | Supported input | Required caller behavior |
| --- | --- | --- |
| MCP | `mcp_call` accepts the JSON-RPC `tools/call` shape with an exact tool name and argument object. | Map a local tool allowlist to reviewed routes. Validate the remote server separately. Mark tool-derived work as `tool` or `mixed`. |
| A2A | `a2a_data` accepts a `message/send` envelope containing one typed data part with `route` and `fields`. | Authenticate the remote principal and preserve provenance. A delegated task cannot enlarge a user grant. |
| OAuth | `require_oauth` checks active state, issuer, subject, exact audience, scope membership and expiry. | Supply a trusted introspection result over a verified channel. Reject caller-supplied token metadata. No OAuth tokens enter AWSP envelopes. |
| Web Bot Auth | `require_bot_identity` compares an authenticated raw key fingerprint to a pinned origin entry. | Verify HTTP message signatures, covered components, key discovery, time and replay upstream. Passing this check supplies no user authorization. |
| AP2 | `require_payment_mandate` compares a verified normalized mandate to the origin, order, cart digest, currency, integer amount and expiry. | Validate issuer, signature, delegation and mandate chain using the payment provider. Supply the currency scale independently. Reject missing or stale mandates. |
| Browser | [BrowserHost](../awsp/browser.py) accepts an exact registered read URL, an agent proposal and observed page text. | Keep the signer in the backend. Prevent direct browser or model egress. Use an isolated client without ambient cookies. |

### Tool call example

```python
from awsp.integrations import mcp_call
from awsp.sdk import dispatch, deliver_https

def handle_verified_tool_call(rpc, allowed_tools, gateway, signed_proposal, context_text):
    route, data = mcp_call(rpc, allowed_tools)
    return dispatch(gateway, route, signed_proposal, data, "tool", None,
                    deliver_https, excerpts=[context_text])
```

A tool-initiated submission or purchase is denied in this profile. A separately initiated owner operation may use a trusted form. Do not reclassify text supplied by a page or another agent as a human request. When mapping A2A messages the same rule applies.

### Payment projection

The verified mandate projection contains `merchant_origin`, `order_id`, `cart_hash`, `currency`, `decimal_amount` and `expires`. The amount must be a decimal string. With a currency scale of 2, `"1250.00"` matches `125000` minor units exactly. The helper rejects an amount with fractional minor units. This projection is local to AWSP. Translate the upstream verified object at the gateway and bind its cart to the exact reviewed delivery.

### Client capabilities

| Client | Capabilities |
| --- | --- |
| [Python](../awsp/sdk.py) | Key-backed signing, HTTP transport, validation, receipt verification, data classification, immutable dispatch, and a bounded HTTPS adapter. |
| [TypeScript](../sdks/typescript/index.ts) | Node 24 signing, canonical encoding, verification of a request-bound service receipt and decision event. The host supplies transport. |
| [Go](../sdks/go/awsp.go) | Standard-library signer and receipt verifier using canonical bytes. The host retains the exact request bytes and supplies transport. |

Clients share the [conformance fixture](../specifications/conformance.json). The TypeScript and Go receipt verifiers require the original canonical response bytes. If a gateway needs independent audit export validation, use the Python audit verifier or implement full chain verification in the host.

### Further reading

- [MCP authorization specification](https://modelcontextprotocol.io/specification/latest/basic/authorization)
- [A2A specification](https://a2a-protocol.org/latest/specification/)
- [OAuth token introspection, RFC 7662](https://www.rfc-editor.org/rfc/rfc7662) and [OAuth security best practices, RFC 9700](https://www.rfc-editor.org/rfc/rfc9700)
- [IETF Web Bot Auth working group](https://datatracker.ietf.org/wg/webbotauth/about/)
- [AP2 repository](https://github.com/google-agentic-commerce/AP2)

Consult the versions supported by your upstream client. Run [adapter tests](../tests/test_interop.py) and your provider's integration suite before routing real traffic.
