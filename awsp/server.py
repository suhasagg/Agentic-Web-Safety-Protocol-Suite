"""ASGI service. Authentication failures and malformed inputs never echo client data."""
import logging
import os
import time

from starlette.applications import Starlette
from starlette.concurrency import run_in_threadpool
from starlette.requests import Request, ClientDisconnect
from starlette.responses import JSONResponse, Response
from starlette.routing import Route

from .config import load_policy, load_seed
from .engine import Engine, parse
from .errors import AuthenticationError
from .storage import Store
from .wire import MAX_BODY, encode, sha

logger = logging.getLogger("awsp")
HEADERS = {"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"}


def error(code: str, status: int) -> JSONResponse:
    return JSONResponse({"error": code}, status_code=status, headers=HEADERS)


def create_app(engine: Engine) -> Starlette:
    async def commands(request: Request):
        started = time.monotonic()
        if (request.headers.get("content-type", "").split(";", 1)[0].strip().lower()
                != "application/json" or request.headers.get("content-encoding", "identity") != "identity"):
            return error("unsupported_media_type", 415)
        buf = bytearray()
        try:
            async for chunk in request.stream():
                if len(chunk) + len(buf) > MAX_BODY:
                    return error("message_too_large", 413)
                buf.extend(chunk)
            message = parse(bytes(buf))
        except (ValueError, RecursionError, ClientDisconnect):
            return error("invalid_message", 400)
        try:
            result = await run_in_threadpool(engine.process, message)
        except AuthenticationError:
            return error("unauthenticated", 401)
        except Exception as exc:
            # Avoid logging raw payloads, DB credentials or validation exceptions.
            logger.error("decision unavailable error_type=%s", type(exc).__name__)
            return error("unavailable", 503)
        event = result.body.record.event
        logger.info("kind=%s outcome=%s reason=%s seq=%s elapsed_ms=%.2f",
                    event.kind, event.outcome, event.code, event.seq,
                    (time.monotonic()-started)*1000)
        return Response(encode(result), media_type="application/json", headers=HEADERS)

    async def live(request: Request):
        return JSONResponse({"live": True}, headers=HEADERS)

    async def ready(request: Request):
        try:
            await run_in_threadpool(engine.ready)
        except Exception:
            return error("unavailable", 503)
        return JSONResponse({"ready": True}, headers=HEADERS)

    app = Starlette(routes=[Route("/v1/commands", commands, methods=["POST"]),
                            Route("/livez", live), Route("/readyz", ready)])
    app.router.redirect_slashes = False
    return app


def factory() -> Starlette:
    os.umask(0o077)
    policy = load_policy(os.environ["AWSP_POLICY"])
    signer = load_seed(os.environ["AWSP_SEED"])
    # The conformance vectors use public seeds. Reject them even in a renamed policy.
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    fixtures = {
        Ed25519PrivateKey.from_private_bytes(bytes.fromhex(sha(("public AWSP test "+name).encode())))
        .public_key().public_bytes_raw().hex()
        for name in ("alice", "bob", "assistant", "backup", "operator", "auditor", "edge", "service")
    }
    configured = {k.public for p in policy.principals for k in p.keys}
    configured.add(signer.public_key().public_bytes_raw().hex())
    if fixtures.intersection(configured):
        raise ValueError("public conformance keys are forbidden in the server")
    return create_app(Engine(policy, Store(os.environ["AWSP_DATABASE"]), signer))
