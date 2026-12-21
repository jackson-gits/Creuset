"""
deploy/router.py
─────────────────
Python FastAPI reverse-proxy — the default blue-green traffic router.

Reads state.json (stat-cached, re-checked per request) to determine the active
slot, and streams all traffic to http://agent-{active}:8000 over a shared,
pooled httpx.AsyncClient. Where state.json is:
  STATE_FILE                         if set (compose sets /app/state/state.json)
  $CREUSET_STATE_DIR/state.json      otherwise, if set (as deploy/switch.py)
  deploy/state/state.json            otherwise

Port: 8080 (external-facing)
Slots:
  blue  → http://agent-blue:8000  (or AGENT_BLUE_HOST:AGENT_BLUE_PORT)
  green → http://agent-green:8000 (or AGENT_GREEN_HOST:AGENT_GREEN_PORT)

Production features:
  - Shared connection-pooled httpx.AsyncClient with lifespan cleanup
  - Streaming request/response pass-through (supports SSE / chunked agents)
  - mtime+size stat cache for state.json (fail-closed 503 on corrupt state)
  - Optional Bearer / X-API-Key ingress auth (ROUTER_API_KEY)
  - X-Request-ID correlation header propagation
  - Prometheus-format GET /metrics endpoint
"""

from __future__ import annotations

import hmac
import json
import math
import os
import re
import time
import uuid
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, AsyncIterator, Dict, Mapping, Optional, Tuple

import httpx
from dotenv import load_dotenv
from fastapi import FastAPI, Request, Response
from fastapi.responses import JSONResponse, PlainTextResponse, StreamingResponse

load_dotenv()


def _state_file_from(env: Mapping[str, str]) -> Path:
    """
    STATE_FILE wins: compose sets it to the container's read-only mount. Then
    CREUSET_STATE_DIR, which deploy/switch.py writes to — a router run on the
    host must follow a relocated state dir, or it would keep routing on a file
    switch.py no longer updates. A relative dir is anchored at the repo root,
    exactly as switch.py anchors it.
    """
    if env.get("STATE_FILE"):
        return Path(env["STATE_FILE"])
    state_dir = (env.get("CREUSET_STATE_DIR") or "").strip()
    if state_dir:
        return Path(__file__).parent.parent / state_dir / "state.json"
    return Path(__file__).parent / "state" / "state.json"


def _upstream_timeout_from(env: Mapping[str, str]) -> float:
    """
    Seconds to wait on the active slot. /invoke runs a whole agent scenario,
    which can outlast the 30 s default on a slow or rate-limited model. A value
    that is not a positive, finite number stops the router from starting: an
    unparseable timeout silently becoming "none" would let one hung slot hold
    every connection open.
    """
    raw = (env.get("ROUTER_UPSTREAM_TIMEOUT") or "").strip()
    if not raw:
        return 30.0
    try:
        value = float(raw)
    except ValueError:
        value = float("nan")
    if not (math.isfinite(value) and value > 0):
        raise ValueError(f"ROUTER_UPSTREAM_TIMEOUT must be a positive number of seconds, got {raw!r}")
    return value


def _positive_int_from(env: Mapping[str, str], name: str, default: int) -> int:
    raw = (env.get(name) or "").strip()
    if not raw:
        return default
    if not raw.isdigit() or int(raw) <= 0:
        raise ValueError(f"{name} must be a positive integer, got {raw!r}")
    return int(raw)


# In the container this is /app/state/state.json (deploy/state bind-mounted
# read-only); on the host it is the same file deploy/switch.py writes
# (deploy/state unless CREUSET_STATE_DIR moves it).
_STATE_FILE = _state_file_from(os.environ)
_UPSTREAM_TIMEOUT = _upstream_timeout_from(os.environ)
_MAX_CONNECTIONS = _positive_int_from(os.environ, "ROUTER_MAX_CONNECTIONS", 100)
_MAX_KEEPALIVE = _positive_int_from(os.environ, "ROUTER_MAX_KEEPALIVE", 20)
_ROUTER_API_KEY = (os.getenv("ROUTER_API_KEY") or "").strip()

_SLOTS = {
    "blue": (
        os.getenv("AGENT_BLUE_HOST", "agent-blue"),
        int(os.getenv("AGENT_BLUE_PORT", "8000")),
    ),
    "green": (
        os.getenv("AGENT_GREEN_HOST", "agent-green"),
        int(os.getenv("AGENT_GREEN_PORT", "8000")),
    ),
}


# Connection-level headers belong to one hop and must not be relayed (RFC 9110
# §7.6.1). Content-Length/-Encoding are recomputed: httpx hands back a decoded
# stream, so echoing the upstream's values would describe bytes we never send.
_HOP_BY_HOP = {"connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
               "te", "trailer", "transfer-encoding", "upgrade", "host", "content-length"}
_STRIP_FROM_RESPONSE = _HOP_BY_HOP | {"content-encoding"}
_MAX_BODY_BYTES = int(os.getenv("ROUTER_MAX_BODY_BYTES", str(1024 * 1024)))
_REQUEST_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")

# Stat cache: (path, mtime_ns, size, parsed_state)
_state_cache: Optional[Tuple[Path, int, int, Dict[str, Any]]] = None
# Pooled client cache: (client_cls, timeout, max_conn, max_keepalive, client)
_client_cache: Optional[Tuple[Any, float, int, int, httpx.AsyncClient]] = None

# In-process Prometheus metrics
_req_counts: Dict[Tuple[str, str, int], int] = {}
_err_counts: Dict[Tuple[str, str], int] = {}
_latency_sum: Dict[str, float] = {"blue": 0.0, "green": 0.0, "none": 0.0}
_latency_count: Dict[str, int] = {"blue": 0, "green": 0, "none": 0}


class StateError(Exception):
    """state.json exists but cannot say which slot is live."""


def _read_state() -> dict:
    """
    The router's view of deploy/state/state.json, cached by (path, mtime_ns, size).

    A MISSING file means nothing has been deployed yet, and blue is the
    documented default. A file that exists but cannot be parsed, or names a
    slot that does not exist, is different: guessing "blue" there could send
    live traffic to the very build a rollback just moved away from. That is
    refused instead (fail closed).
    """
    global _state_cache
    try:
        st = _STATE_FILE.stat()
    except FileNotFoundError:
        _state_cache = None
        return {"active": "blue", "note": "state.json not found, defaulting to blue"}
    except OSError as e:
        _state_cache = None
        raise StateError(f"state.json unreadable: {type(e).__name__}") from e

    if (_state_cache is not None
            and _state_cache[0] == _STATE_FILE
            and _state_cache[1] == st.st_mtime_ns
            and _state_cache[2] == st.st_size):
        return dict(_state_cache[3])

    try:
        raw = _STATE_FILE.read_text(encoding="utf-8")
    except FileNotFoundError:
        _state_cache = None
        return {"active": "blue", "note": "state.json not found, defaulting to blue"}
    except OSError as e:
        _state_cache = None
        raise StateError(f"state.json unreadable: {type(e).__name__}") from e
    try:
        state = json.loads(raw)
    except json.JSONDecodeError as e:
        _state_cache = None
        raise StateError("state.json is not valid JSON") from e
    if not isinstance(state, dict) or state.get("active", "blue") not in _SLOTS:
        _state_cache = None
        raise StateError("state.json names no known active slot")
    state.setdefault("active", "blue")
    _state_cache = (_STATE_FILE, st.st_mtime_ns, st.st_size, state)
    return dict(state)


async def _get_client() -> httpx.AsyncClient:
    """
    Return a shared pooled httpx.AsyncClient matching the current class and
    settings. Recreates only if the client class (tests) or limits changed.
    """
    global _client_cache
    client_cls = httpx.AsyncClient
    key = (client_cls, _UPSTREAM_TIMEOUT, _MAX_CONNECTIONS, _MAX_KEEPALIVE)
    if _client_cache is not None and _client_cache[:4] == key and not _client_cache[4].is_closed:
        return _client_cache[4]

    if _client_cache is not None and not _client_cache[4].is_closed:
        await _client_cache[4].aclose()

    limits = httpx.Limits(max_connections=_MAX_CONNECTIONS, max_keepalive_connections=_MAX_KEEPALIVE)
    try:
        client = client_cls(timeout=_UPSTREAM_TIMEOUT, limits=limits)
    except TypeError:
        client = client_cls(timeout=_UPSTREAM_TIMEOUT)
    _client_cache = (*key, client)
    return client


@asynccontextmanager
async def _lifespan(_app: FastAPI) -> AsyncIterator[None]:
    yield
    global _client_cache
    if _client_cache is not None and not _client_cache[4].is_closed:
        await _client_cache[4].aclose()
    _client_cache = None


app = FastAPI(title="Creuset Router", version="2.0.0", lifespan=_lifespan)


def _active_slot_and_upstream() -> Tuple[str, str]:
    """Return (active_slot, upstream_url) (raises StateError)."""
    slot = _read_state()["active"]
    host, port = _SLOTS[slot]
    return slot, f"http://{host}:{port}"


def _active_upstream() -> str:
    return _active_slot_and_upstream()[1]


def _state_unavailable(e: StateError) -> JSONResponse:
    return JSONResponse(status_code=503, content={"error": f"No traffic routed: {e}."})


def _check_auth(request: Request) -> Optional[JSONResponse]:
    if not _ROUTER_API_KEY:
        return None
    auth = request.headers.get("authorization", "")
    token = ""
    if auth.lower().startswith("bearer "):
        token = auth[7:].strip()
    if not token:
        token = request.headers.get("x-api-key", "").strip()
    if not token or not hmac.compare_digest(token, _ROUTER_API_KEY):
        return JSONResponse(status_code=401, content={"error": "Unauthorized"})
    return None


def _request_id(request: Request) -> str:
    incoming = (request.headers.get("x-request-id") or "").strip()
    if incoming and _REQUEST_ID_RE.fullmatch(incoming):
        return incoming
    return uuid.uuid4().hex[:16]


def _record_metric(slot: str, method: str, status: int, elapsed: float, error_kind: Optional[str] = None) -> None:
    key = (slot, method, status)
    _req_counts[key] = _req_counts.get(key, 0) + 1
    _latency_sum[slot] = _latency_sum.get(slot, 0.0) + elapsed
    _latency_count[slot] = _latency_count.get(slot, 0) + 1
    if error_kind:
        ekey = (slot, error_kind)
        _err_counts[ekey] = _err_counts.get(ekey, 0) + 1


@app.get("/health")
async def health() -> Response:
    try:
        return JSONResponse({"status": "ok", "active_slot": _read_state()["active"]})
    except StateError as e:
        return _state_unavailable(e)


@app.get("/router/state")
async def router_state(request: Request) -> Response:
    denied = _check_auth(request)
    if denied is not None:
        return denied
    try:
        return JSONResponse(_read_state())
    except StateError as e:
        return _state_unavailable(e)


@app.get("/metrics")
async def metrics(request: Request) -> Response:
    denied = _check_auth(request)
    if denied is not None:
        return denied
    try:
        active = _read_state()["active"]
    except StateError:
        active = "none"
    lines = [
        "# HELP creuset_router_active_slot Currently active deployment slot (1=active).",
        "# TYPE creuset_router_active_slot gauge",
        f'creuset_router_active_slot{{slot="blue"}} {1 if active == "blue" else 0}',
        f'creuset_router_active_slot{{slot="green"}} {1 if active == "green" else 0}',
        "# HELP creuset_router_requests_total Total proxied requests by slot, method, and status.",
        "# TYPE creuset_router_requests_total counter",
    ]
    for (slot, method, status), count in sorted(_req_counts.items()):
        lines.append(f'creuset_router_requests_total{{slot="{slot}",method="{method}",status="{status}"}} {count}')
    lines += [
        "# HELP creuset_router_errors_total Upstream proxy errors by slot and error type.",
        "# TYPE creuset_router_errors_total counter",
    ]
    for (slot, kind), count in sorted(_err_counts.items()):
        lines.append(f'creuset_router_errors_total{{slot="{slot}",kind="{kind}"}} {count}')
    lines += [
        "# HELP creuset_router_request_duration_seconds_sum Total upstream request duration by slot.",
        "# TYPE creuset_router_request_duration_seconds_sum counter",
    ]
    for slot, total in sorted(_latency_sum.items()):
        lines.append(f'creuset_router_request_duration_seconds_sum{{slot="{slot}"}} {total:.6f}')
    lines += [
        "# HELP creuset_router_request_duration_seconds_count Count of timed requests by slot.",
        "# TYPE creuset_router_request_duration_seconds_count counter",
    ]
    for slot, count in sorted(_latency_count.items()):
        lines.append(f'creuset_router_request_duration_seconds_count{{slot="{slot}"}} {count}')
    return PlainTextResponse("\n".join(lines) + "\n", media_type="text/plain; version=0.0.4")


@app.api_route("/{path:path}", methods=["GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"])
async def proxy(request: Request, path: str) -> Response:
    """Stream requests and responses to the active slot."""
    denied = _check_auth(request)
    if denied is not None:
        return denied

    req_id = _request_id(request)
    started = time.monotonic()
    try:
        slot, upstream = _active_slot_and_upstream()
    except StateError as e:
        _record_metric("none", request.method, 503, time.monotonic() - started, "StateError")
        return _state_unavailable(e)

    target_url = f"{upstream}/{path}"
    qs = request.url.query
    if qs:
        target_url += f"?{qs}"

    declared = request.headers.get("content-length", "")
    if declared.isdigit() and int(declared) > _MAX_BODY_BYTES:
        _record_metric(slot, request.method, 413, time.monotonic() - started)
        return JSONResponse(status_code=413, content={"error": "Request body too large."},
                            headers={"X-Request-ID": req_id})

    body = bytearray()
    async for chunk in request.stream():
        body.extend(chunk)
        if len(body) > _MAX_BODY_BYTES:
            _record_metric(slot, request.method, 413, time.monotonic() - started)
            return JSONResponse(status_code=413, content={"error": "Request body too large."},
                                headers={"X-Request-ID": req_id})

    fwd_headers = {k: v for k, v in request.headers.items()
                   if k.lower() not in _HOP_BY_HOP and k.lower() != "x-request-id"}
    fwd_headers["X-Request-ID"] = req_id

    client = await _get_client()
    try:
        req = client.build_request(
            method=request.method,
            url=target_url,
            headers=fwd_headers,
            content=bytes(body),
        )
        resp = await client.send(req, stream=True)
    except httpx.ConnectError:
        _record_metric(slot, request.method, 503, time.monotonic() - started, "ConnectError")
        return JSONResponse(
            status_code=503,
            content={"error": f"Cannot reach active slot: {upstream}", "active_slot": upstream},
            headers={"X-Request-ID": req_id},
        )
    except httpx.HTTPError as e:
        _record_metric(slot, request.method, 502, time.monotonic() - started, type(e).__name__)
        return JSONResponse(
            status_code=502,
            content={"error": f"Active slot failed: {type(e).__name__}", "active_slot": upstream},
            headers={"X-Request-ID": req_id},
        )

    resp_headers = {k: v for k, v in resp.headers.items() if k.lower() not in _STRIP_FROM_RESPONSE}
    resp_headers["X-Request-ID"] = req_id

    async def stream_body() -> AsyncIterator[bytes]:
        try:
            async for chunk in resp.aiter_bytes():
                yield chunk
        finally:
            await resp.aclose()
            _record_metric(slot, request.method, resp.status_code, time.monotonic() - started)

    return StreamingResponse(
        stream_body(),
        status_code=resp.status_code,
        headers=resp_headers,
    )


if __name__ == "__main__":
    import uvicorn
    port = int(os.getenv("ROUTER_PORT", "8080"))
    uvicorn.run("router:app", host="0.0.0.0", port=port, reload=False)
