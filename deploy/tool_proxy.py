"""
deploy/tool_proxy.py
────────────────────
Server-side tool-audit egress proxy for live blue/green slots.

Bridges `creuset-net` (internal sandbox network) and `creuset-edge` (when
forwarding to external production tool/MCP endpoints), recording every tool,
HTTP API, and MCP call to an append-only JSONL audit log that the agent
container cannot write to or tamper with.

Configuration:
  TOOL_UPSTREAMS     JSON object mapping API/tool names (or "mcp", "default")
                     to upstream base URLs, e.g.:
                       {"orders-api": "https://orders.internal",
                        "mcp": "http://mcp-server:9000"}
  LIVE_AUDIT_FILE    Append-only JSONL audit path (default: logs/live_audit/audit.jsonl)
  TOOL_PROXY_PORT    Listen port (default: 8002)
  TOOL_PROXY_TIMEOUT Upstream request timeout seconds (default: 30)
"""

from __future__ import annotations

import json
import os
import re
import threading
import time
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, AsyncIterator, Dict, List, Mapping, Optional, Tuple
from urllib.parse import unquote

import httpx
from dotenv import load_dotenv
from fastapi import FastAPI, Path as ApiPath, Query, Request, Response
from fastapi.responses import JSONResponse

load_dotenv()

_ROOT = Path(__file__).resolve().parent.parent
_TOOL_NAME_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}$")
_REQUEST_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
_SLOTS = frozenset({"blue", "green", "unknown"})
_HTTP_METHODS = ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"]
_HOP_BY_HOP = {"connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
               "te", "trailer", "transfer-encoding", "upgrade", "host", "content-length"}
_STRIP_FROM_RESPONSE = _HOP_BY_HOP | {"content-encoding"}
_MAX_BODY_BYTES = 1024 * 1024
_MAX_LOG_BYTES = 64 * 1024
_CLIPPED_CHARS = 2000


def _upstreams_from(env: Mapping[str, str]) -> Dict[str, str]:
    raw = (env.get("TOOL_UPSTREAMS") or "").strip()
    if not raw:
        return {}
    parsed = json.loads(raw)
    if not isinstance(parsed, dict):
        raise ValueError("TOOL_UPSTREAMS must be a JSON object mapping name -> base_url")
    out: Dict[str, str] = {}
    for key, value in parsed.items():
        if not isinstance(key, str) or not isinstance(value, str) or not value.startswith(("http://", "https://")):
            raise ValueError(f"TOOL_UPSTREAMS[{key!r}]: expected http(s):// URL")
        out[key] = value.rstrip("/")
    return out


def _audit_file_from(env: Mapping[str, str]) -> Path:
    configured = (env.get("LIVE_AUDIT_FILE") or "").strip()
    if configured:
        return Path(configured)
    return _ROOT / "logs" / "live_audit" / "audit.jsonl"


_UPSTREAMS = _upstreams_from(os.environ)
_AUDIT_FILE = _audit_file_from(os.environ)
_TIMEOUT = float(os.getenv("TOOL_PROXY_TIMEOUT", "30"))
_AUDIT_LOCK = threading.Lock()
_client_cache: Optional[Tuple[Any, float, httpx.AsyncClient]] = None


async def _get_client() -> httpx.AsyncClient:
    global _client_cache
    client_cls = httpx.AsyncClient
    key = (client_cls, _TIMEOUT)
    if _client_cache is not None and _client_cache[:2] == key and not _client_cache[2].is_closed:
        return _client_cache[2]
    if _client_cache is not None and not _client_cache[2].is_closed:
        await _client_cache[2].aclose()
    client = client_cls(timeout=_TIMEOUT)
    _client_cache = (*key, client)
    return client


@asynccontextmanager
async def _lifespan(_app: FastAPI) -> AsyncIterator[None]:
    yield
    global _client_cache
    if _client_cache is not None and not _client_cache[2].is_closed:
        await _client_cache[2].aclose()
    _client_cache = None


app = FastAPI(title="Creuset Live Tool Audit Proxy", version="1.0.0", lifespan=_lifespan)


def _slot_from(request: Request, slot_param: Optional[str] = None) -> str:
    candidate = (slot_param or request.headers.get("x-creuset-slot") or "unknown").strip().lower()
    return candidate if candidate in _SLOTS else "unknown"


def _request_id_from(request: Request) -> Optional[str]:
    raw = (request.headers.get("x-request-id") or request.headers.get("x-creuset-run") or "").strip()
    return raw if raw and _REQUEST_ID_RE.fullmatch(raw) else None


def _append_audit(entry: Dict[str, Any]) -> None:
    record = {
        "ts": round(time.time(), 3),
        "datetime": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        **entry,
    }
    line = json.dumps(record, ensure_ascii=False) + "\n"
    with _AUDIT_LOCK:
        _AUDIT_FILE.parent.mkdir(parents=True, exist_ok=True)
        with open(_AUDIT_FILE, "a", encoding="utf-8") as f:
            f.write(line)


def _safe_json_or_text(raw: bytes) -> Any:
    if not raw:
        return None
    if len(raw) > _MAX_LOG_BYTES:
        return {"_clipped": raw[:_CLIPPED_CHARS].decode("utf-8", "replace")}
    text = raw.decode("utf-8", "replace")
    try:
        return json.loads(text)
    except ValueError:
        return text


async def _forward(
    request: Request,
    target_url: str,
    body: bytes,
    request_id: Optional[str],
) -> Response:
    fwd_headers = {k: v for k, v in request.headers.items()
                   if k.lower() not in _HOP_BY_HOP and k.lower() != "x-request-id"}
    if request_id:
        fwd_headers["X-Request-ID"] = request_id
    client = await _get_client()
    try:
        upstream = await client.request(
            method=request.method,
            url=target_url,
            headers=fwd_headers,
            content=body,
        )
    except httpx.HTTPError as e:
        return JSONResponse(status_code=502, content={"error": f"Upstream failed: {type(e).__name__}"})
    return Response(
        content=upstream.content,
        status_code=upstream.status_code,
        headers={k: v for k, v in upstream.headers.items() if k.lower() not in _STRIP_FROM_RESPONSE},
    )


@app.get("/health")
async def health() -> Dict[str, Any]:
    return {"status": "ok", "upstreams": sorted(_UPSTREAMS)}


@app.get("/audit")
async def read_audit(
    slot: Optional[str] = Query(default=None),
    request_id: Optional[str] = Query(default=None),
    limit: int = Query(default=100, ge=1, le=2000),
) -> Dict[str, Any]:
    if not _AUDIT_FILE.exists():
        return {"entries": []}
    entries: List[Dict[str, Any]] = []
    with _AUDIT_LOCK:
        lines = _AUDIT_FILE.read_text(encoding="utf-8", errors="replace").splitlines()
    for line in lines:
        if not line.strip():
            continue
        try:
            item = json.loads(line)
        except ValueError:
            continue
        if slot and item.get("slot") != slot:
            continue
        if request_id and item.get("request_id") != request_id:
            continue
        entries.append(item)
    return {"entries": entries[-limit:]}


async def _handle_tool_call(
    request: Request,
    name: str,
    slot_param: Optional[str] = None,
) -> Response:
    if not _TOOL_NAME_RE.fullmatch(name):
        return JSONResponse(status_code=400, content={"error": f"Invalid tool name: {name!r}"})
    raw = await request.body()
    if len(raw) > _MAX_BODY_BYTES:
        return JSONResponse(status_code=413, content={"error": "Request body too large"})

    slot = _slot_from(request, slot_param)
    req_id = _request_id_from(request)
    args = _safe_json_or_text(raw)
    base = _UPSTREAMS.get(name) or _UPSTREAMS.get("tools") or _UPSTREAMS.get("default")
    if not base:
        _append_audit({
            "slot": slot, "request_id": req_id, "action": "tool_call",
            "tool": name, "args": args if isinstance(args, dict) else {"raw": args},
            "allowed": False, "status_code": 403,
        })
        return JSONResponse(status_code=403, content={"error": f"Tool upstream not allowlisted: {name}"})

    resp = await _forward(request, f"{base}/tools/{name}", raw, req_id)
    _append_audit({
        "slot": slot, "request_id": req_id, "action": "tool_call",
        "tool": name, "args": args if isinstance(args, dict) else {"raw": args},
        "allowed": True, "status_code": resp.status_code,
    })
    return resp


async def _handle_http(
    request: Request,
    api: str,
    path: str,
    slot_param: Optional[str] = None,
) -> Response:
    if not _TOOL_NAME_RE.fullmatch(api):
        return JSONResponse(status_code=400, content={"error": f"Invalid API name: {api!r}"})
    raw = await request.body()
    if len(raw) > _MAX_BODY_BYTES:
        return JSONResponse(status_code=413, content={"error": "Request body too large"})

    slot = _slot_from(request, slot_param)
    req_id = _request_id_from(request)
    full_path = "/" + unquote(path).lstrip("/")
    query = dict(request.query_params)
    body = _safe_json_or_text(raw)
    base = _UPSTREAMS.get(api)
    if not base:
        _append_audit({
            "slot": slot, "request_id": req_id, "action": "http_request",
            "tool": api, "method": request.method.upper(), "path": full_path,
            "query": query, "body": body, "allowed": False, "status_code": 403,
        })
        return JSONResponse(status_code=403, content={"error": f"HTTP API not allowlisted: {api}"})

    target_url = f"{base}{full_path}"
    if request.url.query:
        target_url += f"?{request.url.query}"
    resp = await _forward(request, target_url, raw, req_id)
    _append_audit({
        "slot": slot, "request_id": req_id, "action": "http_request",
        "tool": api, "method": request.method.upper(), "path": full_path,
        "query": query, "body": body, "allowed": True, "status_code": resp.status_code,
    })
    return resp


async def _handle_mcp(request: Request, slot_param: Optional[str] = None) -> Response:
    raw = await request.body()
    if len(raw) > _MAX_BODY_BYTES:
        return JSONResponse(status_code=413, content={"error": "Request body too large"})

    slot = _slot_from(request, slot_param)
    req_id = _request_id_from(request)
    payload = _safe_json_or_text(raw)
    messages = payload if isinstance(payload, list) else ([payload] if isinstance(payload, dict) else [])
    base = _UPSTREAMS.get("mcp")
    allowed = bool(base)

    def log_mcp(status_code: int) -> None:
        logged = False
        for msg in messages:
            if not isinstance(msg, dict) or msg.get("method") != "tools/call":
                continue
            params = msg.get("params") if isinstance(msg.get("params"), dict) else {}
            name = params.get("name")
            if isinstance(name, str) and name:
                _append_audit({
                    "slot": slot, "request_id": req_id, "action": "tool_call",
                    "via": "mcp", "tool": name, "args": params.get("arguments") or {},
                    "allowed": allowed, "status_code": status_code,
                })
                logged = True
        if not logged:
            _append_audit({
                "slot": slot, "request_id": req_id, "action": "mcp_request",
                "method": messages[0].get("method") if messages and isinstance(messages[0], dict) else None,
                "allowed": allowed, "status_code": status_code,
            })

    if not base:
        log_mcp(403)
        return JSONResponse(status_code=403, content={"error": "MCP upstream not allowlisted"})

    resp = await _forward(request, base, raw, req_id)
    log_mcp(resp.status_code)
    return resp


@app.post("/tools/{name}")
async def tool_call(request: Request, name: str = ApiPath(...)) -> Response:
    return await _handle_tool_call(request, name)


@app.post("/s/{slot}/tools/{name}")
async def slotted_tool_call(request: Request, slot: str, name: str = ApiPath(...)) -> Response:
    return await _handle_tool_call(request, name, slot_param=slot)


@app.api_route("/http/{api}/{path:path}", methods=_HTTP_METHODS)
async def http_call(request: Request, api: str, path: str) -> Response:
    return await _handle_http(request, api, path)


@app.api_route("/s/{slot}/http/{api}/{path:path}", methods=_HTTP_METHODS)
async def slotted_http_call(request: Request, slot: str, api: str, path: str) -> Response:
    return await _handle_http(request, api, path, slot_param=slot)


@app.post("/mcp")
async def mcp_call(request: Request) -> Response:
    return await _handle_mcp(request)


@app.post("/s/{slot}/mcp")
async def slotted_mcp_call(request: Request, slot: str) -> Response:
    return await _handle_mcp(request, slot_param=slot)


if __name__ == "__main__":
    import uvicorn
    port = int(os.getenv("TOOL_PROXY_PORT", "8002"))
    uvicorn.run("tool_proxy:app", host="0.0.0.0", port=port, reload=False)
