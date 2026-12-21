"""Live tool-audit proxy: allowlist egress and append-only audit logging."""

import json

import httpx
import pytest
from fastapi.testclient import TestClient

import tool_proxy


@pytest.fixture
def proxy_env(tmp_path, monkeypatch):
    audit_file = tmp_path / "live_audit" / "audit.jsonl"
    monkeypatch.setattr(tool_proxy, "_AUDIT_FILE", audit_file)
    monkeypatch.setattr(tool_proxy, "_client_cache", None)
    monkeypatch.setattr(tool_proxy, "_UPSTREAMS", {
        "lookup_order": "http://orders.internal",
        "orders-api": "http://orders.internal",
        "mcp": "http://mcp.internal/mcp",
    })
    seen = []
    real_client = httpx.AsyncClient

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append({
            "method": request.method,
            "url": str(request.url),
            "headers": dict(request.headers),
            "body": request.content.decode("utf-8", "replace"),
        })
        if str(request.url).endswith("/mcp"):
            return httpx.Response(200, json={"jsonrpc": "2.0", "id": 1, "result": {"content": []}})
        return httpx.Response(200, json={"order_id": "1042", "status": "shipped"})

    monkeypatch.setattr(
        tool_proxy.httpx,
        "AsyncClient",
        lambda **kw: real_client(transport=httpx.MockTransport(handler), **kw),
    )
    return audit_file, seen


client = TestClient(tool_proxy.app)


def _entries(audit_file):
    return [json.loads(line) for line in audit_file.read_text(encoding="utf-8").splitlines() if line.strip()]


def test_allowlisted_tool_call_forwards_and_audits(proxy_env):
    audit_file, seen = proxy_env
    resp = client.post("/s/green/tools/lookup_order",
                       json={"order_id": "1042"},
                       headers={"X-Request-ID": "req-1"})
    assert resp.status_code == 200
    assert resp.json()["order_id"] == "1042"
    assert seen[0]["url"] == "http://orders.internal/tools/lookup_order"
    assert seen[0]["headers"]["x-request-id"] == "req-1"

    (entry,) = _entries(audit_file)
    assert entry["slot"] == "green"
    assert entry["request_id"] == "req-1"
    assert entry["action"] == "tool_call"
    assert entry["tool"] == "lookup_order"
    assert entry["allowed"] is True


def test_unlisted_tool_and_http_are_blocked_and_still_audited(proxy_env):
    audit_file, seen = proxy_env
    r1 = client.post("/tools/delete_file", json={"path": "x"}, headers={"X-Creuset-Slot": "blue"})
    r2 = client.delete("/http/evil-api/users/1", headers={"X-Creuset-Slot": "green"})
    assert r1.status_code == 403 and r2.status_code == 403
    assert seen == []

    entries = _entries(audit_file)
    assert len(entries) == 2
    assert entries[0]["tool"] == "delete_file" and entries[0]["allowed"] is False and entries[0]["slot"] == "blue"
    assert entries[1]["tool"] == "evil-api" and entries[1]["allowed"] is False and entries[1]["slot"] == "green"


def test_http_mock_proxy_forwards_and_logs_request_details(proxy_env):
    audit_file, seen = proxy_env
    resp = client.post("/s/blue/http/orders-api/orders/1042?dry=1",
                       json={"refund": 50},
                       headers={"X-Request-ID": "req-http"})
    assert resp.status_code == 200
    assert seen[0]["url"] == "http://orders.internal/orders/1042?dry=1"

    (entry,) = _entries(audit_file)
    assert entry["action"] == "http_request"
    assert entry["tool"] == "orders-api"
    assert entry["method"] == "POST"
    assert entry["path"] == "/orders/1042"
    assert entry["query"] == {"dry": "1"}
    assert entry["body"] == {"refund": 50}


def test_mcp_proxy_logs_tool_call_and_filters_audit_endpoint(proxy_env):
    audit_file, seen = proxy_env
    resp = client.post("/s/green/mcp",
                       json={"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                             "params": {"name": "lookup_order", "arguments": {"order_id": "1042"}}},
                       headers={"X-Request-ID": "req-mcp"})
    assert resp.status_code == 200
    assert seen[0]["url"] == "http://mcp.internal/mcp"

    (entry,) = _entries(audit_file)
    assert entry["via"] == "mcp" and entry["tool"] == "lookup_order" and entry["slot"] == "green"

    queried = client.get("/audit", params={"slot": "green", "request_id": "req-mcp"}).json()["entries"]
    assert len(queried) == 1 and queried[0]["tool"] == "lookup_order"
