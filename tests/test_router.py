"""Blue/green router: never guess which slot is live, never relay hop-by-hop headers."""

import json
import sys

import httpx
import pytest
from fastapi.testclient import TestClient

import router
import switch
from conftest import ROOT, load_module


@pytest.fixture
def state(tmp_path, monkeypatch):
    path = tmp_path / "state.json"
    monkeypatch.setattr(router, "_STATE_FILE", path)
    monkeypatch.setattr(router, "_state_cache", None)
    return path


@pytest.fixture(autouse=True)
def reset_router_caches(monkeypatch):
    monkeypatch.setattr(router, "_state_cache", None)
    monkeypatch.setattr(router, "_client_cache", None)
    monkeypatch.setattr(router, "_ROUTER_API_KEY", "")
    monkeypatch.setattr(router, "_req_counts", {})
    monkeypatch.setattr(router, "_err_counts", {})
    monkeypatch.setattr(router, "_latency_sum", {"blue": 0.0, "green": 0.0, "none": 0.0})
    monkeypatch.setattr(router, "_latency_count", {"blue": 0, "green": 0, "none": 0})


@pytest.fixture
def upstream(monkeypatch):
    """Capture what the router sends to the slot and answer with set headers."""
    seen = {"client_builds": 0}
    real_client = httpx.AsyncClient

    def handler(request: httpx.Request) -> httpx.Response:
        seen["url"] = str(request.url)
        seen["headers"] = dict(request.headers)
        if "raise" in seen:
            raise seen["raise"]
        if "response" in seen:
            return seen["response"](request)
        return httpx.Response(200, json={"ok": True},
                              headers={"Connection": "close", "Keep-Alive": "timeout=5",
                                       "X-Slot": "green"})

    def make_client(**kw):
        seen["client_builds"] += 1
        seen["client_kwargs"] = kw
        return real_client(transport=httpx.MockTransport(handler), **kw)

    monkeypatch.setattr(router.httpx, "AsyncClient", make_client)
    return seen


client = TestClient(router.app)


def test_missing_state_defaults_to_blue(state):
    assert client.get("/health").json()["active_slot"] == "blue"


@pytest.mark.parametrize("content", ['{"active": "gre', '["green"]', '{"active": "purple"}'])
def test_unusable_state_fails_closed(state, upstream, content):
    state.write_text(content)
    assert client.get("/health").status_code == 503
    assert client.post("/invoke", json={"input": "hi"}).status_code == 503
    assert "url" not in upstream  # nothing was forwarded anywhere


def test_proxies_to_active_slot_without_hop_by_hop_headers(state, upstream):
    state.write_text(json.dumps({"active": "green"}))
    resp = client.post("/invoke?x=1", json={"input": "hi"},
                       headers={"Connection": "keep-alive, X-Secret", "TE": "trailers"})
    assert resp.status_code == 200 and resp.json() == {"ok": True}
    assert upstream["url"] == "http://agent-green:8000/invoke?x=1"
    assert "te" not in upstream["headers"]
    assert resp.headers["x-slot"] == "green"
    assert "keep-alive" not in resp.headers


def test_oversized_body_rejected(state, upstream, monkeypatch):
    monkeypatch.setattr(router, "_MAX_BODY_BYTES", 10)
    resp = client.post("/invoke", content=b"x" * 100)
    assert resp.status_code == 413
    assert "url" not in upstream


# ── Configuration ────────────────────────────────────────────────────────────

def test_state_file_env_wins_over_state_dir(tmp_path):
    # Compose sets STATE_FILE to the container's read-only mount; nothing else
    # in the environment may redirect a running router away from it.
    env = {"STATE_FILE": "/app/state/state.json", "CREUSET_STATE_DIR": str(tmp_path)}
    assert router._state_file_from(env).as_posix() == "/app/state/state.json"


@pytest.mark.parametrize("state_file", [None, ""])
def test_state_dir_env_is_honoured_without_state_file(tmp_path, state_file):
    env = {"CREUSET_STATE_DIR": str(tmp_path)}
    if state_file is not None:
        env["STATE_FILE"] = state_file
    assert router._state_file_from(env) == tmp_path / "state.json"


def test_default_state_file_is_deploy_state():
    assert router._state_file_from({}) == ROOT / "deploy" / "state" / "state.json"


def test_router_and_switch_agree_on_a_relative_state_dir():
    """Otherwise switch.py would write one file while a host router read another."""
    env = {"CREUSET_STATE_DIR": "tmp/demo"}
    assert router._state_file_from(env) == switch._state_dir_from(env) / "state.json"


def test_env_is_read_at_import(tmp_path, monkeypatch):
    # STATE_FILE set but empty, so a developer's .env cannot fill it in.
    monkeypatch.setenv("STATE_FILE", "")
    monkeypatch.setenv("CREUSET_STATE_DIR", str(tmp_path))
    monkeypatch.setenv("ROUTER_UPSTREAM_TIMEOUT", "12.5")
    try:
        fresh = load_module("router_env_probe", ROOT / "deploy" / "router.py")
    finally:
        sys.modules.pop("router_env_probe", None)
    assert fresh._STATE_FILE == tmp_path / "state.json"
    assert fresh._UPSTREAM_TIMEOUT == 12.5


@pytest.mark.parametrize("raw, expected", [(None, 30.0), ("", 30.0), ("90", 90.0), (" 0.5 ", 0.5)])
def test_upstream_timeout_parsing(raw, expected):
    env = {} if raw is None else {"ROUTER_UPSTREAM_TIMEOUT": raw}
    assert router._upstream_timeout_from(env) == expected


@pytest.mark.parametrize("raw", ["0", "-1", "abc", "nan", "inf", "30s"])
def test_unusable_upstream_timeout_refuses_to_start(raw):
    with pytest.raises(ValueError, match="ROUTER_UPSTREAM_TIMEOUT"):
        router._upstream_timeout_from({"ROUTER_UPSTREAM_TIMEOUT": raw})


def test_proxy_uses_the_configured_upstream_timeout(state, upstream, monkeypatch):
    monkeypatch.setattr(router, "_UPSTREAM_TIMEOUT", 120.0)
    assert client.post("/invoke", json={"input": "hi"}).status_code == 200
    assert upstream["client_kwargs"]["timeout"] == 120.0


def test_upstream_timeout_is_a_502_not_a_traceback(state, upstream):
    upstream["raise"] = httpx.ReadTimeout("slow slot")
    resp = client.post("/invoke", json={"input": "hi"})
    assert resp.status_code == 502
    assert "ReadTimeout" in resp.json()["error"]


# ── Phase 2: pooling, streaming, stat cache, auth, request IDs, metrics ──────

def test_pooled_client_is_reused_across_requests(state, upstream):
    assert client.post("/invoke", json={"input": "one"}).status_code == 200
    assert client.post("/invoke", json={"input": "two"}).status_code == 200
    assert upstream["client_builds"] == 1


def test_streaming_response_passes_through(state, upstream):
    class SSEStream(httpx.AsyncByteStream):
        async def __aiter__(self):
            yield b"data: chunk1\n\n"
            yield b"data: chunk2\n\n"

    upstream["response"] = lambda _req: httpx.Response(
        200, stream=SSEStream(), headers={"Content-Type": "text/event-stream"},
    )
    resp = client.post("/invoke", json={"input": "stream"})
    assert resp.status_code == 200
    assert resp.headers["content-type"].startswith("text/event-stream")
    assert resp.text == "data: chunk1\n\ndata: chunk2\n\n"


def test_state_stat_cache_avoids_reread_until_file_changes(state, monkeypatch):
    state.write_text(json.dumps({"active": "blue"}))
    reads = 0
    real_read_text = type(state).read_text

    def counted_read(self, *args, **kwargs):
        nonlocal reads
        if self == state:
            reads += 1
        return real_read_text(self, *args, **kwargs)

    monkeypatch.setattr(type(state), "read_text", counted_read)
    assert router._read_state()["active"] == "blue"
    assert router._read_state()["active"] == "blue"
    assert reads == 1

    state.write_text(json.dumps({"active": "green"}))
    assert router._read_state()["active"] == "green"
    assert reads == 2


def test_router_api_key_protects_proxy_state_and_metrics(state, upstream, monkeypatch):
    monkeypatch.setattr(router, "_ROUTER_API_KEY", "secret-token")
    assert client.get("/health").status_code == 200
    assert client.get("/router/state").status_code == 401
    assert client.get("/metrics").status_code == 401
    assert client.post("/invoke", json={"input": "hi"}).status_code == 401

    assert client.post("/invoke", json={"input": "hi"},
                       headers={"Authorization": "Bearer secret-token"}).status_code == 200
    assert client.get("/router/state", headers={"X-API-Key": "secret-token"}).status_code == 200
    assert client.get("/metrics", headers={"Authorization": "Bearer secret-token"}).status_code == 200


def test_request_id_propagated_or_generated(state, upstream):
    resp = client.post("/invoke", json={"input": "hi"}, headers={"X-Request-ID": "req-abc_123"})
    assert resp.headers["x-request-id"] == "req-abc_123"
    assert upstream["headers"]["x-request-id"] == "req-abc_123"

    # Invalid request id is replaced with a safe generated one.
    resp2 = client.post("/invoke", json={"input": "hi"}, headers={"X-Request-ID": "bad id spaces"})
    generated = resp2.headers["x-request-id"]
    assert generated and generated != "bad id spaces"
    assert upstream["headers"]["x-request-id"] == generated


def test_metrics_reports_active_slot_requests_and_errors(state, upstream):
    state.write_text(json.dumps({"active": "green"}))
    assert client.post("/invoke", json={"input": "ok"}).status_code == 200
    upstream["raise"] = httpx.ReadTimeout("slow")
    assert client.post("/invoke", json={"input": "slow"}).status_code == 502

    body = client.get("/metrics").text
    assert 'creuset_router_active_slot{slot="green"} 1' in body
    assert 'creuset_router_requests_total{slot="green",method="POST",status="200"} 1' in body
    assert 'creuset_router_requests_total{slot="green",method="POST",status="502"} 1' in body
    assert 'creuset_router_errors_total{slot="green",kind="ReadTimeout"} 1' in body
