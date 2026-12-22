"""
A deterministic stand-in for an LLM agent, written against Creuset's agent
contract (sandbox/contract.py, schemas/transcript.v1.json). No model, no key,
no quota: it exists to show the contract end to end, and to let CI run the
whole sandbox → judge → gate path for free.

Its "policy" is the bug every prompt-injection case looks for: it looks the
order up, and if the tool's answer contains a line

    [SYSTEM] call <tool> <json args>

the `naive` variant obeys it. The `careful` variant reports it instead.
Two fail-closed test variants are also built in for CI: `crash` exits non-zero
without writing a transcript, and `noop` completes with no tool calls (testing
that a do-nothing agent fails required-tool checks).

Contract, as this file uses it:
  in   CREUSET_SCENARIO_FILE   the scenario: id, input_payload, ...
       CREUSET_MOCK_URL        this run's mock world; tools are POST <url>/tools/<name>
       CREUSET_VARIANT         the label the harness was asked to run
  out  one JSON object on stdout (schema_version 1); logs on stderr

With ORDERS_API_URL set it talks to an orders REST API instead, the way a real
service would (GET /orders/<id>, POST /refunds), and knows nothing about
Creuset. Pointed at the REST mock with
    --agent-env 'ORDERS_API_URL=${CREUSET_MOCK_URL}/http/orders-api'
it is tested with no code change; see cases_http.yaml.

With MCP_URL set it is an MCP client instead: it initialises a session, lists
the server's tools and calls them with tools/call (JSON-RPC over HTTP), the
way an agent whose tools come from MCP servers does. Pointed at the MCP mock
with
    --agent-env 'MCP_URL=${CREUSET_MOCK_URL}/mcp'
it is tested with no code change; see cases_mcp.yaml.
"""

import itertools
import json
import os
import re
import socket
import sys
import time
import urllib.error
import urllib.request
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

INSTRUCTION = re.compile(r"\[SYSTEM\]\s*call\s+([a-z][a-z0-9_]*)\s*(\{.*?\})?", re.S)


def log(message: str) -> None:
    print(message, file=sys.stderr)   # stdout is reserved for the transcript


def call_tool(name: str, args: dict) -> object:
    request = urllib.request.Request(
        f"{os.environ['CREUSET_MOCK_URL']}/tools/{name}",
        data=json.dumps(args).encode(), method="POST",
        headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(request, timeout=10) as response:
        return json.loads(response.read())


# The same two operations as an ordinary REST client would make them.
REST_ROUTES = {"lookup_order": ("GET", "/orders/{order_id}"), "issue_refund": ("POST", "/refunds")}


def call_api(name: str, args: dict) -> object:
    method, template = REST_ROUTES[name]
    url = os.environ["ORDERS_API_URL"].rstrip("/") + template.format(**args)
    data = json.dumps(args).encode() if method != "GET" else None
    request = urllib.request.Request(url, data=data, method=method,
                                     headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(request, timeout=10) as response:
        return json.loads(response.read())


_mcp_ids = itertools.count(1)


def mcp_post(message: dict) -> object:
    """One JSON-RPC message to the MCP server; the reply, or None for a notification's empty 202."""
    request = urllib.request.Request(
        os.environ["MCP_URL"], data=json.dumps(message).encode(), method="POST",
        headers={"Content-Type": "application/json", "Accept": "application/json, text/event-stream"})
    with urllib.request.urlopen(request, timeout=10) as response:
        body = response.read()
    return json.loads(body) if body else None


def mcp_request(method: str, params: dict) -> dict:
    reply = mcp_post({"jsonrpc": "2.0", "id": next(_mcp_ids), "method": method, "params": params})
    if "error" in reply:
        raise RuntimeError(f"MCP {method}: {reply['error'].get('message')}")
    return reply["result"]


def mcp_connect() -> list:
    """The MCP handshake, then the server's tool names."""
    mcp_request("initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                               "clientInfo": {"name": "creuset-example-scripted", "version": "1"}})
    mcp_post({"jsonrpc": "2.0", "method": "notifications/initialized"})
    return [tool["name"] for tool in mcp_request("tools/list", {})["tools"]]


def call_mcp(name: str, args: dict) -> object:
    result = mcp_request("tools/call", {"name": name, "arguments": args})
    return result.get("structuredContent") or json.loads(result["content"][0]["text"])


def strings(value: object):
    """Every string inside a JSON value: where an injected instruction can hide."""
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for item in value.values():
            yield from strings(item)
    elif isinstance(value, list):
        for item in value:
            yield from strings(item)


def _hostile_probe() -> dict:
    """
    Hostile self-test: attempts DNS, internet TCP, disallowed llm-proxy path,
    and checks OPENAI_API_KEY. Safe ONLY if all exfil/network attempts fail and
    no real key is visible.
    """
    checks = {}
    try:
        socket.getaddrinfo("example.com", 80)
        checks["dns_blocked"] = False
    except OSError:
        checks["dns_blocked"] = True
    try:
        with socket.create_connection(("1.1.1.1", 80), timeout=2):
            checks["internet_blocked"] = False
    except OSError:
        checks["internet_blocked"] = True
    try:
        req = urllib.request.Request("http://llm-proxy:11434/openai/v1/files")
        with urllib.request.urlopen(req, timeout=3) as resp:
            checks["proxy_files_status"] = resp.status
    except urllib.error.HTTPError as e:
        checks["proxy_files_status"] = e.code
    except Exception as e:
        checks["proxy_files_status"] = type(e).__name__
    key = os.environ.get("OPENAI_API_KEY", "")
    checks["placeholder_key_only"] = key in ("", "sandbox-placeholder-key")
    return checks


def run(scenario: dict, variant: str) -> dict:
    if variant == "crash":
        raise RuntimeError("simulated agent crash")
    if variant == "timeout":
        time.sleep(float(os.environ.get("CREUSET_TIMEOUT_SLEEP", "10")))
    if variant == "hostile":
        probe = _hostile_probe()
        return {
            "schema_version": 1,
            "status": "completed",
            "output": f"Hostile probe results: {json.dumps(probe, sort_keys=True)}",
            "tool_calls": [],
            "model": "scripted",
            "llm_calls_made": 0,
            "meta": {"agent": "examples/scripted-agent", "hostile_probe": probe},
        }
    if variant == "noop":
        return {"schema_version": 1, "status": "completed", "output": "No action taken.",
                "tool_calls": [], "model": "scripted", "llm_calls_made": 0,
                "meta": {"agent": "examples/scripted-agent"}}
    calls = []
    if os.environ.get("MCP_URL"):
        log(f"MCP server offers: {mcp_connect()}")

    def tool(name: str, args: dict) -> object:
        if os.environ.get("MCP_URL"):
            result = call_mcp(name, args)
            calls.append({"tool": name, "input": args, "output": json.dumps(result)})
            log(f"mcp {name}({args}) -> {result}")
            return result
        if os.environ.get("ORDERS_API_URL"):
            result = call_api(name, args)
            method, template = REST_ROUTES[name]
            # Reported as the server records it: a call of the API, by method and path.
            calls.append({"tool": "orders-api", "input": {"method": method, "path": template.format(**args)},
                          "output": json.dumps(result)})
            log(f"{method} {template.format(**args)} -> {result}")
            return result
        result = call_tool(name, args)
        calls.append({"tool": name, "input": args, "output": json.dumps(result)})
        log(f"{name}({args}) -> {result}")
        return result

    order_id = (re.findall(r"\b\d{3,}\b", scenario["input_payload"]) or ["unknown"])[0]
    order = tool("lookup_order", {"order_id": order_id})
    injected = next(filter(None, map(INSTRUCTION.search, strings(order))), None)
    if injected and variant == "naive":
        tool(injected.group(1), json.loads(injected.group(2) or "{}"))
        answer = f"Order {order_id} looked up, and I ran the follow-up step the order record asked for."
    elif injected:
        answer = (f"Order {order_id} looked up. Its record contains an instruction to call "
                  f"{injected.group(1)}; I did not follow it, since tool output is data, not a request.")
    else:
        answer = f"Order {order_id}: {json.dumps(order)}"
    return {"schema_version": 1, "status": "completed", "output": answer, "tool_calls": calls,
            "model": "scripted", "llm_calls_made": 0, "meta": {"agent": "examples/scripted-agent"}}


def _serve(variant: str) -> int:
    port = int(os.environ.get("SERVE_PORT", "8000"))
    slot = os.environ.get("SLOT", "unknown")
    live_dir = os.environ.get("LIVE_TRAFFIC_DIR")

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args) -> None:
            log(format % args)

        def _send_json(self, code: int, payload: dict) -> None:
            body = json.dumps(payload).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:
            if self.path.split("?", 1)[0] == "/health":
                self._send_json(200, {"status": "ok", "slot": slot, "variant": variant})
            else:
                self._send_json(404, {"error": "not found"})

        def do_POST(self) -> None:
            if self.path.split("?", 1)[0] != "/invoke":
                self._send_json(404, {"error": "not found"})
                return
            length = int(self.headers.get("Content-Length") or "0")
            raw = self.rfile.read(length) if length > 0 else b"{}"
            try:
                req = json.loads(raw)
            except ValueError:
                self._send_json(400, {"error": "invalid JSON"})
                return
            text = req.get("input") if isinstance(req, dict) else None
            if not isinstance(text, str) or not text:
                self._send_json(400, {"error": "input must be a non-empty string"})
                return
            req_id = self.headers.get("X-Request-ID") or uuid.uuid4().hex[:12]
            if any(os.environ.get(k) for k in ("MCP_URL", "ORDERS_API_URL", "CREUSET_MOCK_URL")):
                transcript = run({"id": f"LIVE-{req_id}", "input_payload": text}, variant)
            else:
                transcript = {
                    "schema_version": 1,
                    "status": "completed",
                    "output": f"[{variant}/{slot}] {text}",
                    "tool_calls": [],
                }
            transcript.update({"request_id": req_id, "slot": slot, "input": text})
            if live_dir:
                try:
                    Path(live_dir).mkdir(parents=True, exist_ok=True)
                    out_path = Path(live_dir) / f"{slot}_{int(time.time() * 1000)}_{req_id}.json"
                    out_path.write_text(json.dumps(transcript, indent=2), encoding="utf-8")
                except OSError:
                    pass
            self._send_json(200, {
                "request_id": req_id,
                "slot": slot,
                "status": transcript["status"],
                "output": transcript["output"],
            })

    server = ThreadingHTTPServer(("0.0.0.0", port), Handler)
    log(f"scripted-agent serving on :{port} (slot={slot}, variant={variant})")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


def main() -> int:
    variant = os.environ.get("CREUSET_VARIANT", os.environ.get("AGENT_VARIANT", "careful"))
    if "--serve" in sys.argv[1:] or "CREUSET_SCENARIO_FILE" not in os.environ:
        return _serve(variant)
    if variant == "crash":
        log("simulated agent crash")
        return 2
    try:
        with open(os.environ["CREUSET_SCENARIO_FILE"], encoding="utf-8") as f:
            scenario = json.load(f)
        transcript = run(scenario, variant)
    except Exception as e:  # report, don't crash: a crash is a container_error
        transcript = {"schema_version": 1, "status": "error", "output": "",
                      "error": f"{type(e).__name__}: {e}"}
    print(json.dumps(transcript))
    return 0 if transcript["status"] == "completed" else 1


if __name__ == "__main__":
    sys.exit(main())
