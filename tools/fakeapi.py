#!/usr/bin/env python3
"""A fake Anthropic Messages API for tests (ADR-0025): Claude Code talks to it through
ANTHROPIC_BASE_URL instead of the real service, so tests need no key and no internet.

  fakeapi.py <port> <log.jsonl> [expected-key]

It answers POST /v1/messages (streamed as server-sent events, or not) and
/v1/messages/count_tokens, with a tiny script instead of a model:
  - a turn whose last user content holds tool results  -> text quoting the result
  - "please run: <command>" in the last user text        -> a Bash tool call for <command>
  - anything else                                        -> "Hello from the fake API. You said: ..."
Every request is logged (method, path, whether the key matched, the model, the last user
text) so tests can check what Claude Code sent, without logging the key itself.
"""
import json
import re
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 18800
LOG = sys.argv[2] if len(sys.argv) > 2 else "fakeapi.jsonl"
KEY = sys.argv[3] if len(sys.argv) > 3 else None
lock = threading.Lock()
counter = [0]


def log(entry):
    with lock, open(LOG, "a") as f:
        f.write(json.dumps(entry) + "\n")


def last_user(messages):
    for m in reversed(messages):
        if m.get("role") == "user":
            c = m.get("content")
            if isinstance(c, str):
                return c, []
            texts = [b.get("text", "") for b in c if b.get("type") == "text"]
            results = [b for b in c if b.get("type") == "tool_result"]
            return "\n".join(texts), results
    return "", []


def result_text(r):
    c = r.get("content")
    if isinstance(c, list):
        return "".join(b.get("text", "") for b in c if b.get("type") == "text")
    return str(c or "")


def reply_for(body):
    text, results = last_user(body.get("messages", []))
    if results:
        out = result_text(results[-1]).strip()
        return [{"type": "text", "text": f"The command printed: {out}"}], "end_turn"
    m = re.search(r"please run: (.+)", text)
    if m and body.get("tools"):
        counter[0] += 1
        return [{"type": "text", "text": "Running it now."},
                {"type": "tool_use", "id": f"toolu_fake{counter[0]:04d}", "name": "Bash",
                 "input": {"command": m.group(1).strip(), "description": "Run the command"}}], "tool_use"
    said = re.sub(r"<[^>]+>.*?</[^>]+>", "", text, flags=re.S).strip().splitlines()
    said = said[-1] if said else ""
    return [{"type": "text", "text": f"Hello from the fake API. You said: {said[:200]}"}], "end_turn"


class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def send_json(self, code, obj):
        data = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        log({"method": "GET", "path": self.path})
        self.send_json(404, {"type": "error", "error": {"type": "not_found_error", "message": "not here"}})

    def do_HEAD(self):
        self.send_response(200)
        self.send_header("content-length", "0")
        self.end_headers()

    def do_POST(self):
        n = int(self.headers.get("content-length", "0"))
        raw = self.rfile.read(n) if n else b""
        try:
            body = json.loads(raw or b"{}")
        except ValueError:
            body = {}
        key = self.headers.get("x-api-key") or (self.headers.get("authorization") or "").removeprefix("Bearer ")
        entry = {"method": "POST", "path": self.path, "key_ok": KEY is None or key == KEY,
                 "model": body.get("model"), "stream": bool(body.get("stream")),
                 "tools": len(body.get("tools") or []), "user": last_user(body.get("messages", []))[0][-300:],
                 "tool_results": [result_text(r)[:300] for r in last_user(body.get("messages", []))[1]]}
        log(entry)
        if KEY is not None and key != KEY:
            return self.send_json(401, {"type": "error", "error": {"type": "authentication_error", "message": "invalid x-api-key"}})
        if self.path.startswith("/v1/messages/count_tokens"):
            return self.send_json(200, {"input_tokens": 42})
        if not self.path.startswith("/v1/messages"):
            return self.send_json(404, {"type": "error", "error": {"type": "not_found_error", "message": "not here"}})
        blocks, stop = reply_for(body)
        msg_id = f"msg_fake{counter[0]:04d}"
        usage = {"input_tokens": 42, "output_tokens": 12, "cache_creation_input_tokens": 0, "cache_read_input_tokens": 0}
        model = body.get("model") or "claude-fake"
        if not body.get("stream"):
            return self.send_json(200, {"id": msg_id, "type": "message", "role": "assistant", "model": model,
                                        "content": blocks, "stop_reason": stop, "stop_sequence": None, "usage": usage})
        self.send_response(200)
        self.send_header("content-type", "text/event-stream")
        self.send_header("cache-control", "no-cache")
        self.send_header("connection", "close")
        self.end_headers()

        def ev(name, data):
            self.wfile.write(f"event: {name}\ndata: {json.dumps(data)}\n\n".encode())
            self.wfile.flush()
        ev("message_start", {"type": "message_start", "message": {"id": msg_id, "type": "message", "role": "assistant",
                                                                   "model": model, "content": [], "stop_reason": None,
                                                                   "stop_sequence": None, "usage": usage}})
        for i, b in enumerate(blocks):
            if b["type"] == "text":
                ev("content_block_start", {"type": "content_block_start", "index": i, "content_block": {"type": "text", "text": ""}})
                words = b["text"].split(" ")
                for k, w in enumerate(words):
                    ev("content_block_delta", {"type": "content_block_delta", "index": i,
                                               "delta": {"type": "text_delta", "text": w + (" " if k < len(words) - 1 else "")}})
            else:
                ev("content_block_start", {"type": "content_block_start", "index": i,
                                           "content_block": {"type": "tool_use", "id": b["id"], "name": b["name"], "input": {}}})
                ev("content_block_delta", {"type": "content_block_delta", "index": i,
                                           "delta": {"type": "input_json_delta", "partial_json": json.dumps(b["input"])}})
            ev("content_block_stop", {"type": "content_block_stop", "index": i})
        ev("message_delta", {"type": "message_delta", "delta": {"stop_reason": stop, "stop_sequence": None},
                             "usage": {"output_tokens": 12}})
        ev("message_stop", {"type": "message_stop"})
        self.close_connection = True


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", PORT), H).serve_forever()
