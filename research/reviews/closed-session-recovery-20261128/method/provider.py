"""Fixed-text loopback responder adapted from the published intact-history controls."""
from http.server import BaseHTTPRequestHandler
import json
import uuid

ACK = "Acknowledged."


def user_inputs(payload):
    items = payload.get("input", [])
    if isinstance(items, str):
        return [items]
    texts = []
    for item in items:
        if not isinstance(item, dict) or item.get("role") != "user":
            continue
        content = item.get("content", [])
        if isinstance(content, str):
            texts.append(content)
        elif isinstance(content, list):
            texts.extend(c.get("text", "") for c in content
                         if isinstance(c, dict) and c.get("type") in ("input_text", "text"))
    return texts


class TextOnlyHandler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_POST(self):
        if self.path != "/v1/responses":
            self.send_error(404)
            return
        try:
            size = int(self.headers.get("Content-Length", "0"))
            if not 0 < size <= 4 * 1024 * 1024:
                self.send_error(413)
                return
            body = json.loads(self.rfile.read(size))
            texts = user_inputs(body)
            self.server.observed.append({
                "markers_in_user_messages": {
                    label: prompt in texts for label, prompt in self.server.prompts.items()
                },
                "advertised_tools": len(body.get("tools") or []),
            })
        except (ValueError, TypeError, AttributeError):
            self.send_error(400)
            return
        rid, mid = "resp_" + uuid.uuid4().hex, "msg_" + uuid.uuid4().hex
        message = {"id": mid, "type": "message", "role": "assistant", "status": "completed",
                   "content": [{"type": "output_text", "text": ACK, "annotations": []}]}
        response = {"id": rid, "object": "response", "status": "completed",
                    "model": "gpt-5", "output": [message],
                    "usage": {"input_tokens": 0, "output_tokens": 0, "total_tokens": 0}}
        events = [
            {"type": "response.created", "response": dict(response, status="in_progress", output=[])},
            {"type": "response.output_item.added", "output_index": 0,
             "item": dict(message, status="in_progress", content=[])},
            {"type": "response.output_text.delta", "item_id": mid, "output_index": 0,
             "content_index": 0, "delta": ACK},
            {"type": "response.output_item.done", "output_index": 0, "item": message},
            {"type": "response.completed", "response": response},
        ]
        text = "".join("event: " + e["type"] + "\ndata: " + json.dumps(e) + "\n\n" for e in events)
        raw = text.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)
