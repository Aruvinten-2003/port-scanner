"""Local dashboard for the port scanner. Run with: python main.py"""
import json
import threading
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from scanner import scan, validate_input

ROOT = Path(__file__).resolve().parent
state_lock = threading.Lock()
state = {"status": "idle"}


def run_scan(target, start, end, workers, timeout):
    def update(values):
        with state_lock:
            state.update(values)
    try:
        result = scan(target, start, end, workers, timeout, update)
        with state_lock:
            state.update(result, status="complete")
    except Exception as exc:
        with state_lock:
            state.update(status="error", error=str(exc))


class Handler(BaseHTTPRequestHandler):
    def send(self, code, content, kind):
        self.send_response(code)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(content)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(content)

    def safe_request(self):
        host = self.headers.get("Host", "")
        expected = f"127.0.0.1:{self.server.server_port}"
        origin = self.headers.get("Origin")
        return host == expected and (not origin or origin == f"http://{expected}")

    def do_GET(self):
        if not self.safe_request():
            return self.send(403, b"Forbidden", "text/plain")
        if self.path == "/":
            return self.send(200, (ROOT / "dashboard.html").read_bytes(), "text/html; charset=utf-8")
        if self.path == "/api/status":
            with state_lock:
                content = json.dumps(state).encode()
            return self.send(200, content, "application/json")
        self.send(404, b"Not found", "text/plain")

    def do_POST(self):
        if not self.safe_request() or self.path != "/api/scan":
            return self.send(403, b"Forbidden", "text/plain")
        try:
            if self.headers.get_content_type() != "application/json":
                raise ValueError("Expected JSON input.")
            length = int(self.headers.get("Content-Length", "0"))
            if not 0 < length <= 4096:
                raise ValueError("Invalid request size.")
            data = json.loads(self.rfile.read(length))
            if not isinstance(data, dict) or data.get("authorized") is not True:
                raise ValueError("Confirm that you have permission to scan the target.")
            target = validate_input(data["target"], int(data["start"]), int(data["end"]), int(data["workers"]), float(data["timeout"]))
            start, end, workers, timeout = int(data["start"]), int(data["end"]), int(data["workers"]), float(data["timeout"])
            with state_lock:
                if state.get("status") == "running":
                    raise ValueError("A scan is already running.")
                state.clear()
                state.update(status="running", target=target, start=start, end=end, total=end-start+1, completed=0, open=0, closed=0, inconclusive=0)
            threading.Thread(target=run_scan, args=(target, start, end, workers, timeout), daemon=True).start()
            self.send(202, b'{"ok":true}', "application/json")
        except (ValueError, TypeError, KeyError, AttributeError, json.JSONDecodeError) as exc:
            self.send(400, json.dumps({"error": str(exc)}).encode(), "application/json")


if __name__ == "__main__":
    try:
        server = ThreadingHTTPServer(("127.0.0.1", 8765), Handler)
    except OSError as exc:
        print(f"Could not start the dashboard on 127.0.0.1:8765: {exc}\nClose any other program using that port and try again.", flush=True)
        raise SystemExit(1)
    url = f"http://127.0.0.1:{server.server_port}/"
    print(f"Port Scanner dashboard: {url}\nPress Ctrl+C to stop.", flush=True)
    webbrowser.open(url)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
