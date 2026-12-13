import http.client
import json
import socket
import threading
import time
import unittest
from unittest.mock import patch

from main import Handler, ThreadingHTTPServer
from scanner import scan, validate_input


class ScannerTests(unittest.TestCase):
    def test_validation(self):
        for values in [("invalid", 1, 2, 2, 0.2), ("127.0.0.1", 0, 2, 2, 0.2),
                ("127.0.0.1", 3, 2, 2, 0.2), ("127.0.0.1", 1, 2, 101, 0.2)]:
            with self.assertRaises(ValueError):
                validate_input(*values)

    def test_banner_and_refused_port(self):
        listener = socket.socket()
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        port = listener.getsockname()[1]
        def serve():
            conn, _ = listener.accept()
            with conn:
                conn.sendall(b"TEST service\r\n")
            listener.close()
        thread = threading.Thread(target=serve)
        thread.start()
        result = scan("127.0.0.1", port, port, 1, 0.2, lambda _: None)
        thread.join()
        self.assertEqual(result["results"], [{"port": port, "banner": "TEST service"}])
        # The sandbox can turn a real refusal into a timeout; simulate the
        # refusal to verify that it is classified separately.
        with patch("scanner.socket.socket") as socket_factory:
            socket_factory.return_value.__enter__.return_value.connect.side_effect = ConnectionRefusedError()
            result = scan("127.0.0.1", port, port, 1, 0.2, lambda _: None)
        self.assertEqual(result["closed"], 1)

    def test_no_banner(self):
        listener = socket.socket()
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        port = listener.getsockname()[1]
        def serve():
            conn, _ = listener.accept()
            with conn:
                time.sleep(0.3)
            listener.close()
        thread = threading.Thread(target=serve)
        thread.start()
        result = scan("127.0.0.1", port, port, 1, 0.1, lambda _: None)
        thread.join()
        self.assertEqual(result["results"][0]["banner"], "Banner not available")

    def test_dashboard_api(self):
        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            conn = http.client.HTTPConnection("127.0.0.1", server.server_port)
            conn.request("GET", "/")
            response = conn.getresponse()
            self.assertEqual(response.status, 200)
            self.assertIn(b"Scan configuration", response.read())
            conn.request("POST", "/api/scan", json.dumps({"target": "127.0.0.1", "start": 1, "end": 1, "workers": 1, "timeout": 0.1, "authorized": False}), {"Content-Type": "application/json"})
            response = conn.getresponse()
            self.assertEqual(response.status, 400)
            response.read()
            conn.request("POST", "/api/scan", json.dumps({"target": "127.0.0.1", "start": 1, "end": 1, "workers": 1, "timeout": 0.1, "authorized": True}), {"Content-Type": "application/json", "Origin": f"http://127.0.0.1:{server.server_port}"})
            response = conn.getresponse()
            self.assertEqual(response.status, 202)
            response.read()
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline:
                conn.request("GET", "/api/status")
                response = conn.getresponse()
                status = json.loads(response.read())
                if status["status"] != "running":
                    break
                time.sleep(0.05)
            self.assertEqual(status["status"], "complete")
            self.assertEqual(status["completed"], 1)
            conn.request("GET", "/api/status", headers={"Host": "evil.example"})
            response = conn.getresponse()
            self.assertEqual(response.status, 403)
            response.read()
            conn.close()
        finally:
            server.shutdown()
            server.server_close()
            thread.join()


if __name__ == "__main__":
    unittest.main()
