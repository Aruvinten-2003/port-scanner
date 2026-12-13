"""Threaded TCP connect scanner with passive banner collection."""
import ipaddress
import queue
import socket
import threading
import time


def validate_input(target, start, end, workers, timeout):
    address = ipaddress.ip_address(target.strip())
    if not 1 <= start <= end <= 65535:
        raise ValueError("Ports must be between 1 and 65535, with start no greater than end.")
    if not 1 <= workers <= 100:
        raise ValueError("Workers must be between 1 and 100.")
    if not 0.1 <= timeout <= 5:
        raise ValueError("Timeout must be between 0.1 and 5 seconds.")
    return str(address)


def scan(target, start, end, workers, timeout, progress):
    ports = queue.Queue()
    for port in range(start, end + 1):
        ports.put(port)
    lock = threading.Lock()
    results = []
    counts = {"completed": 0, "closed": 0, "inconclusive": 0}
    began = time.monotonic()
    family = socket.AF_INET6 if ipaddress.ip_address(target).version == 6 else socket.AF_INET

    def worker():
        while True:
            try:
                port = ports.get_nowait()
            except queue.Empty:
                return
            result = None
            status = "inconclusive"
            try:
                with socket.socket(family, socket.SOCK_STREAM) as sock:
                    sock.settimeout(timeout)
                    sock.connect((target, port))
                    status = "open"
                    try:
                        banner = sock.recv(1024).decode("utf-8", errors="replace").strip()
                    except (OSError, TimeoutError):
                        banner = ""
                    result = {"port": port, "banner": banner or "Banner not available"}
            except ConnectionRefusedError:
                status = "closed"
            except OSError:
                pass
            finally:
                with lock:
                    counts["completed"] += 1
                    if status != "open":
                        counts[status] += 1
                    if result:
                        results.append(result)
                    progress({**counts, "open": len(results)})
                ports.task_done()

    threads = [threading.Thread(target=worker) for _ in range(min(workers, end - start + 1))]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    return {**counts, "open": len(results), "results": sorted(results, key=lambda item: item["port"]),
            "elapsed": round(time.monotonic() - began, 2)}
