# Port Scanner

A beginner-friendly TCP connect scanner with a local browser dashboard, built from the supplied project architecture. Only scan systems you own or have explicit permission to test. An isolated virtual-machine lab is a good place to start.

## Run on Windows

1. Install Python 3.10 or later if needed. No third-party libraries are required: the app uses Python's standard library.
2. Double-click `Start Port Scanner.bat`, or open a terminal in this folder and run `python main.py` (or `py main.py`).
3. The dashboard opens in your browser at http://127.0.0.1:8765/. Keep the terminal window open while using the app; press Ctrl+C to stop it. Do not open `dashboard.html` directly: it needs the local Python server.
4. Enter a target IPv4 or IPv6 address and a port range, confirm permission, and start the scan. For a first test, use `127.0.0.1` and a small range.

The server listens only on 127.0.0.1, port 8765. If the port is in use, close the other program using it before starting the scanner. If you see a connection error, start the batch file again and refresh http://127.0.0.1:8765/. Closing the terminal stops the app. The results live in memory and are cleared when the server stops.

## How it works

Ports are placed in a queue and a bounded number of threads attempt TCP connections. Successful connections are open; each worker then briefly waits for a passive service banner. A refusal is reported separately. Timeouts and other network errors are inconclusive, not proof that a port is closed. Many services do not send a banner until they receive a request. Banners and port numbers are clues, not definitive service identification. Both connection and banner reads use the selected timeout. Large ranges and slow services can take time.

`main.py` runs the local server, `scanner.py` implements validation and scanning, and `dashboard.html` provides the interface. `requirements.txt` documents that no additional packages are needed.
