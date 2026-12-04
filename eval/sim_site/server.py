"""Tiny threaded web server for the SnakeEyes lab site (127.0.0.1 only).

    python eval/sim_site/server.py            # lab phishing site on :8099
    python eval/sim_site/server.py --benign   # benign control site on :8098

POST requests are accepted and discarded (nothing is stored), so the lab never keeps any submitted data.
"""
from __future__ import annotations

import argparse
import functools
import http.server
import socketserver
import threading
from pathlib import Path

HERE = Path(__file__).resolve().parent


class QuietHandler(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *args):  # keep the console clean
        pass

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        if length:
            self.rfile.read(length)  # read and discard
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.end_headers()
        self.wfile.write(b"ok")

    def end_headers(self):
        self.send_header("Server", "LabKit/0.1")
        super().end_headers()


class ThreadingServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def start_server(root: Path, port: int) -> ThreadingServer:
    """Start the server in a background thread and return it (call .shutdown() to stop)."""
    handler = functools.partial(QuietHandler, directory=str(root))
    srv = ThreadingServer(("127.0.0.1", port), handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--benign", action="store_true")
    ap.add_argument("--port", type=int, default=None)
    args = ap.parse_args()
    root = HERE / ("site_benign" if args.benign else "site")
    port = args.port or (8098 if args.benign else 8099)
    if not root.exists():
        raise SystemExit("Lab site not generated yet. Run: python eval/sim_site/build_site.py")
    srv = ThreadingServer(("127.0.0.1", port), functools.partial(QuietHandler, directory=str(root)))
    print(f"Serving {root.name} on http://127.0.0.1:{port}/  (Ctrl+C to stop)")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
