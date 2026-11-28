#!/usr/bin/env python3
"""
Minimal UDP+TCP syslog receiver for testing the Hive export pipeline.
Prints each line with its byte length and flags anything over 1023.

  python3 tools/syslog-receiver.py          # listens on :5514
  PORT=5514 python3 tools/syslog-receiver.py
"""
import os
import socketserver
import threading

PORT = int(os.environ.get("PORT", "5514"))
LIMIT = 1023


def show(raw: bytes):
    n = len(raw.rstrip(b"\n"))
    flag = "OVER" if n > LIMIT else "ok"
    print(f"[{flag} {n:4d}B] {raw.decode('utf-8', 'replace').rstrip()}", flush=True)


class UDP(socketserver.BaseRequestHandler):
    def handle(self):
        show(self.request[0])


class TCP(socketserver.StreamRequestHandler):
    def handle(self):
        for line in self.rfile:  # newline framing
            show(line)


class ThreadedTCP(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True
    daemon_threads = True


if __name__ == "__main__":
    threading.Thread(
        target=socketserver.UDPServer(("0.0.0.0", PORT), UDP).serve_forever,
        daemon=True,
    ).start()
    print(f"syslog receiver on :{PORT} (udp+tcp)", flush=True)
    ThreadedTCP(("0.0.0.0", PORT), TCP).serve_forever()