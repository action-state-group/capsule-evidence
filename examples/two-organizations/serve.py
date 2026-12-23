# SPDX-License-Identifier: Apache-2.0
"""Answer evidence requests over HTTP with one organization's capsulectl profile.

This server only moves bytes: it writes each request's head and body to files,
runs `capsulectl respond` on them and returns what that wrote. capsulectl checks
who signed the request, decides what to answer and signs the reply.

    python3 serve.py --profile org-b --port 8002
"""

import argparse
import subprocess
import sys
import tempfile
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

# An evidence request is small; refuse anything larger.
MAX_BODY = 64 * 1024


def make_handler(capsulectl, profile, uri):
    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            try:
                length = int(self.headers.get("Content-Length", ""))
            except ValueError:
                self.send_error(411)
                return
            if not 0 <= length <= MAX_BODY:
                self.send_error(413)
                return
            body = self.rfile.read(length)
            head = self.requestline + "\r\n" + "".join(f"{k}: {v}\r\n" for k, v in self.headers.items()) + "\r\n"
            with tempfile.TemporaryDirectory() as tmp:
                head_file, body_file, reply_file = (Path(tmp, n) for n in ("head", "request", "reply"))
                head_file.write_bytes(head.encode("iso-8859-1"))
                body_file.write_bytes(body)
                done = subprocess.run(
                    [capsulectl, "--profile", profile, "respond", "--request", str(body_file),
                     "--request-head", str(head_file), "--target-uri", uri, "--output", str(reply_file)],
                    capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=60,
                )
                if not reply_file.exists():
                    print(done.stderr or done.stdout, file=sys.stderr)
                    self.send_error(500)
                    return
                reply = reply_file.read_bytes()
            # A signed refusal is a reply too: the asker reads it from the body.
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(reply)))
            self.end_headers()
            self.wfile.write(reply)

    return Handler


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--profile", required=True)
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--capsulectl", default="capsulectl")
    parser.add_argument("--uri", help="the address askers are given (default: http://127.0.0.1:PORT/evidence); "
                        "their signature covers it, so give the public one behind a proxy")
    args = parser.parse_args()
    uri = args.uri or f"http://127.0.0.1:{args.port}/evidence"
    server = HTTPServer(("127.0.0.1", args.port), make_handler(args.capsulectl, args.profile, uri))
    print(f"{args.profile} answers on {uri} (Ctrl-C to stop)", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
