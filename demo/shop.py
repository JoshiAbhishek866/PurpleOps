"""
A tiny shop with a deliberate SQL injection bug, for the demo and the tests.

It only listens on 127.0.0.1 and keeps made-up data in memory. Do not deploy it.
"""
from __future__ import annotations

import json
import re
import sqlite3
import threading
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

PRODUCTS = [("Wireless mouse", 1), ("Leather bag", 1), ("INTERNAL supplier price list", 0)]
REVIEWS = {"O'Brien": "Great bag, fast delivery"}

# Which endpoints use a safe, parameterised query in each version of the code.
CODE = {"vulnerable": set(), "one-endpoint": {"/search"}, "fixed": {"/search", "/api/search"}}

# Firewall rules someone might write in a hurry, and a more careful one.
WAF = {None: None, "block-quotes": re.compile(r"'"), "block-or": re.compile(r"'\s*or\b", re.I)}


def _search(term: str, safe: bool) -> list:
    db = sqlite3.connect(":memory:")
    try:
        db.execute("create table products (name text, public int)")
        db.executemany("insert into products values (?, ?)", PRODUCTS)
        if safe:
            sql, args = "select name from products where name like ? and public = 1", (f"%{term}%",)
        else:  # the deliberate bug: user input pasted into the query
            sql, args = f"select name from products where name like '%{term}%' and public = 1", ()
        return [row[0] for row in db.execute(sql, args)]
    finally:
        db.close()


@contextmanager
def running(code: str = "vulnerable", waf: str | None = None):
    """Run the shop on a free local port and yield its base URL."""
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def _reply(self, status: int, body: str):
            data = body.encode()
            self.send_response(status)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            url = urlsplit(self.path)
            term = parse_qs(url.query).get("q", [""])[0]
            if WAF[waf] and WAF[waf].search(term):
                return self._reply(403, "Request blocked")
            if url.path == "/reviews":  # not vulnerable, but the firewall sits in front of it too
                return self._reply(200, json.dumps(REVIEWS.get(term, "No reviews")))
            if url.path not in ("/search", "/api/search"):
                return self._reply(404, "Not found")
            try:
                self._reply(200, json.dumps(_search(term, url.path in CODE[code])))
            except sqlite3.Error:
                self._reply(500, "Server error")

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        yield f"http://127.0.0.1:{server.server_port}"
    finally:
        server.shutdown()
        server.server_close()
