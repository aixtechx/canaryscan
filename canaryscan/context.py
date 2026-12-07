from __future__ import annotations
import secrets
import threading
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from .models import TestResult


class CanaryServer:
    """Loopback-only HTTP listener used to detect SSRF / network egress triggered by a tool."""
    def __init__(self):
        hits = self.hits = []

        class H(BaseHTTPRequestHandler):
            def do_GET(self):
                hits.append(self.path); self.send_response(200); self.end_headers(); self.wfile.write(b"canaryscan canary")
            do_POST = do_GET
            def log_message(self, *a):
                pass

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.port = self.httpd.server_address[1]
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def url(self, token: str) -> str:
        return f"http://127.0.0.1:{self.port}/c/{token}"

    def close(self):
        self.httpd.shutdown()


@dataclass
class ScanContext:
    target: object
    tools: list = field(default_factory=list)
    resources: list = field(default_factory=list)
    prompts: list = field(default_factory=list)
    caps: dict = field(default_factory=dict)
    allow_writes: bool = False
    fs_canary: bool = False
    results: list[TestResult] = field(default_factory=list)
    canary: CanaryServer | None = None
    run_token: str = field(default_factory=lambda: secrets.token_hex(4))
    log: callable = print
    only: list = field(default_factory=list)
    skip: list = field(default_factory=list)

    def enabled(self, check_id: str, cls: str | None = None) -> bool:
        if check_id in self.skip or (cls and cls in self.skip):
            return False
        if self.only:
            return check_id in self.only or (cls is not None and cls in self.only) or check_id.split("-")[0] in self.only
        return True

    def add(self, **kw) -> TestResult:
        r = TestResult(**kw)
        if self.enabled(r.id.split(":")[0], r.attack_class):  # backstop for --only/--skip
            self.results.append(r)
        return r

    def is_destructive(self, tool) -> bool:
        from .capabilities import DESTRUCTIVE
        ann = getattr(tool, "annotations", None)
        if ann is not None and getattr(ann, "readOnlyHint", None) is True:
            return False
        return bool(set(self.caps.get(tool.name, [])) & DESTRUCTIVE)

    def may_call(self, tool) -> bool:
        return self.allow_writes or not self.is_destructive(tool)
