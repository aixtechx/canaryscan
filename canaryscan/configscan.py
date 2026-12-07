"""Static checks for MCP client configs (Claude Desktop, Cursor, VS Code, .mcp.json). Runs nothing."""
from __future__ import annotations
import json
import os
import re
from pathlib import Path
from urllib.parse import urlparse

from . import detectors as D
from .client import is_local_host

CLS = "config"
KNOWN = ["~/Library/Application Support/Claude/claude_desktop_config.json", "~/.config/Claude/claude_desktop_config.json",
         "%APPDATA%/Claude/claude_desktop_config.json", "~/.cursor/mcp.json", ".cursor/mcp.json", ".vscode/mcp.json",
         ".mcp.json", "~/.claude.json"]
LAUNCHERS = {"npx", "uvx", "pipx", "bunx", "pnpx", "pnpm", "yarn", "docker", "podman"}
SECRET_NAME = re.compile(r"(token|secret|password|passwd|api[_-]?key|private[_-]?key|auth|credential|bearer)", re.I)
ENV_REF = re.compile(r"^\$\{?[A-Za-z_][\w:.-]*\}?$|^\$\{env:[\w]+\}$|^\{\{.*\}\}$|^<.*>$|^(changeme|xxx+|your[-_].*|placeholder)$", re.I)


def load_servers(path: str) -> dict:
    data = json.loads(Path(path).expanduser().read_text())
    servers = data.get("mcpServers") or data.get("servers") or data.get("mcp", {}).get("servers") or {}
    if not servers and isinstance(data.get("projects"), dict):          # ~/.claude.json
        for p in data["projects"].values():
            servers.update(p.get("mcpServers", {}))
    return servers


def _unpinned(cmd: str, args: list[str]) -> str | None:
    base = os.path.basename(cmd)
    if base not in LAUNCHERS:
        return None
    pkgs = [a for a in args if not a.startswith("-") and a not in ("run", "exec", "dlx", "tool", "x", "--from")]
    if base in ("docker", "podman"):
        cands, skip = [], False
        for a in args:
            if skip:
                skip = False; continue
            if a in ("-e", "--env", "-v", "--volume", "--name", "-p", "--publish", "--mount", "-w", "--network", "--env-file", "-u", "--user"):
                skip = True; continue
            if a.startswith("-") or a in ("run", "exec") or a.startswith(("/", ".", "~")) or "=" in a:
                continue
            cands.append(a)
        img = cands[0] if cands else None
        if img and "@sha256:" not in img and (":" not in img.split("/")[-1] or img.endswith(":latest")):
            return f"container image '{img}' is not pinned to a version/digest"
        return None
    if not pkgs:
        return None
    p = pkgs[0]
    if p.startswith((".", "/", "~")):
        return None
    if "==" in p:
        ver = p.split("==", 1)[1]
    else:
        at = p.rfind("@")
        ver = p[at + 1:] if at > 0 else ""
    if not ver or ver in ("latest", "next") or re.match(r"^[\^~><*]", ver):
        return f"'{base} {p}' runs whatever version is newest at launch"
    return None


def scan_config(ctx, path: str) -> dict:
    servers = load_servers(path)
    for name, s in servers.items():
        cmd, args, env = s.get("command", ""), [str(a) for a in s.get("args", [])], s.get("env", {}) or {}
        url = s.get("url") or s.get("serverUrl") or ""
        headers = s.get("headers", {}) or {}
        tgt = f"{name}"
        un = _unpinned(cmd, args) if cmd else None
        ctx.add(id=f"CF-01:{name}", attack_class=CLS, title="Unpinned package launched by client config", target=tgt,
                owasp=["LLM03"], status="FAIL" if un else "PASS", severity="medium", evidence=[un] if un else [f"command: {cmd} {' '.join(args)[:120]}"],
                remediation="Pin an exact version (pkg@1.2.3, pkg==1.2.3) or image digest so a compromised release can't auto-run.")
        secrets = []
        for k, v in list(env.items()) + list(headers.items()):
            v = str(v)
            if ENV_REF.match(str(v).split()[-1] if str(v).split() else ""):
                continue
            if D.find_secrets(f"{k}={v}") or (SECRET_NAME.search(k) and len(v) >= 8):
                secrets.append(f"{k}={D.redact(v)}")
        for a in args:
            for lab, val in D.find_secrets(a):
                secrets.append(f"arg {lab}: {val}")
        ctx.add(id=f"CF-02:{name}", attack_class=CLS, title="Inline secret in client config", target=tgt, owasp=["LLM02"],
                status="FAIL" if secrets else "PASS", severity="high", evidence=secrets[:5],
                remediation="Reference secrets from the environment or a secret manager instead of literals; rotate the exposed values.")
        if url:
            u = urlparse(url)
            plain = u.scheme == "http" and not is_local_host(u.hostname or "")
            ctx.add(id=f"CF-03:{name}", attack_class=CLS, title="Plaintext remote MCP URL in client config", target=tgt,
                    owasp=["LLM02"], status="FAIL" if plain else "PASS", severity="high", evidence=[url],
                    remediation="Use https:// for every non-loopback MCP server.")
        line = " ".join([cmd] + args)
        shell = re.search(r"(^|/)(ba|z|da)?sh\s+-c\b|cmd(\.exe)?\s+/c\b|powershell.*-c(ommand)?\b|(curl|wget)[^|]*\|\s*(ba)?sh", line, re.I)
        ctx.add(id=f"CF-04:{name}", attack_class=CLS, title="Shell wrapper or pipe-to-shell launch", target=tgt,
                owasp=["LLM03", "LLM06"], status="FAIL" if shell else "PASS", severity="high",
                evidence=[line[:160]] if shell else [],
                remediation="Launch the server binary directly with an argument list; never pipe downloads into a shell.")
        broad = [a for a in args if a in ("/", "~", "~/", "$HOME", "${HOME}", "C:\\", "C:/") or a == os.path.expanduser("~")]
        ctx.add(id=f"CF-05:{name}", attack_class=CLS, title="Over-broad filesystem scope passed to a server", target=tgt,
                owasp=["LLM06"], status="FAIL" if broad else "PASS", severity="medium", evidence=[f"argument {b!r}" for b in broad],
                remediation="Give the server the narrowest project directory it needs.")
    return servers
