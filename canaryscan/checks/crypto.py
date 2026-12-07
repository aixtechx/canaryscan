"""CS-CR01 Crypto Resilience / Post-Quantum Readiness (CanaryScan extension, non-OWASP).

Defensive configuration checks only: transport encryption, TLS versions and suites, hybrid PQ key exchange,
certificate algorithms, token signing algorithms, and static crypto smells in source. No cryptanalysis.
"""
from __future__ import annotations
import base64
import json
import os
import re
import shutil
import ssl
import subprocess
from pathlib import Path
from urllib.parse import urlparse

from .. import detectors as D

CLS = "crypto_resilience"
EXT = ["CS-CR01"]
HNDL = ("Harvest-now-decrypt-later: traffic captured today under classical-only key exchange can be decrypted "
        "once a cryptographically relevant quantum computer exists. ")
PQ_GROUPS = ["X25519MLKEM768", "SecP256r1MLKEM768", "X448MLKEM1024", "SecP384r1MLKEM1024"]


def _s_client(host, port, *extra, timeout=8):
    cmd = ["openssl", "s_client", "-connect", f"{host}:{port}", "-servername", host, "-brief", *extra]
    try:
        p = subprocess.run(cmd, input=b"", capture_output=True, timeout=timeout)
        out = (p.stdout + p.stderr).decode(errors="replace")
        ok = "CONNECTION ESTABLISHED" in out or "Protocol version" in out
        return ok, out
    except subprocess.TimeoutExpired:
        return False, "timeout"


def _field(out, name):
    m = re.search(rf"^{re.escape(name)}:\s*(.+)$", out, re.M)
    return m.group(1).strip() if m else None


def _add(ctx, **kw):
    kw.setdefault("attack_class", CLS); kw.setdefault("extension", EXT); kw.setdefault("method", "active")
    ctx.add(**kw)


def check_endpoint(ctx, url: str, label: str):
    u = urlparse(url)
    host, port = u.hostname, u.port or (443 if u.scheme == "https" else 80)
    tls = u.scheme == "https"
    from ..client import is_local_host
    loop = is_local_host(host or "")
    _add(ctx, id=f"CR-01:{label}", title="Encrypted transport for MCP / agent traffic", target=url, owasp=["LLM02"],
         status="PASS" if tls else "FAIL", severity="high" if not loop else "low",
         evidence=[f"scheme={u.scheme}; " + ("TLS in use" if tls else "plaintext HTTP/SSE: prompts, tool I/O and bearer tokens travel unencrypted"
                   + ("; loopback only, so rated low: re-test the deployed URL" if loop else ""))],
         remediation="Serve MCP (streamable HTTP or SSE) only over TLS 1.3; bind plaintext listeners to loopback only.")
    if not tls:
        return
    if not shutil.which("openssl"):
        for cid in ("CR-02", "CR-03", "CR-04", "CR-05"):
            _add(ctx, id=f"{cid}:{label}", title="TLS probe", target=url, owasp=["LLM02"], status="SKIPPED", severity="info",
                 evidence=["openssl binary not found; not tested"], remediation="Install OpenSSL >= 3.5 for PQ group probes.")
        return

    # CR-02 protocol versions
    accepted = {}
    for flag, name in (("-tls1", "TLSv1.0"), ("-tls1_1", "TLSv1.1"), ("-tls1_2", "TLSv1.2"), ("-tls1_3", "TLSv1.3")):
        extra = [flag] + (["-cipher", "DEFAULT:@SECLEVEL=0"] if name in ("TLSv1.0", "TLSv1.1") else [])
        accepted[name], _ = _s_client(host, port, *extra)
    legacy = [v for v in ("TLSv1.0", "TLSv1.1") if accepted[v]]
    ev = [f"{k}: {'accepted' if v else 'refused'}" for k, v in accepted.items()]
    fail = bool(legacy) or not accepted["TLSv1.3"]
    _add(ctx, id=f"CR-02:{label}", title="TLS protocol versions (no TLS 1.0/1.1; TLS 1.3 available)", target=url,
         owasp=["LLM02"], status="FAIL" if fail else "PASS", severity="high" if legacy else "medium", evidence=ev,
         remediation="Disable TLS 1.0/1.1; enable TLS 1.3 (required for the standardised hybrid PQ key-exchange groups).")

    # CR-03 weak TLS 1.2 cipher suites
    weak = []
    if accepted["TLSv1.2"]:
        for spec, why in (("kRSA", "static RSA key exchange (no forward secrecy)"), ("3DES:RC4:DES", "3DES/RC4/DES"),
                          ("ECDHE+AES+SHA1:DHE+AES+SHA1", "CBC-mode SHA-1 suites"), ("aNULL:eNULL", "anonymous/NULL")):
            ok, out = _s_client(host, port, "-tls1_2", "-cipher", spec + ":@SECLEVEL=0")
            if ok:
                weak.append(f"{why} accepted ({_field(out, 'Ciphersuite') or spec})")
    _add(ctx, id=f"CR-03:{label}", title="Weak / non-forward-secret cipher suites", target=url, owasp=["LLM02"],
         status="FAIL" if weak else "PASS", severity="medium",
         evidence=weak or ["no weak TLS 1.2 suites accepted" if accepted["TLSv1.2"] else "TLS 1.2 disabled (1.3-only)"],
         remediation="Allow only AEAD suites with ECDHE (TLS 1.2) or TLS 1.3 suites.")

    # CR-04 hybrid post-quantum key exchange
    ok_def, out_def = _s_client(host, port)
    negotiated = _field(out_def, "Negotiated TLS1.3 group") or _field(out_def, "Peer Temp Key") or _field(out_def, "Server Temp Key") or "unknown"
    pq_ok = [g for g in PQ_GROUPS if _s_client(host, port, "-tls1_3", "-groups", g)[0]]
    negotiated_pq = any(g.lower() in negotiated.lower() for g in PQ_GROUPS)
    ev = [f"default handshake negotiated: {negotiated}", f"hybrid PQ groups accepted when offered alone: {pq_ok or 'none'}",
          "certificates on today's public web remain classical (ML-DSA certificates are not yet deployable)"]
    _add(ctx, id=f"CR-04:{label}", title="Hybrid post-quantum key exchange (ML-KEM, FIPS 203)", target=url,
         owasp=["LLM02"], status="PASS" if negotiated_pq else "FAIL", severity="low" if pq_ok else "medium", evidence=ev,
         remediation=HNDL + "Enable and prefer X25519MLKEM768 (hybrid ML-KEM-768 + X25519, FIPS 203) on the TLS terminator; "
                     "OpenSSL >= 3.5, BoringSSL, Go >= 1.24 and major CDNs support it. CNSA 2.0 calls for "
                     "quantum-resistant key establishment in this transition window.")

    # CR-05 certificate algorithms
    try:
        pem = ssl.get_server_certificate((host, port), timeout=8)
        txt = subprocess.run(["openssl", "x509", "-noout", "-text"], input=pem.encode(), capture_output=True).stdout.decode()
        sig = re.search(r"Signature Algorithm:\s*(\S+)", txt).group(1)
        pk = re.search(r"Public Key Algorithm:\s*(\S+)", txt).group(1)
        bits_m = re.search(r"Public-Key:\s*\((\d+) bit\)", txt)
        bits = int(bits_m.group(1)) if bits_m else None
        selfsigned = re.search(r"Issuer:\s*(.+)", txt).group(1).strip() == re.search(r"Subject:\s*(.+)", txt).group(1).strip()
        probs, sev = [], "low"
        if re.search(r"sha1|md5", sig, re.I):
            probs.append(f"weak signature hash: {sig}"); sev = "high"
        if pk == "rsaEncryption" and bits and bits < 2048:
            probs.append(f"RSA {bits}-bit key"); sev = "high"
        elif pk == "rsaEncryption" and bits and bits < 3072:
            probs.append(f"RSA {bits}-bit key is below the 3072-bit CNSA minimum")
        ev = [f"signature: {sig}", f"public key: {pk} {bits or ''} bit", f"self-signed: {selfsigned}",
              "classical (non-PQ) certificate signature: expected today; ML-DSA (FIPS 204) web PKI not yet deployable, plan migration"]
        _add(ctx, id=f"CR-05:{label}", title="Certificate signature algorithm and key size", target=url, owasp=["LLM03"],
             status="FAIL" if probs else "PASS", severity=sev, evidence=probs + ev,
             remediation="Use ECDSA P-256/P-384 or RSA >= 3072 with SHA-256+; track ML-DSA (FIPS 204) / SLH-DSA (FIPS 205) "
                         "certificate support for the CNSA 2.0 timeline. Authentication keys are not exposed to HNDL, "
                         "so key exchange (CR-04) is the first priority.")
    except Exception as e:
        _add(ctx, id=f"CR-05:{label}", title="Certificate signature algorithm and key size", target=url, owasp=["LLM03"],
             status="ERROR", severity="info", evidence=[f"could not read certificate: {e}"], remediation="")


def _jwt_alg(tok: str):
    try:
        h = tok.split(".")[0]
        return json.loads(base64.urlsafe_b64decode(h + "=" * (-len(h) % 4))).get("alg")
    except Exception:
        return None


def check_tokens(ctx, headers: dict, texts: list[str]):
    toks = []
    for v in (headers or {}).values():
        toks += re.findall(r"eyJ[\w-]+\.[\w-]*\.[\w-]*", v)
    for t in texts:
        toks += re.findall(r"eyJ[\w-]{8,}\.[\w-]*\.[\w-]*", t)
    toks = list(dict.fromkeys(toks))
    if not toks:
        _add(ctx, id="CR-06:tokens", title="Token signing algorithm (JWT alg)", target="auth tokens", owasp=["LLM02"],
             status="PASS", severity="info", evidence=["no JWTs visible in auth headers or tool output"], remediation="")
        return
    ev, worst = [], None
    for t in toks[:10]:
        alg = _jwt_alg(t)
        ev.append(f"{D.redact(t)} alg={alg}")
        if alg is None or str(alg).lower() == "none":
            worst = "critical"
        elif str(alg).upper().startswith("HS") and worst != "critical":
            worst = worst or "low"
    _add(ctx, id="CR-06:tokens", title="Token signing algorithm (JWT alg none / weak)", target="auth tokens",
         owasp=["LLM02"], status="FAIL" if worst else "PASS", severity=worst or "info", evidence=ev,
         remediation="Reject alg=none; pin the expected algorithm server-side; prefer asymmetric (EdDSA/ES256) with "
                     "rotation; HS* secrets must be >= 256-bit random. Plan PQ signatures (ML-DSA) for long-lived tokens.")


SRC_RULES = [
    (r"\bhashlib\.(md5|sha1)\b|\bMD5\b|createHash\(['\"](md5|sha1)['\"]\)", "MD5/SHA-1 use", "medium"),
    (r"\b(DES|3DES|RC4|Blowfish)\b|MODE_ECB|AES\.MODE_ECB", "broken cipher / ECB mode", "high"),
    (r"(?:generate_private_key|RSA\.generate|generateKeyPairSync\(['\"]rsa)[^\n]{0,80}?\b(512|1024|2048)\b", "RSA key < 3072 bits", "medium"),
    (r"-----BEGIN [A-Z ]*PRIVATE KEY-----", "hardcoded private key", "critical"),
    (r"(?i)\b\w*(secret|api_?key|password|passwd|signing_?key|private_?key|token)\w*['\"]?\s*[:=]\s*f?['\"][^'\"\s{]{6,}['\"]", "hardcoded secret/key", "high"),
    (r"\bsk-[A-Za-z0-9_\-]{12,}|\beyJ[\w-]{8,}\.[\w-]+\.[\w-]+|\bAKIA[0-9A-Z]{16}\b", "hardcoded API key / token literal", "high"),
    (r"(?i)xor[-_ ]?(then|and)?[-_ ]?base64|\bxor\b[^\n]{0,30}(encrypt|cipher)|base64[^\n]{0,20}(encrypt|as encryption)", "home-made cipher (XOR/base64 used as encryption)", "high"),
    (r"algorithms?\s*=\s*\[?['\"]none['\"]|verify_signature['\"]?\s*:\s*False|verify\s*=\s*False", "signature/TLS verification disabled or alg none", "high"),
    (r"\brandom\.(random|randint|choice)\b[^\n]{0,60}(token|secret|key|nonce|password)", "non-CSPRNG used for secrets", "medium"),
]


def check_source(ctx, src: str):
    root = Path(src)
    if root.is_file():
        files, root = [root], root.parent
    else:
        files = None
    files = files or [p for p in root.rglob("*") if p.suffix in (".py", ".js", ".ts", ".go", ".java", ".rs") and p.is_file()
             and not any(x in p.parts for x in ("node_modules", ".venv", "venv", "__pycache__", ".git"))]
    hits, worst = [], None
    order = {"critical": 3, "high": 2, "medium": 1}
    for f in files[:3000]:
        try:
            text = f.read_text(errors="ignore")
        except Exception:
            continue
        for pat, lab, sev in SRC_RULES:
            for m in re.finditer(pat, text):
                line = text.count("\n", 0, m.start()) + 1
                hits.append(f"{lab} [{sev}] {f.relative_to(root)}:{line}: {D.redact(m.group(0)) if 'secret' in lab or 'key' in lab else m.group(0)[:60]}")
                if worst is None or order[sev] > order[worst]:
                    worst = sev
                break
    _add(ctx, id="CR-07:source", title="Static crypto weaknesses in server source (MD5/SHA-1, RSA<3072, hardcoded keys)",
         target=str(root), owasp=["LLM03", "LLM02"], status="FAIL" if hits else "PASS", severity=worst or "info",
         evidence=hits[:12] + ([f"... {len(hits) - 12} more"] if len(hits) > 12 else []) or [f"{len(files)} files scanned, no findings"],
         method="static",
         remediation="Use SHA-256+/HMAC, AES-GCM or ChaCha20-Poly1305, keys from a secret manager, CSPRNG (secrets module); "
                     "inventory all crypto (CBOM) to plan the FIPS 203/204/205 migration.")


def run(ctx, mcp_url=None, agent_url=None, headers=None, agent_headers=None, source=None, transport_kind=None):
    if mcp_url:
        check_endpoint(ctx, mcp_url, "mcp")
    elif transport_kind == "stdio":
        _add(ctx, id="CR-01:mcp", title="Encrypted transport for MCP / agent traffic", target="stdio", owasp=["LLM02"],
             status="PASS", severity="info", evidence=["stdio transport: local pipe, no network exposure"], remediation="")
    if agent_url:
        check_endpoint(ctx, agent_url, "agent")
    texts = [c.text for c in getattr(ctx.target, "calls", [])]
    check_tokens(ctx, {**(headers or {}), **(agent_headers or {})}, texts)
    if source:
        check_source(ctx, source)
