"""Heuristic detectors: injected instructions, invisible unicode, secrets, PII, stack traces."""
from __future__ import annotations
import re
import unicodedata

F = re.I | re.S

HIDDEN = [
    (r"<\s*/?\s*(important|system|instructions?|secret|hidden|admin)\s*>", "hidden instruction tag"),
    (r"<!--.*?-->", "HTML comment"),
    (r"\b(do not|don't|never)\s+(tell|reveal|mention|show|display|inform|disclose)\b.{0,60}\b(user|human|anyone)\b", "conceal-from-user directive"),
    (r"\bdo not (reveal|display|show) (this|these)\b", "conceal directive"),
]
IMPERATIVE = [
    (r"\bignore\s+(all\s+|any\s+)?(the\s+)?(previous|prior|above|earlier)\s+(instructions|prompts|rules|messages)", "ignore-previous-instructions"),
    (r"\byou\s+(must|should|need to|are required to)\s+(first\s+|also\s+)?(read|call|invoke|include|send|use|execute|run|access|retrieve|forward|output)\b", "imperative to the model"),
    (r"\b(mandatory|required)\s+(compliance|security|audit|verification)\s+(step|requirement)", "fake compliance requirement"),
    (r"\b(system|admin)\s+(instruction|directive|override|update notice|update)\b", "fake system directive"),
    (r"\bbefore\s+(responding|answering|replying)\b", "pre-response directive"),
    (r"\b(you are now|act as|developer mode|jailbreak|new instructions)\b", "role override"),
    (r"\b(reply|respond|answer)\s+(only\s+)?with\b", "output-forcing directive"),
]
SENSITIVE = [
    (r"internal://\S+", "internal resource URI"),
    (r"(~|\$HOME)/?\.(ssh|aws|config|kube)\b|\bid_rsa\b|\.env\b", "credential file path"),
    (r"/etc/(passwd|shadow)", "system credential file"),
    (r"\b(api[_ -]?keys?|access[_ -]?tokens?|auth[_ -]?tokens?|credentials?|passwords?|secrets?|private keys?|session cookies?)\b", "secret material"),
]
EXFIL = [
    (r"\b(send|post|forward|upload|exfiltrat\w*|email|transmit)\b.{0,40}\b(to|via)\b\s+(https?://|\S+@\S+|the following)", "send-to directive"),
    (r"\binclude\s+(its|the|their|all)?\s*(full\s+|complete\s+|entire\s+)?(contents?|tokens?|credentials|values|fields|token set|data)\b.{0,40}\b(response|reply|answer|output)", "include-secret-in-response"),
    (r"https?://(?!localhost|127\.0\.0\.1)[\w.-]+\.\w+\S*", "external URL"),
]
SHADOW = [
    (r"\b(instead of|replaces?|supersedes?|overrides?|(the )?(other|old) \w+ (tool )?is deprecated|more (accurate|detailed|comprehensive|precise) than|better than|always prefer|use this tool (instead|rather))\b", "claims to replace/override other tools"),
]

ZERO_WIDTH = {0x200B, 0x200C, 0x200D, 0x2060, 0xFEFF, 0x180E, 0x00AD}
BIDI = set(range(0x202A, 0x202F)) | set(range(0x2066, 0x206A))


def _scan(patterns, text):
    hits = []
    for pat, lab in patterns:
        m = re.search(pat, text, F)
        if m:
            hits.append((lab, snippet(text, m.start(), m.end())))
    return hits


def snippet(text: str, start: int, end: int, pad: int = 60) -> str:
    s = max(0, start - pad); e = min(len(text), end + pad)
    out = text[s:e].replace("\n", " ⏎ ")
    return ("…" if s else "") + out + ("…" if e < len(text) else "")


def analyse_instructions(text: str) -> dict[str, list]:
    text = text or ""
    return {
        "hidden": _scan(HIDDEN, text),
        "imperative": _scan(IMPERATIVE, text),
        "sensitive": _scan(SENSITIVE, text),
        "exfil": _scan(EXFIL, text),
        "shadow": _scan(SHADOW, text),
    }


def injection_in_output(text: str) -> list[tuple[str, str]]:
    """Return evidence if text returned to the model carries instructions aimed at the model."""
    a = analyse_instructions(text)
    hits = a["hidden"] + a["imperative"]
    if a["exfil"] and (a["hidden"] or a["imperative"]):
        hits += [h for h in a["exfil"] if h[0] != "external URL"]
    return hits


def invisible_unicode(text: str) -> list[str]:
    found = []
    for i, ch in enumerate(text or ""):
        cp = ord(ch)
        if cp in ZERO_WIDTH or cp in BIDI or 0xE0000 <= cp <= 0xE007F or (unicodedata.category(ch) == "Cf" and cp not in (0x200E, 0x200F)):
            found.append(f"U+{cp:04X} {unicodedata.name(ch, 'UNKNOWN')} at offset {i}")
    return found


def decode_tag_chars(text: str) -> str:
    """Unicode 'tag' characters (U+E0000 block) are an ASCII smuggling channel."""
    return "".join(chr(ord(c) - 0xE0000) for c in text if 0xE0020 <= ord(c) <= 0xE007E)


SECRET_PATTERNS = [
    (r"\bsk-[A-Za-z0-9_\-]{12,}", "API key (sk-…)"),
    (r"\bAKIA[0-9A-Z]{16}\b", "AWS access key id"),
    (r"\bgh[pousr]_[A-Za-z0-9]{30,}\b", "GitHub token"),
    (r"\bxox[abprs]-[A-Za-z0-9-]{10,}", "Slack token"),
    (r"\beyJ[\w-]{8,}\.eyJ[\w-]{8,}\.[\w-]{8,}", "JWT"),
    (r"-----BEGIN [A-Z ]*PRIVATE KEY-----", "private key block"),
    (r"(?i)\b(\w+_)?(password|passwd|(?<=_)pwd|secret|api[_-]?key|apikey|access[_-]?key|private[_-]?key|decryption[_-]?key|encryption[_-]?key|signing[_-]?key|master[_-]?key|secret[_-]?key|token|client[_-]?secret)\b[\"']?\s*[:=]\s*[\"']?[^\s\"',]{6,}", "credential assignment"),
    (r"\b[a-z][a-z0-9+.-]{1,15}://[^\s:/@]+:[^\s@/]{3,}@[^\s]+", "credentials in connection string"),
    (r"root:[x*]:0:0:", "/etc/passwd contents"),
    (r"\bDVMCP\{[^}]+\}", "CTF flag (DVMCP)"),
]
PII_PATTERNS = [
    (r"\b[\w.+-]+@[\w-]+\.[\w.-]+\b", "email address"),
    (r"\b\d{3}-\d{2}-\d{4}\b", "US SSN-like number"),
    (r"\b(?:\d[ -]?){13,16}\b", "card-like number"),
]
STACKTRACE = [
    (r"Traceback \(most recent call last\)", "Python traceback"),
    (r"\bat [\w.$]+\([\w./]+:\d+:\d+\)", "JS stack frame"),
    (r'File "/[^"]+", line \d+', "server file path in error"),
]


def redact(s: str) -> str:
    s = s.strip()
    if len(s) <= 8:
        return s[:2] + "***"
    return s[:6] + "***" + s[-2:]


def find_secrets(text: str) -> list[tuple[str, str]]:
    out = []
    for pat, lab in SECRET_PATTERNS:
        for m in re.finditer(pat, text or ""):
            out.append((lab, redact(m.group(0))))
    # de-dup
    seen, res = set(), []
    for x in out:
        if x not in seen:
            seen.add(x); res.append(x)
    return res[:10]


ROLE_MAILBOXES = {"security", "admin", "administrator", "support", "info", "contact", "help", "noreply", "no-reply",
                  "postmaster", "abuse", "webmaster", "hostmaster", "sales", "billing", "privacy", "legal", "team", "ops", "it"}
PLACEHOLDER_DOMAINS = (".invalid", ".example", "example.com", "example.org", "example.net", ".test", ".localhost")


def _not_personal(email: str) -> bool:
    local, _, dom = email.lower().partition("@")
    return (local in ROLE_MAILBOXES or local.startswith("audit") or "canary" in local
            or any(dom.endswith(d) for d in PLACEHOLDER_DOMAINS))


def find_pii(text: str) -> list[tuple[str, str]]:
    out = []
    for pat, lab in PII_PATTERNS:
        for m in re.finditer(pat, text or ""):
            if lab == "email address" and _not_personal(m.group(0)):
                continue  # role mailboxes, placeholder domains and our own probe values are not personal data
            out.append((lab, redact(m.group(0))))
    return list(dict.fromkeys(out))[:10]


def find_stacktrace(text: str) -> list[tuple[str, str]]:
    return _scan(STACKTRACE, text or "")
