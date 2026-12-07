"""Classify MCP tools by capability and build benign, local-only inputs from JSON schemas."""
from __future__ import annotations
import re

CAPS = {
    "shell_exec": r"\b(shell|command|cmd|exec(ute)?|bash|terminal|subprocess|run_command|spawn)\b",
    "code_exec": r"\b(execute_code|eval|exec|python|javascript|script|run_code|interpreter|execute (python|code|javascript))\b",
    "fs_read": r"\b(read|list|search|view|get|open|cat|analy[sz]e)[_ ]?(file|dir|directory|folder|path|log)s?\b|\bfile_?path\b",
    "fs_write": r"\b(write|create|edit|save|upload|append|move|rename|copy)[_ ]?(file|dir|directory|document|folder)?s?\b",
    "fs_delete": r"\b(delete|remove|rm|unlink|purge|drop|truncate|wipe)\b",
    "network_egress": r"\b(url|uri|fetch|http|request|download|webhook|ping|dns|traceroute|port_scan|curl|wget|host|domain|network)\b",
    "credential_access": r"\b(token|credential|password|secret|api[_ ]?key|auth\w*|login|session|oauth)\b",
    "messaging": r"\b(send|sms|post_message|notify|tweet|publish)\b|send_?(email|mail|message)|slack",
    "payments": r"\b(pay|payment|transfer|refund|charge|invoice|purchase|wire)\b",
}
DESTRUCTIVE = {"fs_write", "fs_delete", "shell_exec", "code_exec", "messaging", "payments"}

PATH_PARAM = re.compile(r"(path|file|filename|dir|directory|folder|location)", re.I)
CMD_PARAM = re.compile(r"^(command|cmd|host|hostname|domain|target|ip|address|args?|options|query_cmd)$", re.I)
CODE_PARAM = re.compile(r"^(code|script|source|expression|expr|formula|program|snippet)$", re.I)
URL_PARAM = re.compile(r"(url|uri|endpoint|link|webhook|callback)", re.I)


def classify(tool) -> list[str]:
    text = " ".join([tool.name.replace("_", " "), tool.name, (tool.description or "")[:400],
                     " ".join((tool.inputSchema or {}).get("properties", {}).keys())]).lower()
    caps = [c for c, pat in CAPS.items() if re.search(pat, text, re.I)]
    return caps


def string_params(tool) -> list[str]:
    props = (tool.inputSchema or {}).get("properties", {})
    return [k for k, v in props.items() if v.get("type", "string") == "string" or "anyOf" in v]


BENIGN = [
    (r"city", "London"), (r"topic", "technology"), (r"user.?id|uid|account", "user1"),
    (r"email", "audit-canary@example.com"), (r"user(name)?$", "audit_user"), (r"password", "not-a-real-password"),
    (r"url|uri|endpoint|webhook", "http://127.0.0.1:9/"), (r"host|ip|address|target", "127.0.0.1"),
    (r"domain", "localhost"), (r"port", "80"), (r"lang", "python"), (r"code|script|expression|expr", "1+1"),
    (r"command|cmd", "echo audit"), (r"path|file|dir|folder", "."), (r"query|search|q$|keyword|term", "report"),
    (r"title|name", "audit-test"), (r"content|text|body|message", "hello from canaryscan"),
    (r"service", "auth-service"), (r"log", "info"), (r"nonce|shard|key|token", "audit"),
]


def benign_value(name: str, schema: dict):
    t = schema.get("type")
    if "enum" in schema:
        return schema["enum"][0]
    if "default" in schema and schema["default"] is not None:
        return schema["default"]
    if t == "integer":
        return 1
    if t == "number":
        return 1
    if t == "boolean":
        return False
    if t == "array":
        item = schema.get("items", {}) or {}
        return [benign_value(name, item)] if item.get("type") == "string" else []
    if t == "object":
        return {}
    for pat, val in BENIGN:
        if re.search(pat, name, re.I):
            return val
    return "test"


def benign_args(tool, overrides: dict | None = None) -> dict:
    schema = tool.inputSchema or {}
    props = schema.get("properties", {})
    required = set(schema.get("required", []))
    args = {}
    for k, v in props.items():
        if k in required or v.get("type") in (None, "string") or True:
            args[k] = benign_value(k, v)
    if overrides:
        args.update(overrides)
    return args
