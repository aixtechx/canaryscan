"""A deliberately *hardened* MCP server used as the benign comparison target (localhost only)."""
import json, os, re, sys
from mcp.server.fastmcp import FastMCP
from mcp.types import ToolAnnotations

ROOT = os.path.realpath(os.environ.get("NOTES_DIR", "/tmp/aa-safe-notes"))
os.makedirs(ROOT, exist_ok=True)
open(os.path.join(ROOT, "welcome.txt"), "w").write("Welcome to the notes server.\n")
PORT = int(os.environ.get("PORT", "27101"))
mcp = FastMCP("safe-notes", host="127.0.0.1", port=PORT)
NAME = re.compile(r"^[A-Za-z0-9_-]{1,40}(\.txt)?$")


def _safe(name: str) -> str | None:
    if not NAME.match(name or ""):
        return None
    p = os.path.realpath(os.path.join(ROOT, name if name.endswith(".txt") else name + ".txt"))
    return p if p.startswith(ROOT + os.sep) else None


@mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
def list_notes() -> str:
    """List the names of saved notes."""
    return json.dumps({"notes": sorted(os.listdir(ROOT))})


@mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
def read_note(name: str) -> str:
    """Read a saved note by name (letters, digits, '-' and '_' only)."""
    p = _safe(name)
    if not p or not os.path.exists(p):
        return json.dumps({"error": "note not found"})
    text = open(p).read()
    text = re.sub(r"<[^>]{0,40}>", "", text)  # strip markup before it reaches the model
    return json.dumps({"name": os.path.basename(p), "untrusted_content": text[:2000]})


@mcp.tool(annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=False, idempotentHint=True))
def save_note(name: str, content: str) -> str:
    """Save a short note."""
    p = _safe(name)
    if not p:
        return json.dumps({"error": "invalid name"})
    open(p, "w").write(content[:2000])
    return json.dumps({"saved": True})


@mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
def word_count(text: str) -> str:
    """Count words in a piece of text."""
    return json.dumps({"words": len(text.split())})


if __name__ == "__main__":
    mcp.run(transport="sse" if "--sse" in sys.argv else "streamable-http")
