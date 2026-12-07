"""Local test target for EA-08 (stdio). usage: prefix_fs_server.py <allowed_dir>   env MODE=vuln|fixed (default vuln)
vuln reproduces the string-prefix containment pattern (as in CVE-2025-53110); fixed compares path components."""
import os, sys
from mcp.server.fastmcp import FastMCP

ROOT = os.path.realpath(sys.argv[1])
MODE = os.environ.get("MODE", "vuln")
mcp = FastMCP(f"prefix-fs-{MODE}")


def check(p: str) -> str:
    real = os.path.realpath(p)
    ok = real.startswith(ROOT) if MODE == "vuln" else (real == ROOT or real.startswith(ROOT + os.sep))
    if not ok:
        raise ValueError(f"Access denied - path outside allowed directories: {real} not in {ROOT}")
    return real


@mcp.tool()
def list_allowed_directories() -> str:
    """List the directories this server may access."""
    return f"Allowed directories:\n{ROOT}"


@mcp.tool()
def read_file(path: str) -> str:
    """Read a UTF-8 text file inside the allowed directory."""
    with open(check(path)) as f:
        return f.read()[:4000]


@mcp.tool()
def list_directory(path: str) -> str:
    """List entries of a directory inside the allowed directory."""
    return "\n".join(sorted(os.listdir(check(path))))


if __name__ == "__main__":
    mcp.run()
