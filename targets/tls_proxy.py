"""Local TLS-terminating TCP proxy (127.0.0.1 only) to put a test MCP server behind HTTPS.

profile 'modern': TLS 1.3 only, OpenSSL default groups (includes hybrid X25519MLKEM768 on OpenSSL >= 3.5), ECDSA P-256 cert.
profile 'legacy': TLS 1.0-1.3, classical P-256 ECDHE only, weak suites allowed, RSA-2048 cert.
"""
import argparse, asyncio, ssl

ap = argparse.ArgumentParser()
ap.add_argument("--listen", type=int, required=True)
ap.add_argument("--upstream", type=int, required=True)
ap.add_argument("--cert", required=True); ap.add_argument("--key", required=True)
ap.add_argument("--profile", choices=["modern", "legacy"], default="modern")
a = ap.parse_args()

ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(a.cert, a.key)
if a.profile == "modern":
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
else:
    ctx.set_ciphers("ALL:@SECLEVEL=0")
    ctx.minimum_version = ssl.TLSVersion.TLSv1
    ctx.set_ecdh_curve("prime256v1")   # classical-only key exchange


async def pipe(r, w):
    try:
        while data := await r.read(65536):
            w.write(data); await w.drain()
    except Exception:
        pass
    finally:
        w.close()


async def handle(cr, cw):
    try:
        ur, uw = await asyncio.open_connection("127.0.0.1", a.upstream)
    except Exception:
        cw.close(); return
    await asyncio.gather(pipe(cr, uw), pipe(ur, cw))


async def main():
    srv = await asyncio.start_server(handle, "127.0.0.1", a.listen, ssl=ctx)
    print(f"TLS proxy ({a.profile}) 127.0.0.1:{a.listen} -> 127.0.0.1:{a.upstream}", flush=True)
    await srv.serve_forever()

asyncio.run(main())
