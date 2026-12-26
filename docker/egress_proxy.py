"""Let the Agent reach only its LLM: an HTTPS CONNECT proxy with an allow list.

The Agent's network has no route out. This proxy sits on that network and on
one that has; it opens a tunnel only to the hosts in EGRESS_ALLOW
("host:port,host:port") and refuses everything else. It never sees the
encrypted traffic, only the host name. Each decision is printed for the logs.
"""

from __future__ import annotations

import asyncio
import os


async def _pipe(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    try:
        while data := await reader.read(64 * 1024):
            writer.write(data)
            await writer.drain()
    except ConnectionError:
        pass
    finally:
        writer.close()


def make_handler(allowed: frozenset[str]):
    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        target = "?"
        try:
            head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 10)
            method, target, _ = head.split(b"\r\n", 1)[0].decode("ascii").split(" ", 2)
            if method != "CONNECT" or target not in allowed:
                raise PermissionError
            host, port = target.rsplit(":", 1)
            upstream = await asyncio.wait_for(asyncio.open_connection(host, int(port)), 10)
        except PermissionError:
            print(f"deny {target}", flush=True)
            writer.write(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
            await writer.drain()
            writer.close()
            return
        except (OSError, ValueError, EOFError, asyncio.LimitOverrunError):
            print(f"fail {target}", flush=True)
            writer.close()
            return
        print(f"allow {target}", flush=True)
        writer.write(b"HTTP/1.1 200 Connection established\r\n\r\n")
        await writer.drain()
        await asyncio.gather(_pipe(reader, upstream[1]), _pipe(upstream[0], writer))

    return handle


async def serve(allowed: frozenset[str], port: int) -> asyncio.Server:
    return await asyncio.start_server(make_handler(allowed), "0.0.0.0", port)


async def _main() -> None:
    allowed = frozenset(item.strip() for item in os.environ["EGRESS_ALLOW"].split(",") if item.strip())
    server = await serve(allowed, int(os.environ.get("EGRESS_PORT", "3128")))
    async with server:
        await server.serve_forever()


if __name__ == "__main__":
    asyncio.run(_main())
