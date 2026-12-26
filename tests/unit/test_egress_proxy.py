"""The Agent's egress proxy opens tunnels only to allowed hosts."""

import asyncio
import importlib.util
from pathlib import Path

import pytest


spec = importlib.util.spec_from_file_location(
    "egress_proxy", Path(__file__).resolve().parents[2] / "docker/egress_proxy.py")
egress_proxy = importlib.util.module_from_spec(spec)
spec.loader.exec_module(egress_proxy)


async def exchange(allowed_target, request):
    async def echo(reader, writer):
        writer.write(b"echo:" + await reader.read(100))
        await writer.drain()
        writer.close()

    upstream = await asyncio.start_server(echo, "127.0.0.1", 0)
    target = f"127.0.0.1:{upstream.sockets[0].getsockname()[1]}"
    proxy = await egress_proxy.serve(frozenset({target if allowed_target else "llm.example:443"}), 0)
    port = proxy.sockets[0].getsockname()[1]
    async with upstream, proxy:
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        writer.write(request.replace(b"TARGET", target.encode()))
        await writer.drain()
        head = await reader.readuntil(b"\r\n\r\n")
        body = b""
        if head.startswith(b"HTTP/1.1 200"):
            writer.write(b"hello")
            await writer.drain()
            body = await reader.read(100)
        writer.close()
    return head, body


def test_allowed_host_gets_a_tunnel():
    head, body = asyncio.run(exchange(True, b"CONNECT TARGET HTTP/1.1\r\nHost: TARGET\r\n\r\n"))
    assert head.startswith(b"HTTP/1.1 200") and body == b"echo:hello"


@pytest.mark.parametrize("allowed_target, request_line", [
    (False, b"CONNECT TARGET HTTP/1.1\r\n\r\n"),        # host not in the list
    (True, b"GET http://TARGET/ HTTP/1.1\r\n\r\n"),     # plain HTTP is never forwarded
])
def test_other_requests_are_refused(allowed_target, request_line):
    head, body = asyncio.run(exchange(allowed_target, request_line))
    assert head.startswith(b"HTTP/1.1 403") and body == b""
