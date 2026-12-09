#!/usr/bin/env python3
"""Plain TCP forwarders (asyncio, one thread).  usage: fwd.py LISTEN_HOST:LISTEN_PORT:TARGET_HOST:TARGET_PORT ...
Used (1) on the run network to relay the agent's model traffic to the host-side proxy and (2) inside the agent's network
namespace to expose the application on 127.0.0.1:<its published port>."""
import asyncio, sys


async def pipe(r, w):
    """copy r -> w; at end of input pass the half-close on (write_eof), so a client that shuts down its sending side still
    gets the answer; on an error close w at once"""
    try:
        while True:
            d = await r.read(65536)
            if not d:
                break
            w.write(d)
            await w.drain()
        if w.can_write_eof():
            w.write_eof()
    except (OSError, ConnectionError, asyncio.CancelledError):
        try:
            w.close()
        except Exception:
            pass


def handler(th, tp):
    async def handle(cr, cw):
        try:
            ur, uw = await asyncio.wait_for(asyncio.open_connection(th, tp), timeout=15)
        except Exception:
            cw.close()
            return
        await asyncio.gather(pipe(cr, uw), pipe(ur, cw), return_exceptions=True)
        for w in (uw, cw):              # both directions are done (or failed): release the sockets
            try:
                w.close()
            except Exception:
                pass
    return handle


async def main():
    servers = []
    for spec in sys.argv[1:]:
        lh, lp, th, tp = spec.split(":")
        servers.append(await asyncio.start_server(handler(th, int(tp)), lh, int(lp), backlog=1024, reuse_address=True))
    await asyncio.gather(*(s.serve_forever() for s in servers))


loop = asyncio.new_event_loop()
loop.set_exception_handler(lambda *a: None)
loop.run_until_complete(main())
