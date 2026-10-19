"""Demo target for the `demo` compose profile: opens TCP ports with service-like banners so
the scanner has something realistic to find. It runs no real service and accepts no input."""
from __future__ import annotations

import argparse
import asyncio

BANNERS = {
    21: b"220 (vsFTPd 3.0.5)\r\n",
    22: b"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10\r\n",
    23: b"\xff\xfd\x18\xff\xfd\x20\xff\xfd\x23\xff\xfd\x27Ubuntu 22.04 LTS\r\nlogin: ",
    25: b"220 demo ESMTP Postfix\r\n",
    80: b"HTTP/1.1 200 OK\r\nServer: Apache/2.4.52 (Ubuntu)\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
    3306: b"\x4a\x00\x00\x00\x0a8.0.39-0ubuntu0.22.04.1\x00",
    3389: b"\x03\x00\x00\x13\x0e\xd0\x00\x00\x124\x00\x02\x1f\x08\x00\x02\x00\x00\x00",
}


def handler(port: int):
    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            if port == 80:
                await asyncio.wait_for(reader.read(1024), timeout=3)
            if port != 443:  # 443 stays silent (TLS expects the client to speak first)
                writer.write(BANNERS.get(port, b""))
                await writer.drain()
            await asyncio.sleep(1)
        except (asyncio.TimeoutError, ConnectionError):
            pass
        finally:
            writer.close()

    return handle


async def main(ports: list[int], name: str) -> None:
    servers = [await asyncio.start_server(handler(p), "0.0.0.0", p) for p in ports]
    print(f"{name}: listening on {ports}", flush=True)
    await asyncio.gather(*(s.serve_forever() for s in servers))


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--name", default="demo-target")
    ap.add_argument("--ports", default="22")
    args = ap.parse_args()
    asyncio.run(main([int(p) for p in args.ports.split(",") if p], args.name))
