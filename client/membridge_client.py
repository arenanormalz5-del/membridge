import argparse
import json
import urllib.parse
import urllib.request


class MemBridgeClient:
    def __init__(self, host: str, port: int = 19842, timeout: float = 5.0):
        self.base_url = f"http://{host}:{port}"
        self.timeout = timeout

    def _get(self, path: str, params: dict | None = None) -> dict:
        url = self.base_url + path
        if params:
            url += "?" + urllib.parse.urlencode(params)
        with urllib.request.urlopen(url, timeout=self.timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))

    def ping(self) -> dict:
        return self._get("/ping")

    def modules(self, filter_name: str = "") -> list[dict]:
        data = self._get("/modules")
        mods = data.get("modules", [])
        if filter_name:
            mods = [m for m in mods if filter_name.lower() in m["name"].lower()]
        return mods

    def regions(self) -> list[dict]:
        return self._get("/regions").get("regions", [])

    def read(self, addr: str, size: int = 64) -> dict:
        return self._get("/read", {"addr": addr, "size": size})

    def pointer(self, base: str, offsets: str) -> dict:
        return self._get("/pointer", {"base": base, "offsets": offsets})

    def write(self, addr: str, hex_bytes: str) -> dict:
        return self._get("/write", {"addr": addr, "hex": hex_bytes})

    def scan(self, hex_bytes: str, writable: bool = True, max_results: int = 64) -> dict:
        return self._get(
            "/scan",
            {"hex": hex_bytes, "writable": "1" if writable else "0", "max": max_results},
        )


def main():
    p = argparse.ArgumentParser(description="MemBridge iOS Inspector CLI")
    p.add_argument("--host", required=True, help="iPhone Wi-Fi IP (e.g. 192.168.1.50)")
    p.add_argument("--port", type=int, default=19842)
    sub = p.add_subparsers(dest="cmd", required=True)

    sub.add_parser("ping")

    m = sub.add_parser("modules")
    m.add_argument("--filter", default="")

    sub.add_parser("regions")

    r = sub.add_parser("read")
    r.add_argument("addr")
    r.add_argument("--size", type=int, default=64)

    ptr = sub.add_parser("pointer")
    ptr.add_argument("base")
    ptr.add_argument("offsets", help="comma-separated hex offsets e.g. 0x10,0x28")

    w = sub.add_parser("write")
    w.add_argument("addr")
    w.add_argument("hex")

    s = sub.add_parser("scan")
    s.add_argument("hex")
    s.add_argument("--all", action="store_true", help="include non-writable regions")
    s.add_argument("--max", type=int, default=64)

    args = p.parse_args()
    c = MemBridgeClient(args.host, args.port)

    if args.cmd == "ping":
        res = c.ping()
    elif args.cmd == "modules":
        res = c.modules(args.filter)
    elif args.cmd == "regions":
        res = c.regions()
    elif args.cmd == "read":
        res = c.read(args.addr, args.size)
    elif args.cmd == "pointer":
        res = c.pointer(args.base, args.offsets)
    elif args.cmd == "write":
        res = c.write(args.addr, args.hex)
    elif args.cmd == "scan":
        res = c.scan(args.hex, writable=not args.all, max_results=args.max)
    else:
        res = {}

    print(json.dumps(res, indent=2))


if __name__ == "__main__":
    main()
