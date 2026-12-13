"""Sample of open MCP servers: which per-tool `_meta` keys, `securitySchemes` and
`annotations` their tools publish. Same method as sonda.py: `initialize` and
`tools/list` only, no tool is ever called. One entry per hostname, fixed seed.
Usage: python3 amostra_meta.py [N] [resultados.jsonl]   (default 1500)"""
import json, random, sys
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlsplit
import sonda

N = int(sys.argv[1]) if len(sys.argv) > 1 else 1500
by = {}
for l in open(sys.argv[2] if len(sys.argv) > 2 else "resultados.jsonl"):
    r = json.loads(l)
    if r["cat"] == "open" and isinstance(r.get("tools"), int) and r["tools"]:
        by.setdefault(urlsplit(r["url"]).netloc.lower(), r)
random.seed(20261213)
hosts = random.sample(sorted(by), N)
H = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream",
     "MCP-Protocol-Version": "2025-06-18"}
SS = ("securitySchemes", "io.modelcontextprotocol/securitySchemes")

def types(v):  # set of scheme types one tool declares
    return tuple(sorted({x.get("type") for x in v if isinstance(x, dict)})) if isinstance(v, list) else ("?",)

def one(h):
    url = by[h]["url"]
    st, hd, _ = sonda.req(url, sonda.INIT, H)
    if not st or st >= 300: return None
    x = dict(H); sid = {k.lower(): v for k, v in hd.items()}.get("mcp-session-id")
    if sid: x["Mcp-Session-Id"] = sid
    sonda.req(url, json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}).encode(), x)
    st, _, b = sonda.req(url, json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}).encode(), x)
    t = (((sonda.rpc_body(b) if st and st < 300 else None) or {}).get("result") or {}).get("tools")
    if not isinstance(t, list): return None
    t = [y for y in t if isinstance(y, dict)]
    meta = [y["_meta"] for y in t if isinstance(y.get("_meta"), dict)]
    return {"n": len(t), "meta": [sorted(m) for m in meta],
            "ss": [types(next(m[k] for k in SS if k in m)) for m in meta if any(k in m for k in SS)],
            "ann": [sorted(y["annotations"]) for y in t if isinstance(y.get("annotations"), dict)]}

with ThreadPoolExecutor(32) as ex:
    res = [r for r in ex.map(one, hosts) if r]
print("hostnames sampled:", len(hosts), " answered tools/list:", len(res), " tools:", sum(r["n"] for r in res))
print("servers with any tool _meta:", sum(1 for r in res if r["meta"]))
print("most common _meta keys:", Counter(k for r in res for m in r["meta"] for k in m).most_common(12))
print("tools with an aauth.dev key:", sum(1 for r in res for m in r["meta"] for k in m if k.startswith("aauth.dev/")))
srv = [{*r["ss"]} for r in res if r["ss"]]
print("servers declaring per-tool securitySchemes:", len(srv), " tools:", sum(len(r["ss"]) for r in res))
print("scheme sets per tool:", Counter(s for r in res for s in r["ss"]).most_common())
print("servers with a noauth-only tool:", sum(1 for s in srv if ("noauth",) in s))
print("servers with a noauth-only tool and an oauth2-only tool:", sum(1 for s in srv if ("noauth",) in s and ("oauth2",) in s))
print("servers with a tool listing both noauth and oauth2:", sum(1 for s in srv if ("noauth", "oauth2") in s))
print("servers with tool annotations:", sum(1 for r in res if r["ann"]),
      " keys:", Counter(k for r in res for a in r["ann"] for k in a).most_common(5))
