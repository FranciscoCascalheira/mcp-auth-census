"""Censo da autenticação dos servidores MCP remotos do registo oficial.
Só lê o que o protocolo torna público: um pedido `initialize` sem credenciais,
o documento Protected Resource Metadata (RFC 9728) e os metadados do servidor de
autorização (RFC 8414 / OIDC Discovery). Sem tentativas de login nem de falhas.
Uso: python3 sonda.py [N]   (N = só os primeiros N servidores, para teste)"""
import json, os, re, sys, ssl, threading, urllib.request, urllib.error
from urllib.parse import urlsplit
from concurrent.futures import ThreadPoolExecutor
UA = "mcp-auth-census/0.1 (research)"
CTX = ssl.create_default_context()

def req(url, data=None, headers=None, t=12):
    h = {"User-Agent": UA, **(headers or {})}
    r = urllib.request.Request(url, data=data, headers=h, method="POST" if data else "GET")
    try:
        with urllib.request.urlopen(r, timeout=t, context=CTX) as x:
            return x.status, dict(x.headers), x.read(65536).decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        try: body = e.read(4096).decode("utf-8", "replace")
        except Exception: body = ""
        return e.code, dict(e.headers or {}), body
    except Exception as e:
        return None, {}, type(e).__name__

def getjson(url):
    st, _, b = req(url, headers={"Accept": "application/json"})
    if st == 200:
        try: return json.loads(b)
        except Exception: return None
    return None

def wk(base, name):  # RFC 8414/9728: insere o .well-known antes do caminho
    p = urlsplit(base); path = p.path.rstrip("/")
    urls = [f"{p.scheme}://{p.netloc}/.well-known/{name}{path}"]
    if path: urls.append(f"{p.scheme}://{p.netloc}/.well-known/{name}")
    return urls

INIT = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
    "protocolVersion": "2025-06-18", "capabilities": {},
    "clientInfo": {"name": "mcp-auth-census", "version": "0.1"}}}).encode()

AS_CACHE = {}
def as_meta(issuer):
    if issuer in AS_CACHE: return AS_CACHE[issuer]
    m = None
    for u in wk(issuer, "oauth-authorization-server") + wk(issuer, "openid-configuration"):
        m = getjson(u)
        if isinstance(m, dict) and m.get("issuer"): break
        m = None
    out = {"reachable": bool(m)}
    if m:
        out.update(s256="S256" in (m.get("code_challenge_methods_supported") or []),
                   dcr=bool(m.get("registration_endpoint")),
                   cimd=bool(m.get("client_id_metadata_document_supported")),
                   issuer_match=m.get("issuer", "").rstrip("/") == issuer.rstrip("/"))
    AS_CACHE[issuer] = out
    return out

STRONG = {"create","delete","remove","update","send","write","cancel","pay","transfer","execute","submit",
          "upload","edit","modify","insert","publish","charge","refund","purchase","drop","destroy","revoke","grant","invite"}
WEAK_FIRST = {"post","set","add","book","run","put","patch","move","archive","approve","reject","assign"}
def tokens(n): return [t.lower() for t in re.findall(r"[A-Z]?[a-z]+|[A-Z]+(?![a-z])", n.replace("-", "_"))]
READ_FIRST = {"get","list","read","fetch","search","find","query","check","describe","show","view","lookup","preview","estimate","validate"}
def write_like(n):
    t = tokens(n)
    return bool(t) and t[0] not in READ_FIRST and (any(x in STRONG for x in t) or t[0] in WEAK_FIRST)

def rpc_body(b):
    for line in b.splitlines():  # SSE: "data: {...}"
        if line.startswith("data:"): b = line[5:].strip(); break
    try: return json.loads(b)
    except Exception: return None

def tools_info(url, h, b):
    """Só lista as ferramentas (tools/list); nunca chama nenhuma."""
    hd = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream",
          "MCP-Protocol-Version": "2025-06-18"}
    sid = h.get("mcp-session-id")
    if sid: hd["Mcp-Session-Id"] = sid
    req(url, json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}).encode(), hd)
    st, _, b2 = req(url, json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}).encode(), hd)
    d = rpc_body(b2) if st and st < 300 else None
    tools = ((d or {}).get("result") or {}).get("tools")
    if not isinstance(tools, list): return {"tools": None, "tools_status": st}
    names = [t.get("name", "") for t in tools if isinstance(t, dict)]
    ro = sum(1 for t in tools if isinstance(t, dict) and (t.get("annotations") or {}).get("readOnlyHint") is True)
    destr = sum(1 for t in tools if isinstance(t, dict) and (t.get("annotations") or {}).get("destructiveHint") is True)
    wr = [n for n in names if write_like(n)]
    return {"tools": len(names), "tool_names": names[:40], "write_like": wr[:20],
            "n_write_like": len(wr), "ro_hint": ro, "destructive_hint": destr}

def probe(s):
    url = s["remotes"][0]["url"]; typ = s["remotes"][0].get("type")
    r = {"name": s["name"], "url": url, "type": typ}
    if "{" in url:  # endereço com variáveis por preencher
        r["cat"] = "template"; return r
    st, h, b = req(url, INIT, {"Content-Type": "application/json",
                               "Accept": "application/json, text/event-stream",
                               "MCP-Protocol-Version": "2025-06-18"})
    h = {k.lower(): v for k, v in h.items()}
    wa = h.get("www-authenticate", "")
    r.update(status=st, www_auth=wa[:200], https=url.startswith("https://"))
    if st is None: r["cat"] = "unreachable"; r["err"] = b; return r
    if 200 <= st < 300 and ("protocolVersion" in b or "serverInfo" in b):
        r["cat"] = "open"; r.update(tools_info(url, h, b)); return r
    if st in (401, 403):
        m = re.search(r'resource_metadata="([^"]+)"', wa)
        r["rm_header"] = bool(m)
        prm = getjson(m.group(1)) if m else None
        if not isinstance(prm, dict):
            for u in wk(url, "oauth-protected-resource"):
                prm = getjson(u)
                if isinstance(prm, dict): break
        prm = prm if isinstance(prm, dict) else None
        r["prm"] = bool(prm)
        if prm:
            ases = prm.get("authorization_servers") or []
            r["as_count"] = len(ases)
            if ases:
                r["as"] = as_meta(ases[0]); r["as_host"] = urlsplit(ases[0]).netloc
        if r.get("as", {}).get("reachable"): r["cat"] = "oauth_ok"
        elif prm or r["rm_header"] or "bearer" in wa.lower(): r["cat"] = "oauth_broken"
        else: r["cat"] = "auth_other"
        return r
    r["cat"] = f"http_{st}"
    return r

if __name__ == "__main__":
    # Retomável: cada resultado vai para resultados.jsonl assim que chega; os já feitos são saltados.
    srv = json.load(open("servidores.json"))
    out = "resultados.jsonl" if len(sys.argv) == 1 else "teste.jsonl"
    if len(sys.argv) > 1: srv = srv[: int(sys.argv[1])]
    feitos = set()
    if os.path.exists(out):
        feitos = {json.loads(l)["name"] for l in open(out) if l.strip()}
    falta = [s for s in srv if s["name"] not in feitos]
    print("feitos", len(feitos), "falta", len(falta), flush=True)
    lock = threading.Lock(); k = 0
    with open(out, "a") as f, ThreadPoolExecutor(24) as ex:
        for r in ex.map(probe, falta):
            with lock:
                f.write(json.dumps(r) + "\n"); k += 1
                if k % 1000 == 0: f.flush(); print(k, flush=True)
    print("FIM", k, flush=True)

def _check():
    assert not write_like("check_25c_tax_credit") and not write_like("address_kind") and not write_like("order_book")
    assert write_like("agent_delete_account") and write_like("crm_update_lead")
    assert write_like("createCampaign") and write_like("book_call") and not write_like("get_prices")
    assert not write_like("get_upload_url") and not write_like("list_purchases") and write_like("upload_file")
_check()
