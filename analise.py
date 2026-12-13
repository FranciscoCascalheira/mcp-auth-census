"""Resume resultados.jsonl (ou o ficheiro dado) em números para o relatório."""
import json, sys
from collections import Counter
from urllib.parse import urlsplit

f = sys.argv[1] if len(sys.argv) > 1 else "resultados.jsonl"
R = [json.loads(l) for l in open(f) if l.strip()]
cat = Counter(r["cat"] for r in R)
pct = lambda a, b: f"{100 * a / b:.1f}%" if b else "n/a"

alive = [r for r in R if r["cat"] in ("open", "oauth_ok", "oauth_broken", "auth_other")]
print("servidores no registo com endereço remoto:", len(R))
print("categorias:", cat.most_common())
print("respondem ao MCP (vivos):", len(alive), pct(len(alive), len(R)))
for c in ("open", "oauth_ok", "oauth_broken", "auth_other"):
    print(f"  {c}: {cat[c]} ({pct(cat[c], len(alive))} dos vivos)")

op = [r for r in R if r["cat"] == "open"]
withtools = [r for r in op if isinstance(r.get("tools"), int)]
from sonda import write_like
def real_wr(r):  # recalcula com a heurística atual; com mais de 20 nomes guardados assume-se escrita real
    return r.get("n_write_like", 0) > 20 or any(write_like(n) for n in r.get("write_like") or [])
wr = [r for r in withtools if real_wr(r)]
de = [r for r in withtools if r.get("destructive_hint")]
print("abertos com lista de ferramentas legível:", len(withtools))
print("  com pelo menos uma ferramenta de escrita pelo nome:", len(wr), pct(len(wr), len(withtools)))
print("  com destructiveHint declarado:", len(de), pct(len(de), len(withtools)))
print("  ferramentas no total:", sum(r["tools"] for r in withtools))
verbs = Counter(n.split("_")[0].lower() for r in wr for n in r["write_like"] if write_like(n))
print("  verbos de escrita mais comuns:", verbs.most_common(15))

ok = [r for r in R if r["cat"] == "oauth_ok"]
a = [r["as"] for r in ok]
print("OAuth a funcionar:", len(ok))
print("  com cabeçalho resource_metadata (spec 2025-06-18):", sum(1 for r in ok if r.get("rm_header")), )
print("  S256:", sum(x.get("s256", False) for x in a), " DCR:", sum(x.get("dcr", False) for x in a),
      " CIMD:", sum(x.get("cimd", False) for x in a), " issuer diferente:", sum(not x.get("issuer_match", True) for x in a))
print("  servidores de autorização mais usados:", Counter(r.get("as_host") for r in ok).most_common(12))

br = [r for r in R if r["cat"] == "oauth_broken"]
print("OAuth partido:", len(br), Counter(("rm" if r.get("rm_header") else "-") + "/" + ("prm" if r.get("prm") else "-")
                                         + "/" + ("as" if r.get("as_count") else "-") for r in br).most_common())
print("http em vez de https (vivos):", sum(1 for r in alive if not r.get("https")))

dom = Counter(".".join(urlsplit(r["url"]).netloc.split(".")[-2:]) for r in R)
print("domínios com mais entradas:", dom.most_common(12))

host = lambda r: urlsplit(r["url"]).netloc.lower()
hl = {}
for r in alive: hl.setdefault(host(r), []).append(r)
ho = {h for h, rs in hl.items() if any(x["cat"] == "open" for x in rs)}
hc = lambda c: sum(1 for h, rs in hl.items() if c in {x["cat"] for x in rs} and (c == "open" or h not in ho))
print("hostnames vivos:", len(hl), " abertos:", len(ho), pct(len(ho), len(hl)))
hw = {}
for r in withtools: hw.setdefault(host(r), []).append(r)
print("hostnames abertos com lista legível:", len(hw),
      " com escrita:", sum(1 for rs in hw.values() if any(real_wr(x) for x in rs)), pct(sum(1 for rs in hw.values() if any(real_wr(x) for x in rs)), len(hw)),
      " com destructiveHint:", sum(1 for rs in hw.values() if any(x.get("destructive_hint") for x in rs)), pct(sum(1 for rs in hw.values() if any(x.get("destructive_hint") for x in rs)), len(hw)))
