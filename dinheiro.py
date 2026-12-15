"""Which open servers list a tool that, by its name, buys, pays or moves money.
Reads the census output; sends nothing. Same hostname rules as analise.py.
Usage: python3 dinheiro.py [resultados.jsonl] [sample size for manual review, default 0]"""
import json, random, re, sys
from urllib.parse import urlsplit

MONEY_VERBS = {"pay", "purchase", "buy", "refund", "withdraw", "payout", "transfer", "remit", "tip", "donate"}
ACTION = {"create", "send", "execute", "make", "initiate", "complete", "confirm", "submit", "process", "issue", "place"}
MONEY_NOUNS = {"payment", "payments", "transfer", "refund", "payout", "checkout", "order", "purchase", "invoice", "transaction", "charge"}
NOT_MONEY = {"application", "proposal", "steps", "precheck", "domain", "ownership", "file", "files", "data", "context",
             "learning", "style", "focus", "attention", "credit_score", "list", "token_to_wallet_check"}

def tokens(name):
    s = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", name)
    return [t for t in re.split(r"[^A-Za-z0-9]+", s.lower()) if t]

def moves_money(name):
    t = tokens(name)
    if not t or any(x in NOT_MONEY for x in t):
        return False
    if t[0] in MONEY_VERBS:
        return True
    return t[0] in ACTION and any(x in MONEY_NOUNS for x in t[1:])

def main():
    f = sys.argv[1] if len(sys.argv) > 1 else "resultados.jsonl"
    n = int(sys.argv[2]) if len(sys.argv) > 2 else 0
    R = [json.loads(l) for l in open(f) if l.strip()]
    host = lambda r: urlsplit(r["url"]).netloc.lower()
    hw = {}
    for r in R:
        if r["cat"] == "open" and isinstance(r.get("tools"), int):
            hw.setdefault(host(r), []).append(r)
    hit = {h: rs for h, rs in hw.items() if any(moves_money(x) for r in rs for x in r.get("tool_names") or [])}
    de = sum(1 for rs in hit.values() if any(r.get("destructive_hint") for r in rs))
    print("open hostnames with a readable tool list:", len(hw))
    print("  with a money-moving tool name:", len(hit), f"{100 * len(hit) / len(hw):.1f}%")
    print("  of those, marking any tool destructiveHint:", de, f"{100 * de / len(hit):.0f}%")
    if not n:
        return
    random.seed(20261215)
    print(f"\nrandom sample of {n} hostnames for manual review (matching tool names only; hostnames withheld):")
    for h in random.sample(sorted(hit), min(n, len(hit))):
        names = sorted({x for r in hit[h] for x in r.get("tool_names") or [] if moves_money(x)})
        print(" ", ", ".join(names[:4]))

if __name__ == "__main__":
    assert moves_money("pay_invoice") and moves_money("buyCredits") and moves_money("create_payment")
    assert moves_money("complete_checkout") and moves_money("transfer_usdc") and moves_money("refund-order")
    assert not moves_money("get_payment_status") and not moves_money("withdraw_application")
    assert not moves_money("list_purchases") and moves_money("create_checkout_link") and moves_money("place_order")
    assert not moves_money("send_email") and not moves_money("pay_precheck") and not moves_money("transfer_domain")
    main()
