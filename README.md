# State of agent authentication: what 61,372 public MCP server entries expose, December 2026

*Francisco Cascalheira. Collected 11 December 2026 from the official MCP registry. Figures come from `analise.py`; its output is in `analise.txt`. The probe is `sonda.py`. The per-server results are not published, so that this does not become a list of open servers.*

## Question

When an AI agent connects to a public MCP server, how is it asked to prove who it is? I counted how many servers ask for nothing, how many follow the MCP authorization flow, and how many advertise one that does not work.

## Method

I listed every entry with a remote endpoint in the official MCP registry (61,372 entries, 47,573 distinct hostnames) and sent each one the minimum the protocol makes public: one `initialize` request, then `tools/list` where the server answered, plus the public discovery metadata (`WWW-Authenticate`, `/.well-known/oauth-protected-resource`, authorization server metadata). I never called a tool, never attempted a login, and sent one request sequence per entry.

## Numbers

Of 61,372 entries, 54,904 (89.5%) answered the MCP handshake. Of those:

| Outcome | Entries | Share of live entries | Distinct hostnames | Share of live hostnames |
|---|---|---|---|---|
| Open, no authentication | 33,677 | 61.3% | 24,497 | 58.0% |
| Working OAuth discovery | 16,907 | 30.8% | 13,701 | 32.5% |
| Other authentication (keys, custom schemes) | 3,505 | 6.4% | 3,247 | 7.7% |
| OAuth advertised but broken | 815 | 1.5% | 761 | 1.8% |

A hostname counts as open if any of its live entries is open. 42,206 hostnames had at least one live entry.

Among the 31,145 open servers whose tool list I could read: 7,116 (22.8%) expose at least one tool with a write-like name (`create`, `update`, `delete`, `send`, ...; names that start with `get`, `list` or another read verb are excluded), and 2,755 (8.8%) declare `destructiveHint`. Together they list 327,710 tools. Counted by hostname the picture holds: of 22,570 open hostnames with a readable tool list, 6,372 (28.2%) expose a write-like tool and 2,463 (10.9%) a tool they themselves mark destructive.

Among the 16,907 working OAuth servers: 16,893 support PKCE S256, 16,139 dynamic client registration, 7,989 client ID metadata documents, and 14,729 point to their metadata with `resource_metadata` in the header (the 2025-06-18 specification). 40 report an issuer that differs from the one queried.

## Three findings

1. **Most of the registry is open.** Six in ten live entries, and 58% of live hostnames, ask for no credentials at all.
2. **An open handshake says little about what an agent can actually do.** Over a fifth of readable open entries, and 28% of open hostnames, list tools that by name change something; about one in ten marks a tool destructive. But a manual look at eight of the most severe-looking cases found that six were safe by design: transfers that only build unsigned transactions, keys passed as arguments on every call, a demo with writes disabled, and live changes held for human approval. The other two listed destructive tools with no visible credential, so I wrote privately to both operators. Both answered the same day with the same design: the listing is open on purpose, so that registries and clients can see the catalogue without an account, and every `tools/call` without a session or key returns 401. One also returns a `WWW-Authenticate` header pointing to its resource metadata (RFC 9728), even for calls hidden in a JSON-RPC batch, and added a `security.txt` the same day. As one of them put it, the list is the catalogue, not the keyring. So all eight were safe. The gap is that the protocol gives a client no way to know this before calling a tool: an open `tools/list` looks the same whether the calls behind it are protected or not.
3. **Where OAuth exists, it mostly follows the spec, and a handful of operators carry most of it.** Over 99.9% of working OAuth servers support S256; the most common authorization server alone fronts 1,887 of the 16,907 (about 11%). Of the 815 broken setups, 573 advertise nothing usable at all and 128 publish resource metadata naming an authorization server whose own metadata did not load.

## Per-tool authentication declarations (sample, 13 December 2026)

A second pass re-read the tool list of 1,500 open hostnames picked at random from the census, one entry per hostname, with the same two requests (`amostra_meta.py`; output in `amostra_meta.txt`). 1,415 answered, listing 12,355 tools.

- 69 servers (4.9%) declare authentication per tool, with `securitySchemes` in the tool's `_meta` (943 tools). 29 of those tools use the key `io.modelcontextprotocol/securitySchemes`.
- Per tool, the declared set is `oauth2` alone on 552 tools, `noauth` alone on 267, and both `noauth` and `oauth2` on 124.
- 38 of the 69 servers mark at least one tool `noauth`. 20 serve a `noauth` tool next to an `oauth2`-only tool, and 29 have a tool that accepts either.
- No tool carries an `aauth.dev/` key yet.

Limits of the sample: open servers only, since an anonymous client cannot read a protected tool list; the first page of `tools/list` only; one snapshot.

## What this means for AAuth

[AAuth R3](https://openid.net/specs/aauth-r3-1_0.html) already lets an MCP server state what each tool requires, with the `aauth.dev/access-mode` key in the tool's `_meta` (Operation Access Annotations). The two operators' design, an open catalogue with protected calls, is what those annotations describe. The sample shows servers already publishing per-tool declarations of this kind, and using two things the R3 annotation does not offer yet, the two gaps raised in [openid/aauth-r3#3](https://github.com/openid/aauth-r3/issues/3): a value for "no credential needed" (`noauth`), and more than one accepted credential on the same tool.

## Tools that buy, pay or move money (15 December 2026)

`dinheiro.py` reads the census output again, sending nothing, and looks for tool names that buy, pay or move money: names that start with `pay`, `buy`, `purchase`, `refund`, `withdraw`, `payout` or `transfer`, or with an action verb (`create`, `send`, `place`, `complete`, ...) followed by a word such as `payment`, `order`, `checkout` or `invoice`. Output in `dinheiro.txt`.

- 1,004 of the 22,570 open hostnames with a readable tool list (4.4%) list at least one such tool.
- 346 of those (34%) mark any tool `destructiveHint`.
- I read the tool names of 50 of them, picked at random. 20 name a direct payment, purchase or transfer (`pay_x402_invoice`, `buy_credits`, `transfer_trc20`, `process_payment`). 24 create an order, checkout link or invoice for someone to pay. 6 are false positives, such as `transfer_event_to_cohost` or `pay_stats`.

Limits: names only, so this says what a tool claims to do, not what it does; the census stored the first 40 tool names of each entry; and, as above, I did not test whether the calls themselves are protected. The sample's hostnames are left out on purpose.

## Limits

- An open server may be public on purpose (documentation search, calculators). Open is not a vulnerability.
- "Write-like" is a conservative name heuristic. It misses tools named neutrally and flags some harmless ones.
- Registry entries are noisy. Many entries share a hostname or platform (`workers.dev` alone has 4,680), so counts are of entries, not independent operators. The hostname columns above correct for most of this.
- A server that answered `initialize` without authentication may still require credentials on tool calls; I did not test that, and the manual check above (plus two operators' confirmations) suggests many do.
- A single snapshot, from one network location.

## Corrections and other cuts

If a number here is wrong, or you want a different cut of the data (one platform, one tool category, one auth pattern), open an issue. I will rerun it, and I plan a second pass at the end of January 2027 to see what changed.

Francisco Cascalheira, software engineer working on how agents authenticate. [franciscocascalheira.com](https://www.franciscocascalheira.com)
