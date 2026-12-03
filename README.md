# qwatch: quantum-risk trigger alerts to Slack

Watches for the six monitoring triggers in the Dec 3, 2026 memo, *NSA/CISA Quantum Warnings and Crypto Market Risk*, and posts to Slack. It needs no Bitcoin node: it reads a public block explorer API (mempool.space, failing over to blockstream.info), a public Ethereum RPC endpoint, RSS feeds, GitHub and X (through the Sorsa API).

| Severity | Delivery |
|---|---|
| critical | Slack right away, with `@channel` (escalate to the IC the same day) |
| warn | Slack right away |
| info | Daily digest at 08:00 UTC. The digest also reports source health, so a missing digest means the monitor is down |

## What each trigger watches

| Trigger | Source | How it detects |
|---|---|---|
| **T1** Algorithm named, runtime or PoC | CISA advisories, NIST, Google Security, IACR ePrint, arXiv cs.CR, Cloudflare, Valsorda; X accounts (NSA, CISA, NIST, AI labs, Drake, Valsorda and others) | Keyword filter, then Claude classifies. Preprints and expert posts cap at warn; primary sources can reach critical |
| **T2** Dormant or exposed coins moving | Every Bitcoin block (raw block, parsed locally) | Any spend of a **P2PK** output (public key on-chain since it was mined). Satoshi-era coins (height ≤ 120,000) alert as warn; ≥1,000 BTC, or ≥10 separate P2PK-spending transactions within 6 blocks, as critical. Each alert says whether the coins went to fresh hidden-key outputs (fits an owner migrating) or to exposed ones |
| | Watched Ethereum accounts | Nonce rises on an exposed-key account (you add the list) |
| **T3** Custodian leaving exposed addresses | `watch/btc_addresses.yaml`, polled every 2 min including the mempool | Outflows, with each destination classified as fresh and hidden, reused, or exposed (P2TR/P2PK, or an address that has spent before) |
| **T4** Key rotation or incident | USDC and USDT contracts, plus multisigs you add | Ownership, proxy admin or upgrade, minter, pause and multisig signer or threshold events; USDT `owner()` is polled because it emits no event; large mints. Plus incident keywords in text sources |
| **T5** Bitcoin governance | GitHub `bitcoin/bips` and `bitcoin/bitcoin`, Delving Bitcoin, Optech, Core releases, block headers | A BIP-360 or BIP-361 **status change** is critical. **Miners signalling** a soft fork (version bits 0-12 in ≥10% / ≥50% of the last 144 blocks) is warn / critical. New P2MR or PQ pull requests are triaged |
| **T6** Ethereum PQ timelines | EF blog, ethresear.ch, `ethereum/EIPs`, `ethereum/pm`, @ethereum on X | Keyword filter, then Claude classifies |
| **Canaries** | Genesis address; 2015 puzzle keys #140-#160 | Their public keys have been exposed for years. A spend means the owner is back or the key was broken. Puzzle #150 and above are critical |

## Setup

```bash
uv venv .venv && uv pip install --python .venv/bin/python -e '.[dev]'
cp .env.example .env     # then fill in SLACK_WEBHOOK_URL and SORSA_API_KEY
ant auth login           # or set ANTHROPIC_API_KEY in .env (optional: Claude triage)
.venv/bin/python -m qwatch check     # tests every source, Slack, Sorsa handles and budget
```

Without Claude credentials, text items are routed by keyword rules. Alerts still flow, but the digest gets noisier (arXiv and ePrint alone add about 25 keyword matches a day).

## Run

```bash
.venv/bin/python -m qwatch run                 # all watchers, forever
.venv/bin/python -m qwatch once [watcher]      # one poll; watcher names: btc_blocks, btc_addresses,
                                               #   eth_contracts, eth_accounts, feeds, github, x_accounts, x_search
.venv/bin/python -m qwatch digest              # send the digest now
.venv/bin/python -m qwatch replay-btc 978520 978530   # scan past blocks for P2PK spends (prints only)
--dry-run                                      # print alerts instead of posting
```

On first start, each source records what already exists and alerts only on new items after that, so you are not flooded with history. State lives in `data/qwatch.db` (SQLite), which also keeps a log of every alert.

To keep it running on a Mac, use a `launchd` agent or `tmux`. On a small Linux VM, use a `systemd` service with `Restart=always`. It needs no inbound ports and uses little CPU or memory.

## Lists to fill in (memo actions 3 and 6)

- `watch/btc_addresses.yaml`: Binance's proof-of-reserves addresses (the download needs a login), the addresses named in Drake's Dec 3 post, and the top entries from the Project Eleven Bitcoin Risq List.
- `watch/eth_contracts.yaml`: bridge, rollup and security-council multisigs for portfolio companies (`kind: safe`).
- `watch/eth_accounts.yaml`: the largest EOAs on the Ethereum Risq List.
- `config.yaml` `x.accounts`: anyone else worth following. `qwatch check` flags handles that don't resolve.

## Costs

- **Sorsa:** 2 account searches every 10 min plus 3 keyword searches every 2 h comes to about 9,700 requests a month (Starter plan: 10,000). `check` prints the estimate after you edit the config.
- **Claude:** one call per keyword-matched item (Claude Opus 5.5, low effort, about 2,500 input tokens). Roughly $0.01–0.03 per item, and typically 20–60 items a day. The call uses server-side refusal fallbacks, so a declined classification is retried on another model.
- **mempool.space, the public Ethereum RPC, GitHub:** free, within their rate limits. Set `GITHUB_TOKEN` and `ETH_RPC_URL` (for example Alchemy) for headroom.

## Known limits

- **No mempool-wide view.** P2PK spends are caught when they confirm (about 10 minutes). Watched addresses are caught from the mempool. Spotting two conflicting spends of the same exposed coin (the clearest theft signal) needs your own node.
- **Old non-P2PK coins.** Only P2PK spends are detected generally. Exposed P2PKH or reused-address coins are covered only if they are on a watchlist, because checking every input's age would take one API call per input.
- **Theft and migration look the same on-chain.** Alerts describe the destination pattern; they cannot tell an owner from an attacker.
- **One alert per transaction.** A wave like Dec 3 (one 50 BTC coin per transaction) produces one warn post per coin. If that proves too noisy, lower `btc.p2pk.satoshi_era_max_height` (coins older than it always alert as warn) or raise `warn_btc`.
- **Public APIs rate-limit bursts.** `replay-btc` over many blocks can get your IP throttled by mempool.space; the client then fails over to blockstream.info. Normal operation fetches one block about every 10 minutes.
- **NSA and CISA news have no machine-readable feed** (their sites refuse automated clients). They are covered through @NSACyber and @CISAgov on X, plus the CISA advisories feed.
- **X latency is the poll interval** (10 minutes by default); polling more often costs more Sorsa requests.
- **Untrusted text.** Feed and X text is untrusted input. It is escaped before reaching Slack (a post cannot trigger `@channel`), Claude is told to classify and not obey it, and each source's `max_severity` limits how high its items can rank.

## Tests

```bash
.venv/bin/python -m pytest -q
```
