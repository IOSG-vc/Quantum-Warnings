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
| **T2** Dormant or exposed coins moving | Every Bitcoin block (raw block, parsed locally) | Any spend of a **P2PK** output (public key on-chain since it was mined). Satoshi-era coins (height ≤ 120,000) alert as warn; ≥1,000 BTC, or ≥10 separate P2PK-spending transactions within 6 blocks, as critical. Each alert says whether the coins went to fresh hidden-key outputs (fits an owner migrating) or to exposed ones. When a run finds several, it posts one summary instead of one post per coin |
| | Watched Ethereum accounts | Nonce rises on an exposed-key account (you add the list) |
| **T3** Custodian leaving exposed addresses | `watch/btc_addresses.yaml`, polled on every run (every 2 min on your own machine), including the mempool | Outflows, with each destination classified as fresh and hidden, reused, or exposed (P2TR/P2PK, or an address that has spent before) |
| **T4** Key rotation or incident | USDC and USDT contracts, plus multisigs you add | Ownership, proxy admin or upgrade, minter, pause and multisig signer or threshold events; USDT `owner()` is polled because it emits no event; large mints. Plus incident keywords in text sources |
| **T5** Bitcoin governance | GitHub `bitcoin/bips` and `bitcoin/bitcoin`, Delving Bitcoin, Optech, Core releases, block headers | A BIP-360 or BIP-361 **status change** is critical. **Miners signalling** a soft fork (version bits 0-12 in ≥10% / ≥50% of the last 144 blocks) is warn / critical. New P2MR or PQ pull requests are triaged |
| **T6** Ethereum PQ timelines | EF blog, ethresear.ch, `ethereum/EIPs`, `ethereum/pm`, @ethereum on X | Keyword filter, then Claude classifies |
| **Canaries** | Genesis address; 2015 puzzle keys #140-#160 | Their public keys have been exposed for years. A spend means the owner is back or the key was broken. Puzzle #150 and above are critical |

## Setup on GitHub Actions (no server)

`.github/workflows/qwatch.yml` runs `qwatch tick` every 4 hours (00:17, 04:17, 08:17 ... UTC). Each run catches up on everything since the last one, posts alerts and sends the digest on the 08:17 run. To poll more often, change the `cron` line in the workflow and the X intervals in `config.yaml`. State is carried between runs in the Actions cache.

1. Add the keys as repository secrets: **Settings > Secrets and variables > Actions > New repository secret**, or from your own terminal with `gh secret set NAME -R IOSG-vc/Quantum-Warnings` (it prompts for the value, so the key never lands in your shell history).

   | Secret | |
   |---|---|
   | `SLACK_WEBHOOK_URL` | Required. Slack incoming webhook for the alerts channel. Runs fail until it is set, so alerts never go to the log instead |
   | `SORSA_API_KEY` | X monitoring. Without it the X watchers are off |
   | `ETH_RPC_URL` | Optional: your own Ethereum RPC (default: public node) |

   GitHub API calls use the workflow's own token; nothing to add.

   **Claude triage (optional), with no key stored:** in the Claude Console, open **Workload identity > Connect workload > GitHub Actions** (an organization admin has to do this). Limit the rule to this repository's `main` branch: subject `repo:IOSG-vc/Quantum-Warnings:ref:refs/heads/main`, claim `repository_owner` = `IOSG-vc`, audience `https://api.anthropic.com`, scope `workspace:developer`. Then add the four IDs it shows as repository **variables** (the Variables tab next to Secrets; they are identifiers, not secrets): `ANTHROPIC_FEDERATION_RULE_ID`, `ANTHROPIC_ORGANIZATION_ID`, `ANTHROPIC_SERVICE_ACCOUNT_ID`, `ANTHROPIC_WORKSPACE_ID`. Each run then gets a short-lived Anthropic token from GitHub's proof of which repo and branch it is. An `ANTHROPIC_API_KEY` secret works too, but is a long-lived key to guard and rotate.
2. **Actions > qwatch > Run workflow**, command `check`: tests every source and posts a test message to Slack.
3. From then on it runs by itself. The first run records what already exists and alerts only on what comes after.

## Setup on your own machine

```bash
uv venv .venv && uv pip install --python .venv/bin/python -e '.[dev]'
cp .env.example .env     # then fill in SLACK_WEBHOOK_URL and SORSA_API_KEY
ant auth login           # or set ANTHROPIC_API_KEY in .env (optional: Claude triage)
.venv/bin/python -m qwatch check     # tests every source, Slack, Sorsa handles and budget
```

## Run

```bash
.venv/bin/python -m qwatch run                 # all watchers, forever
.venv/bin/python -m qwatch once [watcher]      # one poll; watcher names: btc_blocks, btc_addresses,
                                               #   eth_contracts, eth_accounts, feeds, github, x_accounts, x_search
.venv/bin/python -m qwatch tick                # poll only the watchers that are due (what Actions runs)
.venv/bin/python -m qwatch digest              # send the digest now
.venv/bin/python -m qwatch replay-btc 978520 978530   # scan past blocks for P2PK spends (prints only)
--dry-run                                      # print alerts instead of posting
```

On first start, each source records what already exists and alerts only on new items after that, so you are not flooded with history. State lives in `data/qwatch.db` (SQLite), which also keeps a log of every alert.

To keep it running on a Mac, use a `launchd` agent or `tmux`. On a small Linux VM, use a `systemd` service with `Restart=always`. It needs no inbound ports and uses little CPU or memory.

## Lists to fill in (memo action 3)

- `watch/btc_addresses.yaml`: Binance's exposed cold wallets and the top 40 of the Project Eleven Bitcoin Risq List are in, except 8 long P2WSH addresses (ranks 6, 12, 19, 22, 25, 29, 34 and 39) still to add.
- `watch/eth_contracts.yaml`: admin multisigs of major public infrastructure, such as bridges and stablecoin issuers (`kind: safe`).
- `watch/eth_accounts.yaml`: the Ethereum Risq List EOAs still holding 90,000 ETH or more are in. Mark an account `busy: true` if it signs routinely, so it alerts only on a large balance drop.
- `config.yaml` `x.accounts`: anyone else worth following. `qwatch check` flags handles that don't resolve.

This repo is public, so never list fund or portfolio-company addresses.

## Costs

- **Sorsa:** one request per call, whatever it returns. One combined account search every 4 hours plus 3 X-wide searches once a day comes to about 270 requests a month (Starter plan: 10,000); a busy stretch adds an extra page now and then. `check` prints the estimate after you edit the config.
- **Claude:** one call per keyword-matched item (Claude Opus 5.5, low effort, about 2,500 input tokens). Roughly $0.01–0.03 per item, and typically 20–60 items a day. The call uses server-side refusal fallbacks, so a declined classification is retried on another model.
- **GitHub Actions:** free while the repo is public. In a private repo, 6 runs a day of 1–3 minutes each is about 400 minutes a month, within the organization's included minutes.
- **mempool.space, the public Ethereum RPC, GitHub:** free, within their rate limits. Set `GITHUB_TOKEN` and `ETH_RPC_URL` (for example Alchemy) for headroom.

## Known limits

- **No mempool-wide view.** P2PK spends are caught when they confirm (about 10 minutes). Watched addresses are caught from the mempool. Spotting two conflicting spends of the same exposed coin (the clearest theft signal) needs your own node.
- **Old non-P2PK coins.** Only P2PK spends are detected generally. Exposed P2PKH or reused-address coins are covered only if they are on a watchlist, because checking every input's age would take one API call per input.
- **Theft and migration look the same on-chain.** Alerts describe the destination pattern; they cannot tell an owner from an attacker.
- **One summary per run.** Waves like Dec 3–6 (hundreds of 50 BTC coins, one per transaction) produce one post per run: count, BTC, coin ages, destinations, pace and the first 10 transactions. It is critical when 10 or more moved within 6 blocks. `replay-btc` still prints every transaction.
- **Public APIs rate-limit bursts.** `replay-btc` over many blocks can get your IP throttled by mempool.space; the client then fails over to blockstream.info. Normal operation fetches one block about every 10 minutes.
- **NSA and CISA news have no machine-readable feed** (their sites refuse automated clients). They are covered through @NSACyber and @CISAgov on X, plus the CISA advisories feed.
- **On the 4-hour schedule, an alert can arrive up to about 4 hours after the event**, including for watched addresses (polled every 2 minutes when run on your own machine). GitHub can start scheduled runs late, or skip them when it is busy; the next run catches up on missed blocks (up to 72) and items. A watched address with more than about 25 transactions in one gap can have some missed.
- **Public repo on Actions:** run logs are public and include alert titles, and GitHub turns off scheduled workflows after 60 days without a commit. A private repo avoids both.
- **X latency is the poll interval** (10 minutes by default); polling more often costs more Sorsa requests.
- **Untrusted text.** Feed and X text is untrusted input. It is escaped before reaching Slack (a post cannot trigger `@channel`), Claude is told to classify and not obey it, and each source's `max_severity` limits how high its items can rank.

## Tests

```bash
.venv/bin/python -m pytest -q
```
