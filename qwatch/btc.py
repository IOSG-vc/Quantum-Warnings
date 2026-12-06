"""Bitcoin watchers, using a public Esplora API (mempool.space) instead of a node.

BtcBlockScanner   - every new block: spends of P2PK outputs (exposed keys,
                    Satoshi-era coins) -> T2, and miner version-bit signalling -> T5.
BtcAddressWatcher - outflows from a watchlist (custodians -> T3, canaries,
                    large exposed holders -> T2), seen from the mempool.
"""

from __future__ import annotations

import hashlib
import logging
import time
from collections import Counter
from dataclasses import dataclass

import httpx

from .alerts import RANK, Alert, btc, esc, link
from .btc_raw import (
    ESPLORA_TYPE_MAP,
    KEY_EXPOSED_TYPES,
    KEY_HIDDEN_TYPES,
    looks_like_p2pk_spend,
    parse_block,
    signal_bits,
)
from .config import load_yaml

log = logging.getLogger(__name__)

YEAR = 365.25 * 86400


class Esplora:
    """Esplora REST client that fails over between API bases (mempool.space, blockstream.info).

    Rate limits (429), server errors and connection failures move on to the next
    base; other 4xx errors are real answers and are raised.
    """

    def __init__(self, http, bases: list[str] | str):
        self.http = http
        self.bases = [b.rstrip("/") for b in ([bases] if isinstance(bases, str) else bases)]
        self.active = 0
        self._tx_cache: dict[str, dict] = {}

    def _get(self, path: str) -> httpx.Response:
        last: Exception | None = None
        for i in range(len(self.bases)):
            idx = (self.active + i) % len(self.bases)
            try:
                r = self.http.get(self.bases[idx] + path, retries=1)
            except httpx.HTTPStatusError as e:
                if e.response.status_code != 429 and e.response.status_code < 500:
                    raise
                last = e
                continue
            except httpx.TransportError as e:
                last = e
                continue
            if idx != self.active:
                log.warning("esplora: %s unavailable, switched to %s", self.bases[self.active], self.bases[idx])
                self.active = idx
            return r
        raise last  # every base failed

    def tip_height(self) -> int:
        return int(self._get("/blocks/tip/height").text)

    def block_hash(self, height: int) -> str:
        return self._get(f"/block-height/{height}").text.strip()

    def raw_block(self, block_hash: str) -> bytes:
        return self._get(f"/block/{block_hash}/raw").content

    def blocks_from(self, height: int) -> list[dict]:
        return self._get(f"/blocks/{height}").json()

    def tx(self, txid: str) -> dict:
        if txid not in self._tx_cache:
            if len(self._tx_cache) > 2000:
                self._tx_cache.clear()
            self._tx_cache[txid] = self._get(f"/tx/{txid}").json()
        return self._tx_cache[txid]

    def address(self, addr: str) -> dict:
        return self._get(f"/address/{addr}").json()

    def address_txs(self, addr: str) -> list[dict]:
        return self._get(f"/address/{addr}/txs").json()

    def script_stats(self, script: bytes) -> dict:
        return self._get(f"/scripthash/{hashlib.sha256(script).hexdigest()}").json()

    def script_txs(self, script: bytes) -> list[dict]:
        return self._get(f"/scripthash/{hashlib.sha256(script).hexdigest()}/txs").json()


def esplora_bases(cfg: dict) -> list[str]:
    b = cfg.get("btc", {})
    return b.get("api_bases") or [b.get("api_base", "https://mempool.space/api")]


# --- destination analysis --------------------------------------------------

EXPOSURE_LABEL = {
    "hidden-fresh": "fresh, key hidden",
    "hidden-reused": "reused address, key still hidden",
    "exposed-spent-before": "address has spent before, key exposed",
    "exposed-type": "key exposed by output type",
    "data": "data",
    "unknown": "non-standard",
}


DUST_SATS = 10_000  # receipts below this (tracking/poisoning dust) don't count as address reuse


@dataclass
class Dest:
    type: str
    value: int
    exposure: str


def _exposure_from_stats(stats: dict) -> str:
    cs, ms = stats.get("chain_stats", {}), stats.get("mempool_stats", {})
    if cs.get("spent_txo_count", 0) + ms.get("spent_txo_count", 0) > 0:
        return "exposed-spent-before"
    if cs.get("tx_count", 0) + ms.get("tx_count", 0) > 1:
        return "hidden-reused"
    return "hidden-fresh"


def _real_receipts(esplora: Esplora, script: bytes | None, addr: str | None) -> int:
    """Count non-dust payments to a script/address (newest 25 confirmed + mempool)."""
    txs = esplora.script_txs(script) if script is not None else esplora.address_txs(addr)
    hexscript = script.hex() if script is not None else None
    return sum(
        1 for t in txs for o in t.get("vout", [])
        if o.get("value", 0) >= DUST_SATS
        and (o.get("scriptpubkey") == hexscript if hexscript else o.get("scriptpubkey_address") == addr)
    )


def classify_dests(esplora: Esplora, outputs: list[tuple[str, int, bytes | None, str | None]], limit: int = 10) -> list[Dest]:
    """outputs: (type, sats, script or None, address or None). Looks up reuse for hidden types."""
    dests = []
    for i, (typ, value, script, addr) in enumerate(outputs):
        if typ == "op_return":
            dests.append(Dest(typ, value, "data"))
        elif typ in KEY_EXPOSED_TYPES:
            dests.append(Dest(typ, value, "exposed-type"))
        elif typ in KEY_HIDDEN_TYPES:
            exposure = "hidden-fresh"
            if i < limit:
                try:
                    stats = esplora.script_stats(script) if script is not None else esplora.address(addr)
                    exposure = _exposure_from_stats(stats)
                    if exposure == "hidden-reused" and _real_receipts(esplora, script, addr) <= 1:
                        exposure = "hidden-fresh"
                except Exception as e:
                    log.debug("reuse lookup failed: %s", e)
            dests.append(Dest(typ, value, exposure))
        else:
            dests.append(Dest(typ, value, "unknown"))
    return dests


def describe_dests(dests: list[Dest], max_lines: int = 6) -> str:
    lines = [f"  {btc(d.value)} → {d.type.upper()} ({EXPOSURE_LABEL[d.exposure]})" for d in dests if d.exposure != "data"]
    if len(lines) > max_lines:
        rest = sum(d.value for d in dests[max_lines:])
        lines = lines[:max_lines] + [f"  …{len(lines) - max_lines} more outputs, {btc(rest)}"]
    return "\n".join(lines)


def dest_pattern(dests: list[Dest]) -> str:
    """fresh | exposed | reused | mixed: where a transaction's value went."""
    value = [d for d in dests if d.exposure != "data"]
    total = sum(d.value for d in value) or 1
    if sum(d.value for d in value if d.exposure == "hidden-fresh") == total:
        return "fresh"
    if sum(d.value for d in value if d.exposure.startswith("exposed")):
        return "exposed"
    if all(d.exposure.startswith("hidden") for d in value):
        return "reused"
    return "mixed"


def pattern_line(dests: list[Dest]) -> str:
    p = dest_pattern(dests)
    if p == "fresh":
        return "Pattern: all value went to fresh outputs whose key stays hidden (fits an owner migrating)."
    if p == "exposed":
        exposed = sum(d.value for d in dests if d.exposure.startswith("exposed"))
        return f"Pattern: {btc(exposed)} went to outputs whose key is exposed (P2TR/P2PK, or an address that has spent before)."
    if p == "reused":
        return ("Pattern: all value went to outputs whose key stays hidden, at addresses that have received "
                "before (consolidating into one address fits a single owner).")
    return "Pattern: mixed destinations, including non-standard outputs."


# How the summary of a run describes each destination pattern.
PATTERN_SUMMARY = {
    "fresh": "to fresh addresses whose key stays hidden (fits an owner migrating)",
    "reused": "to hidden-key addresses that had received before (links the coins to one owner)",
    "exposed": "to outputs whose key is exposed",
    "mixed": "to mixed or non-standard outputs",
}
PATTERN_TAG = {"fresh": "fresh, key hidden", "reused": "address used before", "exposed": "*key exposed*", "mixed": "mixed"}
SUMMARY_TX_LINES = 10


# --- block scanner ----------------------------------------------------------


class BtcBlockScanner:
    name = "btc_blocks"

    def __init__(self, cfg: dict, store, esplora: Esplora, dispatcher):
        b = cfg["btc"]
        self.interval = b.get("block_poll_seconds", 60)
        self.max_catchup = b.get("max_catchup_blocks", 72)
        p = b.get("p2pk", {})
        self.min_sats = int(p.get("min_btc", 1) * 1e8)
        self.warn_sats = int(p.get("warn_btc", 50) * 1e8)
        self.critical_sats = int(p.get("critical_btc", 1000) * 1e8)
        self.satoshi_max = p.get("satoshi_era_max_height", 120000)
        self.cluster_window = p.get("cluster_window_blocks", 6)
        self.cluster_critical = p.get("cluster_critical", 10)
        self.summary_min = p.get("summary_min_txs", 2)
        v = b.get("version_bits", {})
        self.vb_window = v.get("window_blocks", 144)
        self.vb_warn = v.get("warn_share", 0.10)
        self.vb_critical = v.get("critical_share", 0.50)
        self.store = store
        self.esplora = esplora
        self.dispatch = dispatcher

    def poll(self) -> None:
        tip = self.esplora.tip_height()
        last = self.store.get("btc.last_height")
        if last is None:
            self._backfill_version_bits(tip)
            last = tip - 1
        if tip <= last:
            return
        start = max(last + 1, tip - self.max_catchup + 1)
        if start > last + 1:
            log.warning("btc: %d blocks behind, skipping to %d", start - last - 1, start)
        alerts: list[Alert] = []
        try:
            for h in range(start, tip + 1):
                alerts.extend(self.process(h))
                if h < tip:
                    time.sleep(0.5)  # catching up: don't burst raw-block downloads at the public API
        finally:  # blocks already scanned are not scanned again, so post their alerts even if a later one failed
            for a in self.group(alerts):
                self.dispatch.emit(a)

    def process(self, height: int, depth: int = 0) -> list[Alert]:
        block_hash = self.esplora.block_hash(height)
        block = parse_block(self.esplora.raw_block(block_hash))
        recent = self.store.get("btc.recent_hashes", {})
        prev = recent.get(str(height - 1))
        alerts: list[Alert] = []
        if prev and prev != block.prev_hash and depth < 6:
            log.warning("btc: reorg at height %d, rescanning", height - 1)
            alerts.extend(self.process(height - 1, depth + 1))
        alerts.extend(self.scan(height, block))
        self._update_version_bits(height, block.version)
        recent[str(height)] = block_hash
        self.store.set("btc.recent_hashes", {k: v for k, v in recent.items() if int(k) > height - 12})
        self.store.set("btc.last_height", max(height, self.store.get("btc.last_height", 0) or 0))
        return alerts

    # One summary per poll ------------------------------------------------------
    def group(self, alerts: list[Alert]) -> list[Alert]:
        """Fold a poll's per-transaction P2PK warnings, and any cluster alerts, into one summary.
        A single large spend (critical on its own) and small ones (info, for the digest) stay as they are."""
        txs = [a for a in alerts if a.data.get("kind") == "p2pk" and a.severity == "warn"]
        if len(txs) < max(2, self.summary_min):
            return alerts
        clusters = [a for a in alerts if a.data.get("kind") == "p2pk-cluster"]
        folded = {id(a) for a in txs + clusters}
        for a in txs + clusters:
            self.dispatch.fold(a)
        return [a for a in alerts if id(a) not in folded] + [self._summary(txs, bool(clusters))]

    def _summary(self, txs: list[Alert], cluster_hit: bool) -> Alert:
        d = sorted((a.data for a in txs), key=lambda x: x["block"])
        coins = sum(x["coins"] for x in d)
        sats = sum(x["sats"] for x in d)
        lo, hi = d[0]["block"], d[-1]["block"]
        sat_coins = sum(x["coins"] for x in d if x["satoshi"])
        era = "Satoshi-era " if sat_coins == coins else ""
        blocks = f"block {lo:,}" if lo == hi else f"blocks {lo:,}–{hi:,}"
        title = f"{coins} {era}P2PK coins moved: {btc(sats)} in {len(d)} transactions ({blocks})"
        years = sorted({y for x in d for y in x["years"]})
        mined = (f"mined at heights {min(x['mined_lo'] for x in d):,}–{max(x['mined_hi'] for x in d):,}"
                 + (f" ({years[0]}–{years[-1]})" if years else ""))
        if era == "":
            mined += f"; {sat_coins} of the coins are Satoshi-era"
        pats = Counter(x["pattern"] for x in d)
        where = "; ".join(f"{pats[p]} {PATTERN_SUMMARY[p]}" for p in PATTERN_SUMMARY if pats[p])
        peak = max(x["cluster"] for x in d)
        pace = f"up to {peak} P2PK transactions within {self.cluster_window} blocks"
        if cluster_hit:
            pace += (f", at or over the critical threshold of {self.cluster_critical}. Many exposed-key coins moving "
                     "at once is also the pattern an attacker working through the exposed-key list would produce")
        lines = [f"*What moved:* {coins} coin{'s' if coins > 1 else ''}, {mined}.",
                 f"*Where it went:* {where}.",
                 f"*Pace:* {pace}."]
        linked = sum(1 for x in d if x["other_inputs"])
        if linked:
            lines.append(f"*Linked wallet:* {linked} of {len(d)} transactions also spent inputs from another wallet "
                         "(e.g. fee funding), which links the old coins to it.")
        lines.append("_On-chain data cannot tell an owner from someone who broke the key._")
        lines.append("*Transactions:*")
        for x in d[:SUMMARY_TX_LINES]:
            url = f"https://mempool.space/tx/{x['txid']}"
            lines.append(f"• {btc(x['sats'])} · block {x['block']:,} · {link(url, x['txid'][:12] + '…')} · {PATTERN_TAG[x['pattern']]}")
        if len(d) > SUMMARY_TX_LINES:
            lines.append(f"…and {len(d) - SUMMARY_TX_LINES} more. Every transaction in detail: `qwatch replay-btc {lo} {hi}`")
        severity = "critical" if cluster_hit else "warn"
        return Alert(severity, "T2", title, "\n".join(lines), self.name, f"p2pk-batch:{lo}-{hi}:{d[0]['txid'][:16]}")

    # P2PK spends -----------------------------------------------------------
    def scan(self, height: int, block) -> list[Alert]:
        alerts = []
        for tx in block.txs[1:]:
            cands = [i for i in tx.inputs if looks_like_p2pk_spend(i)]
            if not cands:
                continue
            prevs = []
            for txin in cands:
                ptx = self.esplora.tx(txin.prev_txid)
                out = ptx["vout"][txin.prev_vout]
                if out.get("scriptpubkey_type") != "p2pk":
                    continue
                st = ptx.get("status", {})
                prevs.append({
                    "value": out["value"],
                    "height": st.get("block_height"),
                    "time": st.get("block_time"),
                    "coinbase": bool(ptx["vin"] and ptx["vin"][0].get("is_coinbase")),
                })
            if not prevs:
                continue
            total = sum(p["value"] for p in prevs)
            if total < self.min_sats:
                continue
            cluster = self._cluster_add(height, tx.txid)
            alerts.append(self._p2pk_alert(height, block, tx, prevs, total, cluster))
        alerts.extend(self._cluster_alert(height))
        return alerts

    def _p2pk_alert(self, height, block, tx, prevs, total, cluster) -> Alert:
        heights = [p["height"] for p in prevs if p["height"] is not None]
        times = [p["time"] for p in prevs if p["time"]]
        oldest = min(heights) if heights else height
        satoshi = oldest <= self.satoshi_max
        age = (block.timestamp - min(times)) / YEAR if times else 0.0
        severity = "info"
        if satoshi or total >= self.warn_sats:
            severity = "warn"
        if total >= self.critical_sats:
            severity = "critical"
        dests = classify_dests(self.esplora, [(o.type, o.value, o.script, None) for o in tx.outputs])
        era = "Satoshi-era " if satoshi else ""
        first_year = time.gmtime(min(times)).tm_year if times else "?"
        n = len(prevs)
        title = f"{btc(total)} of {era}P2PK coins moved ({n} coin{'s' if n > 1 else ''}, mined from {first_year})"
        pattern = dest_pattern(dests)
        h_range = f"{min(heights):,}–{max(heights):,}" if heights and min(heights) != max(heights) else f"{oldest:,}"
        coinbase = ", block rewards" if all(p["coinbase"] for p in prevs) else ""
        others = len(tx.inputs) - n
        other_inputs = (f"; plus {others} other input{'s' if others > 1 else ''} in the same tx "
                        "(e.g. fee funding from a modern wallet, which links the two)") if others else ""
        url = f"https://mempool.space/tx/{tx.txid}"
        body = "\n".join([
            f"Block {height:,} · tx {link(url, tx.txid[:16] + '…')}",
            f"Inputs: {n} P2PK output{'s' if n > 1 else ''} mined at height {h_range}{coinbase}, dormant up to {age:.1f} years{other_inputs}",
            "Outputs:",
            describe_dests(dests),
            pattern_line(dests),
            f"P2PK spends of ≥{self.min_sats / 1e8:g} BTC in the last {self.cluster_window} blocks: {cluster}",
            "_On-chain data cannot tell an owner from someone who broke the key._",
        ])
        data = {"kind": "p2pk", "txid": tx.txid, "block": height, "sats": total, "coins": n, "satoshi": satoshi,
                "mined_lo": min(heights) if heights else oldest, "mined_hi": max(heights) if heights else oldest,
                "years": sorted({time.gmtime(t).tm_year for t in times}), "pattern": pattern,
                "other_inputs": others > 0, "cluster": cluster}
        return Alert(severity, "T2", title, body, self.name, f"p2pk:{tx.txid}", url, data=data)

    def _cluster_add(self, height: int, txid: str) -> int:
        events = self.store.get("btc.p2pk_events", [])
        if not any(e[1] == txid for e in events):
            events.append([height, txid])
        events = [e for e in events if e[0] > height - self.cluster_window]
        self.store.set("btc.p2pk_events", events)
        return len(events)

    def _cluster_alert(self, height: int) -> list[Alert]:
        events = [e for e in self.store.get("btc.p2pk_events", []) if e[0] > height - self.cluster_window]
        if len(events) < self.cluster_critical:
            return []
        last_alert = self.store.get("btc.cluster_alert_height", -10**9)
        if height - last_alert < self.cluster_window:
            return []
        self.store.set("btc.cluster_alert_height", height)
        title = f"{len(events)} separate transactions spent P2PK coins in the last {self.cluster_window} blocks"
        body = ("Many exposed-key outputs moving at once is the pattern an attacker working through the "
                "exposed-key list would produce. Check the individual T2 alerts and follow-on moves.")
        return [Alert("critical", "T2", title, body, self.name, f"p2pk-cluster:{height}",
                      data={"kind": "p2pk-cluster", "count": len(events)})]

    # version bits ------------------------------------------------------------
    def _backfill_version_bits(self, tip: int) -> None:
        window: dict[str, list[int]] = {}
        h = tip
        while len(window) < self.vb_window and h > 0:
            batch = self.esplora.blocks_from(h)
            if not batch:
                break
            for b in batch:
                window[str(b["height"])] = sorted(signal_bits(b["version"]))
            h = min(b["height"] for b in batch) - 1
        self.store.set("btc.vbits", window)
        log.info("btc: version-bit window backfilled with %d blocks", len(window))

    def _update_version_bits(self, height: int, version: int) -> None:
        window = self.store.get("btc.vbits", {})
        window[str(height)] = sorted(signal_bits(version))
        window = {k: v for k, v in window.items() if int(k) > height - self.vb_window}
        self.store.set("btc.vbits", window)
        if len(window) < self.vb_window // 2:
            return
        counts: dict[int, int] = {}
        for bits in window.values():
            for bit in bits:
                counts[bit] = counts.get(bit, 0) + 1
        alerted = self.store.get("btc.vbits_alerted", {})
        for bit in set(counts) | {int(b) for b in alerted}:
            share = counts.get(bit, 0) / len(window)
            level = "critical" if share >= self.vb_critical else "warn" if share >= self.vb_warn else None
            prev = alerted.get(str(bit))
            if level and RANK[level] > RANK.get(prev, -1):
                title = f"Miners signalling version bit {bit} in {share:.0%} of the last {len(window)} blocks"
                body = ("A soft-fork deployment is being signalled (BIP9). Check which proposal uses this bit: "
                        "a BIP-360/361 activation would show up here first.")
                self.dispatch.emit(Alert(level, "T5", title, body, self.name, f"vbits:{bit}:{level}:{height}"))
                alerted[str(bit)] = level
            elif prev and share < self.vb_warn / 2:
                del alerted[str(bit)]
        self.store.set("btc.vbits_alerted", alerted)


# --- address watchlist ------------------------------------------------------

GROUP_DEFAULTS = {
    "custodian": ("warn", "T3"),
    "exposed": ("warn", "T2"),
    "canary": ("critical", "canary"),
}


class BtcAddressWatcher:
    name = "btc_addresses"

    def __init__(self, cfg: dict, store, esplora: Esplora, dispatcher):
        aw = cfg["btc"].get("address_watch", {})
        self.interval = aw.get("poll_seconds", 120)
        self.critical_sats = int(aw.get("critical_btc", 5000) * 1e8)
        self.entries = (load_yaml(aw.get("file", "watch/btc_addresses.yaml")).get("addresses") or [])
        self.store = store
        self.esplora = esplora
        self.dispatch = dispatcher

    def poll(self) -> None:
        errors = 0
        for e in self.entries:
            try:
                self._check(e)
            except Exception as ex:
                errors += 1
                log.warning("btc address %s: %s", e.get("address"), ex)
            time.sleep(1)  # ~35 addresses: stay under the public API's rate limit
        if self.entries and errors == len(self.entries):
            raise RuntimeError("all address lookups failed")

    def _check(self, e: dict) -> None:
        addr = e["address"]
        baseline = not self.store.get(f"btcaddr.baseline:{addr}")
        for tx in self.esplora.address_txs(addr):
            key = f"{addr}:{tx['txid']}"
            if self.store.seen("btcaddr", key):
                continue
            if not baseline:
                a = self._outflow_alert(e, tx)
                if a:
                    self.dispatch.emit(a)
            self.store.mark_seen("btcaddr", key)  # after handling, so a failed lookup retries
        if baseline:
            self.store.set(f"btcaddr.baseline:{addr}", True)

    def _outflow_alert(self, e: dict, tx: dict) -> Alert | None:
        addr = e["address"]
        spent = sum(v["prevout"]["value"] for v in tx["vin"]
                    if v.get("prevout") and v["prevout"].get("scriptpubkey_address") == addr)
        if not spent:
            return None
        back = sum(o["value"] for o in tx["vout"] if o.get("scriptpubkey_address") == addr)
        net = spent - back
        if net < int(e.get("min_btc", 1) * 1e8):
            return None
        group = e.get("group", "exposed")
        severity, trigger = GROUP_DEFAULTS.get(group, ("warn", "T2"))
        severity = e.get("severity", severity)
        outs = [(ESPLORA_TYPE_MAP.get(o.get("scriptpubkey_type"), "other"), o["value"],
                 bytes.fromhex(o["scriptpubkey"]), None)
                for o in tx["vout"] if o.get("scriptpubkey_address") != addr]
        dests = classify_dests(self.esplora, outs)
        # A large move into hidden-key outputs is a migration (or theft): critical. Topping up an
        # exposed hot wallet is routine for a custodian, so it keeps the group's severity.
        if net >= self.critical_sats and dest_pattern(dests) in ("fresh", "reused"):
            severity = "critical"
        st = tx.get("status", {})
        where = f"block {st['block_height']:,}" if st.get("confirmed") else "mempool (unconfirmed)"
        url = f"https://mempool.space/tx/{tx['txid']}"
        lines = [
            f"Address {link('https://mempool.space/address/' + addr, addr)} · {where} · tx {link(url, tx['txid'][:16] + '…')}",
            f"Sent out: {btc(net)}" + (f" (plus {btc(back)} change back to the same address, so its key stays exposed)" if back else ""),
            "Outputs:",
            describe_dests(dests),
            pattern_line(dests),
        ]
        if group == "canary":
            lines.append("This key has been public for years. A spend means the owner is back or the key was broken.")
        elif group == "custodian":
            lines.append("Moving to fresh hidden-key outputs is a de-risking step, and also a signal (trigger 3).")
        return Alert(severity, trigger, f"{e.get('label', addr)}: {btc(net)} sent out", "\n".join(lines),
                     self.name, f"btcaddr:{addr}:{tx['txid']}", url)
