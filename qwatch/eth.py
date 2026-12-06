"""Ethereum watchers over plain JSON-RPC (any provider; public node by default).

EthContractWatcher - admin/key events on stablecoins, bridges and multisigs -> T4
EthAccountWatcher  - exposed-key accounts (EOAs) that start moving -> T2
"""

from __future__ import annotations

import logging

from .alerts import Alert, esc, link
from .config import load_yaml
from .keccak import event_topic

log = logging.getLogger(__name__)

ALL = "*"
# signature -> (severity, description, kinds it applies to, mint amount data-word index or None)
EVENTS: dict[str, tuple[str, str, tuple[str, ...], int | None]] = {
    # Generic admin events (OpenZeppelin Ownable / proxies / AccessControl / Pausable)
    "OwnershipTransferred(address,address)": ("critical", "Ownership transferred", (ALL,), None),
    "AdminChanged(address,address)": ("critical", "Proxy admin changed", (ALL,), None),
    "Upgraded(address)": ("critical", "Contract upgraded to a new implementation", (ALL,), None),
    "BeaconUpgraded(address)": ("critical", "Beacon upgraded", (ALL,), None),
    "Paused(address)": ("critical", "Contract paused", (ALL,), None),
    "RoleGranted(bytes32,address,address)": ("warn", "Role granted", (ALL,), None),
    "RoleRevoked(bytes32,address,address)": ("warn", "Role revoked", (ALL,), None),
    # USDC (FiatToken)
    "MasterMinterChanged(address)": ("critical", "Master minter changed", ("usdc",), None),
    "MinterRemoved(address)": ("warn", "Minter removed", ("usdc",), None),
    "MinterConfigured(address,uint256)": ("info", "Minter allowance configured", ("usdc",), None),
    "PauserChanged(address)": ("warn", "Pauser changed", ("usdc",), None),
    "BlacklisterChanged(address)": ("info", "Blacklister changed", ("usdc",), None),
    "RescuerChanged(address)": ("info", "Rescuer changed", ("usdc",), None),
    "Pause()": ("critical", "Token paused", ("usdc", "usdt"), None),
    "Mint(address,address,uint256)": ("mint", "Mint", ("usdc",), 0),
    # USDT (TetherToken)
    "Issue(uint256)": ("mint", "Issue (mint)", ("usdt",), 0),
    "Deprecate(address)": ("critical", "Token contract deprecated (moved to a new address)", ("usdt",), None),
    # Safe multisig
    "AddedOwner(address)": ("warn", "Multisig signer added", ("safe",), None),
    "RemovedOwner(address)": ("warn", "Multisig signer removed", ("safe",), None),
    "ChangedThreshold(uint256)": ("warn", "Multisig threshold changed", ("safe",), None),
    "EnabledModule(address)": ("warn", "Multisig module enabled", ("safe",), None),
    "DisabledModule(address)": ("warn", "Multisig module disabled", ("safe",), None),
    "ChangedGuard(address)": ("warn", "Multisig guard changed", ("safe",), None),
    "ChangedFallbackHandler(address)": ("info", "Multisig fallback handler changed", ("safe",), None),
    "ChangedMasterCopy(address)": ("critical", "Multisig implementation changed", ("safe",), None),
}
TOPICS = {event_topic(sig): sig for sig in EVENTS}
OWNER_SELECTOR = "0x8da5cb5b"  # owner()


class EthRpc:
    def __init__(self, http, url: str):
        self.http = http
        self.url = url
        self._id = 0

    def call(self, method: str, params: list):
        self._id += 1
        r = self.http.post_json(self.url, {"jsonrpc": "2.0", "id": self._id, "method": method, "params": params})
        if "error" in r:
            raise RuntimeError(f"{method}: {r['error']}")
        return r["result"]

    def batch(self, calls: list[tuple[str, list]]) -> list:
        payload = [{"jsonrpc": "2.0", "id": i, "method": m, "params": p} for i, (m, p) in enumerate(calls)]
        resp = self.http.post_json(self.url, payload)
        by_id = {r["id"]: r for r in resp}
        out = []
        for i in range(len(calls)):
            r = by_id.get(i, {})
            if "error" in r or "result" not in r:
                raise RuntimeError(f"batch call {calls[i][0]} failed: {r.get('error')}")
            out.append(r["result"])
        return out

    def block_number(self) -> int:
        return int(self.call("eth_blockNumber", []), 16)


def _word_to_addr(word: str) -> str:
    return "0x" + word[-40:]


def _fmt_args(log_entry: dict) -> str:
    parts = []
    for t in log_entry["topics"][1:]:
        parts.append(_word_to_addr(t) if t[2:26] == "0" * 24 else t)
    data = log_entry.get("data", "0x")[2:]
    for i in range(0, len(data), 64):
        w = data[i : i + 64]
        parts.append(_word_to_addr(w) if w[:24] == "0" * 24 and int(w, 16) > 2**100 else str(int(w, 16)))
    return ", ".join(parts)


class EthContractWatcher:
    name = "eth_contracts"

    def __init__(self, cfg: dict, store, rpc: EthRpc, dispatcher):
        e = cfg.get("eth", {})
        self.interval = e.get("poll_seconds", 60)
        self.confirmations = e.get("confirmations", 3)
        self.max_range = e.get("max_block_range", 1000)
        self.contracts = {c["address"].lower(): c for c in
                          (load_yaml(e.get("contracts_file", "watch/eth_contracts.yaml")).get("contracts") or [])}
        self.store = store
        self.rpc = rpc
        self.dispatch = dispatcher

    def poll(self) -> None:
        if not self.contracts:
            return
        self._poll_owners()
        head = self.rpc.block_number() - self.confirmations
        last = self.store.get("eth.last_block")
        if last is None:
            self.store.set("eth.last_block", head)
            return
        if head - last > 5 * self.max_range:
            log.warning("eth: %d blocks behind, skipping ahead", head - last)
            last = head - 5 * self.max_range
        while last < head:
            to = min(head, last + self.max_range)
            logs = self.rpc.call("eth_getLogs", [{
                "fromBlock": hex(last + 1),
                "toBlock": hex(to),
                "address": list(self.contracts),
                "topics": [list(TOPICS)],
            }])
            for entry in logs:
                a = self._alert(entry)
                if a:
                    self.dispatch.emit(a)
            last = to
            self.store.set("eth.last_block", last)

    def _alert(self, entry: dict) -> Alert | None:
        if entry.get("removed"):
            return None
        c = self.contracts.get(entry["address"].lower())
        sig = TOPICS.get(entry["topics"][0]) if entry.get("topics") else None
        if not c or not sig:
            return None
        severity, desc, kinds, amount_word = EVENTS[sig]
        if ALL not in kinds and c.get("kind", "generic") not in kinds:
            return None
        label = c.get("label", c["address"])
        title = f"{label}: {desc}"
        if severity == "mint":
            data = entry.get("data", "0x")[2:]
            raw = int(data[amount_word * 64 : amount_word * 64 + 64] or "0", 16)
            usd = raw / 10 ** c.get("decimals", 6)
            if usd >= c.get("mint_warn_usd", float("inf")):
                severity = "warn"
            elif usd >= c.get("mint_info_usd", float("inf")):
                severity = "info"
            else:
                return None
            title = f"{label}: {desc} of ${usd:,.0f}"
        txh = entry["transactionHash"]
        url = f"https://etherscan.io/tx/{txh}"
        body = "\n".join([
            f"Event `{sig}` · block {int(entry['blockNumber'], 16):,} · tx {link(url, txh[:18] + '…')}",
            f"Arguments: `{esc(_fmt_args(entry))}`",
            "Admin and minting keys are the single points of failure if 256-bit curves weaken (trigger 4).",
        ])
        return Alert(severity, "T4", title, body, self.name, f"eth:{txh}:{entry['logIndex']}", url)

    def _poll_owners(self) -> None:
        for addr, c in self.contracts.items():
            if not c.get("poll_owner"):
                continue
            owner = _word_to_addr(self.rpc.call("eth_call", [{"to": addr, "data": OWNER_SELECTOR}, "latest"]))
            key = f"eth.owner:{addr}"
            prev = self.store.get(key)
            if prev and prev != owner:
                url = f"https://etherscan.io/address/{addr}"
                self.dispatch.emit(Alert(
                    "critical", "T4", f"{c.get('label', addr)}: owner changed",
                    f"`owner()` went from `{prev}` to `{owner}`. This contract emits no event for it, so it is polled.",
                    self.name, f"eth.owner:{addr}:{owner}", url))
            if prev != owner:
                self.store.set(key, owner)


class EthAccountWatcher:
    name = "eth_accounts"

    def __init__(self, cfg: dict, store, rpc: EthRpc, dispatcher):
        e = cfg.get("eth", {})
        self.interval = e.get("poll_seconds", 60)
        self.accounts = load_yaml(e.get("accounts_file", "watch/eth_accounts.yaml")).get("accounts") or []
        self.store = store
        self.rpc = rpc
        self.dispatch = dispatcher

    def poll(self) -> None:
        if not self.accounts:
            return
        calls = []
        for a in self.accounts:
            calls.append(("eth_getTransactionCount", [a["address"], "latest"]))
            calls.append(("eth_getBalance", [a["address"], "latest"]))
        res = self.rpc.batch(calls)
        for i, a in enumerate(self.accounts):
            nonce, bal = int(res[2 * i], 16), int(res[2 * i + 1], 16) / 1e18
            key = f"eth.acct:{a['address'].lower()}"
            prev = self.store.get(key)
            self.store.set(key, [nonce, bal])
            if not prev or nonce <= prev[0]:
                continue
            drop = prev[1] - bal
            min_eth = a.get("min_eth", 100)
            if a.get("busy") and drop < min_eth:
                continue  # a busy wallet signs every day; only a large drop is news
            severity = "warn" if drop >= min_eth else "info"
            url = f"https://etherscan.io/address/{a['address']}"
            self.dispatch.emit(Alert(
                severity, "T2", f"{a.get('label', a['address'])}: sent {nonce - prev[0]} transaction(s)",
                f"Nonce {prev[0]} → {nonce}. Balance {prev[1]:,.2f} → {bal:,.2f} ETH (change {-drop:+,.2f}).",
                self.name, f"eth.acct:{a['address'].lower()}:{nonce}", url))
