"""Minimal Bitcoin block/transaction parser and script classification.

We fetch whole raw blocks (one HTTP request per block) and parse them locally,
so we never need our own node. Only the fields the watchers use are decoded.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field

# Output types whose public key is NOT on-chain until the output is spent.
KEY_HIDDEN_TYPES = {"p2pkh", "p2sh", "p2wpkh", "p2wsh", "p2mr"}
# Output types whose public key (or Taproot output key) is on-chain from funding.
KEY_EXPOSED_TYPES = {"p2pk", "p2tr"}

# Esplora/mempool.space type names -> ours
ESPLORA_TYPE_MAP = {
    "v0_p2wpkh": "p2wpkh",
    "v0_p2wsh": "p2wsh",
    "v1_p2tr": "p2tr",
    "op_return": "op_return",
    "p2pk": "p2pk",
    "p2pkh": "p2pkh",
    "p2sh": "p2sh",
}


def dsha256(b: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(b).digest()).digest()


@dataclass
class TxIn:
    prev_txid: str
    prev_vout: int
    script_sig: bytes
    sequence: int
    witness: list[bytes] = field(default_factory=list)

    @property
    def is_coinbase(self) -> bool:
        return self.prev_txid == "00" * 32 and self.prev_vout == 0xFFFFFFFF


@dataclass
class TxOut:
    value: int  # satoshis
    script: bytes

    @property
    def type(self) -> str:
        return script_type(self.script)


@dataclass
class Tx:
    txid: str
    inputs: list[TxIn]
    outputs: list[TxOut]


@dataclass
class Block:
    hash: str
    version: int
    prev_hash: str
    timestamp: int
    txs: list[Tx]


class _Reader:
    __slots__ = ("b", "i")

    def __init__(self, b: bytes, i: int = 0):
        self.b = b
        self.i = i

    def read(self, n: int) -> bytes:
        if self.i + n > len(self.b):
            raise ValueError("unexpected end of data")
        out = self.b[self.i : self.i + n]
        self.i += n
        return out

    def u32(self) -> int:
        return int.from_bytes(self.read(4), "little")

    def u64(self) -> int:
        return int.from_bytes(self.read(8), "little")

    def varint(self) -> int:
        first = self.read(1)[0]
        if first < 0xFD:
            return first
        if first == 0xFD:
            return int.from_bytes(self.read(2), "little")
        if first == 0xFE:
            return int.from_bytes(self.read(4), "little")
        return int.from_bytes(self.read(8), "little")

    def varbytes(self) -> bytes:
        return self.read(self.varint())


def _parse_tx(r: _Reader) -> Tx:
    start = r.i
    r.read(4)  # version
    segwit = r.b[r.i] == 0x00 and r.b[r.i + 1] == 0x01
    if segwit:
        r.read(2)
    io_start = r.i
    inputs = []
    for _ in range(r.varint()):
        prev = r.read(32)[::-1].hex()
        vout = r.u32()
        script = r.varbytes()
        seq = r.u32()
        inputs.append(TxIn(prev, vout, script, seq))
    outputs = []
    for _ in range(r.varint()):
        value = r.u64()
        outputs.append(TxOut(value, r.varbytes()))
    io_end = r.i
    if segwit:
        for txin in inputs:
            txin.witness = [r.varbytes() for _ in range(r.varint())]
    lock_start = r.i
    r.read(4)  # locktime
    if segwit:
        stripped = r.b[start : start + 4] + r.b[io_start:io_end] + r.b[lock_start : lock_start + 4]
    else:
        stripped = r.b[start : r.i]
    return Tx(dsha256(stripped)[::-1].hex(), inputs, outputs)


def parse_tx(raw: bytes) -> Tx:
    return _parse_tx(_Reader(raw))


def parse_header(raw: bytes) -> tuple[str, int, str, int]:
    """Return (hash, version, prev_hash, timestamp) from an 80-byte header."""
    if len(raw) < 80:
        raise ValueError("header too short")
    h = raw[:80]
    return (
        dsha256(h)[::-1].hex(),
        int.from_bytes(h[0:4], "little"),
        h[4:36][::-1].hex(),
        int.from_bytes(h[68:72], "little"),
    )


def parse_block(raw: bytes) -> Block:
    bhash, version, prev, ts = parse_header(raw)
    r = _Reader(raw, 80)
    txs = [_parse_tx(r) for _ in range(r.varint())]
    if r.i != len(raw):
        raise ValueError(f"trailing bytes after block: {len(raw) - r.i}")
    return Block(bhash, version, prev, ts, txs)


def script_type(s: bytes) -> str:
    n = len(s)
    if n == 25 and s[0] == 0x76 and s[1] == 0xA9 and s[2] == 0x14 and s[23] == 0x88 and s[24] == 0xAC:
        return "p2pkh"
    if n == 23 and s[0] == 0xA9 and s[1] == 0x14 and s[22] == 0x87:
        return "p2sh"
    if n == 22 and s[0] == 0x00 and s[1] == 0x14:
        return "p2wpkh"
    if n == 34 and s[0] == 0x00 and s[1] == 0x20:
        return "p2wsh"
    if n == 34 and s[0] == 0x51 and s[1] == 0x20:
        return "p2tr"
    if n == 34 and s[0] == 0x52 and s[1] == 0x20:
        return "p2mr"  # BIP-360 witness v2, once activated
    if (n == 35 and s[0] == 33 and s[-1] == 0xAC) or (n == 67 and s[0] == 65 and s[-1] == 0xAC):
        return "p2pk"
    if n >= 1 and s[0] == 0x6A:
        return "op_return"
    return "other"


def parse_pushes(script: bytes) -> list[bytes] | None:
    """Split a script into data pushes; None if it contains any non-push opcode."""
    out: list[bytes] = []
    i, n = 0, len(script)
    while i < n:
        op = script[i]
        i += 1
        if op == 0:
            size = 0
        elif op <= 75:
            size = op
        elif op == 76:
            if i + 1 > n:
                return None
            size = script[i]
            i += 1
        elif op == 77:
            if i + 2 > n:
                return None
            size = int.from_bytes(script[i : i + 2], "little")
            i += 2
        elif op == 78:
            if i + 4 > n:
                return None
            size = int.from_bytes(script[i : i + 4], "little")
            i += 4
        else:
            return None
        if i + size > n:
            return None
        out.append(script[i : i + size])
        i += size
    return out


def looks_like_p2pk_spend(txin: TxIn) -> bool:
    """A P2PK spend's scriptSig is a single DER signature push and has no witness.

    This is a cheap pre-filter; callers confirm with the prevout's script type.
    """
    if txin.is_coinbase or txin.witness:
        return False
    pushes = parse_pushes(txin.script_sig)
    return pushes is not None and len(pushes) == 1 and 9 <= len(pushes[0]) <= 73 and pushes[0][0] == 0x30


def signal_bits(version: int, max_bit: int = 12) -> set[int]:
    """BIP9 deployment bits signalled in a block version.

    Bits 13-28 are excluded: BIP320 leaves them to miners for version rolling,
    so they look like noise.
    """
    if version & 0xE0000000 != 0x20000000:
        return set()
    return {b for b in range(max_bit + 1) if (version >> b) & 1}
