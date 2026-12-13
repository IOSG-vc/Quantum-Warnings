"""Offline unit tests. Run: .venv/bin/python -m pytest -q"""

from qwatch.alerts import Alert, Dispatcher, esc
from qwatch.btc_raw import TxIn, looks_like_p2pk_spend, parse_pushes, parse_tx, script_type, signal_bits
from qwatch.eth import EVENTS, TOPICS
from qwatch.github import bip_status
from qwatch.keccak import event_topic, keccak256
from qwatch.store import Store
from qwatch.text import Keywords
from qwatch.x_sorsa import account_queries, item_from_tweet

# The first person-to-person bitcoin transaction (block 170): spends the P2PK
# coinbase output of block 9 to two P2PK outputs.
TX170 = bytes.fromhex(
    "0100000001c997a5e56e104102fa209c6a852dd90660a20b2d9c352423edce25857fcd3704000000004847304402204e45e16932"
    "b8af514961a1d3a1a25fdf3f4f7732e9d624c6c61548ab5fb8cd410220181522ec8eca07de4860a4acdd12909d831cc56cbbac46"
    "22082221a8768d1d0901ffffffff0200ca9a3b00000000434104ae1a62fe09c5f51b13905f07f06b99a2f7159b2225f374cd378d"
    "71302fa28414e7aab37397f554a7df5f142c21c1b7303b8a0626f1baded5c72a704f7e6cd84cac00286bee0000000043410411db"
    "93e1dcdb8a016b49840f8c53bc1eb68a382e97b1482ecad7b148a6909a5cb2e0eaddfb84ccf9744464f82e160bfa9b8b64f9d4c0"
    "3f999b8643f656b412a3ac00000000"
)


def test_keccak_vectors():
    assert keccak256(b"").hex() == "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
    assert event_topic("Transfer(address,address,uint256)") == \
        "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"
    assert len(TOPICS) == len(EVENTS)


def test_parse_block_170_tx():
    tx = parse_tx(TX170)
    assert tx.txid == "f4184fc596403b9d638783cf57adfe4c75c605f6356fbc91338530e9831e9e16"
    assert tx.inputs[0].prev_txid == "0437cd7f8525ceed2324359c2d0ba26006d92d856a9c20fa0241106ee5a597c9"
    assert [o.type for o in tx.outputs] == ["p2pk", "p2pk"]
    assert [o.value for o in tx.outputs] == [10 * 10**8, 40 * 10**8]
    assert looks_like_p2pk_spend(tx.inputs[0])


def test_p2pk_spend_filter_rejects_other_spends():
    sig = bytes([0x30]) + b"\x01" * 70
    pubkey = b"\x02" + b"\x11" * 32
    p2pkh = TxIn("ab" * 32, 0, bytes([len(sig)]) + sig + bytes([len(pubkey)]) + pubkey, 0)
    segwit = TxIn("ab" * 32, 0, b"", 0, witness=[sig, pubkey])
    coinbase = TxIn("00" * 32, 0xFFFFFFFF, bytes([len(sig)]) + sig, 0)
    assert not looks_like_p2pk_spend(p2pkh)
    assert not looks_like_p2pk_spend(segwit)
    assert not looks_like_p2pk_spend(coinbase)
    assert parse_pushes(b"\x76\xa9") is None  # opcodes, not pushes


def test_script_types():
    assert script_type(bytes([0x00, 0x14]) + b"\x00" * 20) == "p2wpkh"
    assert script_type(bytes([0x00, 0x20]) + b"\x00" * 32) == "p2wsh"
    assert script_type(bytes([0x51, 0x20]) + b"\x00" * 32) == "p2tr"
    assert script_type(bytes([0x52, 0x20]) + b"\x00" * 32) == "p2mr"
    assert script_type(bytes([0xA9, 0x14]) + b"\x00" * 20 + bytes([0x87])) == "p2sh"
    assert script_type(bytes([0x6A, 0x01, 0x00])) == "op_return"


def test_signal_bits_ignores_version_rolling():
    assert signal_bits(0x20000000) == set()
    assert signal_bits(0x22000000) == set()  # bit 25: BIP320 version rolling
    assert signal_bits(0x20000004) == {2}
    assert signal_bits(0x00000004) == set()  # not a BIP9 version


def test_keywords():
    k = Keywords({
        "strong": {"T5": [r"\bBIP[- ]?36[01]\b"], "T1": ["secp256k1", r"\bquantum\b"]},
        "incident": ["compromised"], "incident_context": ["binance"],
    })
    assert k.match("BIP-360 and quantum")[1] == "T5"
    assert k.match("secp256k1 weakened")[1] == "T1"
    assert k.match("Binance keys compromised")[1] == "T4"
    assert k.match("Some server compromised")[0] == []
    assert k.match("quantumleap")[0] == []


def test_bip_status():
    assert bip_status("<pre>\n  BIP: 360\n  Status: Draft\n  Type: Specification\n</pre>") == "Draft"


def test_account_queries_fit_limit():
    handles = [f"handle{i:02d}" for i in range(40)]
    qs = account_queries(handles)
    assert all(len(q) <= 400 for q in qs)
    assert sum(q.count("from:") for q in qs) == 40


def test_tweet_item_uses_original_for_reposts():
    t = {"id": "2", "full_text": "RT", "user": {"username": "bob"},
         "retweeted_status": {"id": "1", "full_text": "secp256k1 news", "user": {"username": "alice"}}}
    item = item_from_tweet(t)
    assert item.item_id == "1" and item.author == "@alice" and "reposted by @bob" in item.title


def test_dispatcher_dedupes_and_holds_alerts_for_the_summary(capsys):
    d = Dispatcher(Store(":memory:"), None, dry_run=True)
    a = Alert("critical", "T2", "title", "body", "test", "k1")
    assert d.emit(a) is True
    assert d.emit(a) is False  # same key never alerts twice
    d.emit(Alert("info", "T5", "digest item", "", "test", "k2"))
    assert capsys.readouterr().out == ""  # nothing posts as it happens
    assert [r["severity"] for r in d.store.alerts_since(0)] == ["critical", "info"]

    d = Dispatcher(Store(":memory:"), None, dry_run=True, immediate=["critical"])
    d.emit(Alert("critical", "T2", "now", "", "test", "k3"))
    d.emit(Alert("warn", "T2", "later", "", "test", "k4"))
    out = capsys.readouterr().out
    assert "CRITICAL" in out and "later" not in out


def test_slack_escaping_blocks_mentions():
    assert esc("<!channel> & <https://x|y>") == "&lt;!channel&gt; &amp; &lt;https://x|y&gt;"


def test_health_alert_after_repeated_failures(capsys):
    d = Dispatcher(Store(":memory:"), None, dry_run=True)
    for _ in range(5):
        d.health("feeds", RuntimeError("boom"))
    assert any("feeds is failing" in r["title"] for r in d.store.alerts_since(0))
    d.health("feeds")
    assert any("recovered" in r["title"] for r in d.store.alerts_since(0))


def test_esplora_fails_over_on_connection_errors_and_rate_limits():
    import httpx

    from qwatch.btc import Esplora

    class FakeHttp:
        def __init__(self):
            self.calls = []

        def get(self, url, retries=3):
            self.calls.append(url)
            if url.startswith("https://a"):
                raise httpx.ConnectTimeout("timed out")
            if url.startswith("https://b"):
                req = httpx.Request("GET", url)
                raise httpx.HTTPStatusError("429", request=req, response=httpx.Response(429, request=req))
            return httpx.Response(200, text="978700", request=httpx.Request("GET", url))

    http = FakeHttp()
    e = Esplora(http, ["https://a/api", "https://b/api", "https://c/api"])
    assert e.tip_height() == 978700
    assert e.active == 2  # sticks with the base that worked
    e.tip_height()
    assert http.calls[-1] == "https://c/api/blocks/tip/height"


def test_esplora_raises_real_4xx_without_failover():
    import httpx
    import pytest

    from qwatch.btc import Esplora

    class FakeHttp:
        def get(self, url, retries=3):
            req = httpx.Request("GET", url)
            raise httpx.HTTPStatusError("400", request=req, response=httpx.Response(400, request=req))

    with pytest.raises(httpx.HTTPStatusError):
        Esplora(FakeHttp(), ["https://a/api", "https://b/api"]).address("not-an-address")


def test_dust_receipts_do_not_count_as_reuse():
    from qwatch.btc import classify_dests

    script = bytes([0x00, 0x20]) + b"\x07" * 32

    class FakeEsplora:
        def script_stats(self, s):
            return {"chain_stats": {"tx_count": 3, "spent_txo_count": 0}, "mempool_stats": {}}

        def script_txs(self, s):
            out = lambda v: {"vout": [{"scriptpubkey": s.hex(), "value": v}]}
            return [out(333), out(333), out(5_000_000_000)]

    [d] = classify_dests(FakeEsplora(), [("p2wsh", 5_000_000_000, script, None)])
    assert d.exposure == "hidden-fresh"


def test_tick_polls_each_watcher_once_per_slot():
    from types import SimpleNamespace

    from qwatch.runner import is_due

    s = Store(":memory:")
    h, m = 3600, 60
    day = 20_000 * 24 * h  # a midnight UTC
    accounts = SimpleNamespace(name="x_accounts", interval=4 * h)
    search = SimpleNamespace(name="x_search", interval=24 * h)
    assert is_due(s, accounts, day + 40 * m)  # never run
    s.set("tick.last:x_accounts", day + 12 * h + 27 * m)
    assert is_due(s, accounts, day + 16 * h + 23 * m)  # Actions runs 3h56m apart: still a new slot
    assert not is_due(s, accounts, day + 15 * h + 50 * m)  # a manual run in the same slot
    s.set("tick.last:x_search", day + 40 * m)
    assert not is_due(s, search, day + 20 * h + 21 * m)
    assert is_due(s, search, day + 24 * h + 25 * m)  # first run of the next UTC day


def test_tick_retries_a_failed_watcher_on_the_next_run():
    from types import SimpleNamespace

    from qwatch.runner import App

    class Flaky:
        name, interval, fail = "x_search", 24 * 3600, True

        def poll(self):
            if self.fail:
                raise RuntimeError("503 Service Unavailable")

    app = object.__new__(App)
    app.store, app.watchers = Store(":memory:"), [Flaky()]
    app.dispatch = SimpleNamespace(health=lambda *a: None)
    app.maybe_digest = lambda: None
    app.tick()
    assert app.store.get("tick.last:x_search") is None  # still due
    app.watchers[0].fail = False
    app.tick()
    assert app.store.get("tick.last:x_search") is not None


def test_store_close_folds_wal_into_db(tmp_path):
    path = tmp_path / "q.db"
    s = Store(str(path))
    s.set("k", 1)
    s.close()
    assert not (tmp_path / "q.db-wal").exists() or (tmp_path / "q.db-wal").stat().st_size == 0
    assert Store(str(path)).get("k") == 1


def test_github_identity_token_refresh(tmp_path, monkeypatch):
    import httpx

    from qwatch import triage

    path = tmp_path / "jwt"
    calls = []

    def fake_get(url, headers, timeout):
        calls.append(url)
        return httpx.Response(200, json={"value": f"jwt-{len(calls)}"}, request=httpx.Request("GET", url))

    monkeypatch.setattr(triage.httpx, "get", fake_get)
    for k in ("ACTIONS_ID_TOKEN_REQUEST_URL", "ANTHROPIC_FEDERATION_RULE_ID"):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("ANTHROPIC_IDENTITY_TOKEN_FILE", str(path))
    assert not triage.refresh_github_identity_token()  # not on Actions: nothing to do

    monkeypatch.setenv("ACTIONS_ID_TOKEN_REQUEST_URL", "https://gh.example/token?api-version=2.0")
    monkeypatch.setenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "req")
    monkeypatch.setenv("ANTHROPIC_FEDERATION_RULE_ID", "fdrl_x")
    assert triage.refresh_github_identity_token()
    assert path.read_text() == "jwt-1" and calls[0].endswith("&audience=https://api.anthropic.com")
    assert not triage.refresh_github_identity_token()  # still fresh
    assert triage.refresh_github_identity_token(max_age_s=0) and path.read_text() == "jwt-2"


def _p2pk_alert(txid, block, pattern="fresh", sats=5_000_000_000, severity="warn"):
    from qwatch.alerts import Alert

    data = {"kind": "p2pk", "txid": txid, "block": block, "sats": sats, "coins": 1, "satoshi": True,
            "mined_lo": 30_000, "mined_hi": 30_000, "years": [2009], "pattern": pattern,
            "other_inputs": True, "cluster": 3}
    return Alert(severity, "T2", f"tx {txid}", "", "btc_blocks", f"p2pk:{txid}", data=data)


def test_p2pk_warnings_from_one_run_become_one_summary(capsys):
    from qwatch.alerts import Alert
    from qwatch.btc import BtcBlockScanner

    d = Dispatcher(Store(":memory:"), None, dry_run=True)
    s = BtcBlockScanner({"btc": {}}, Store(":memory:"), None, d)
    single = [_p2pk_alert("a" * 64, 100)]
    assert s.group(single) == single  # one warning posts as it is

    big = _p2pk_alert("f" * 64, 101, sats=2_000 * 10**8, severity="critical")
    cluster = Alert("critical", "T2", "cluster", "", "btc_blocks", "p2pk-cluster:102", data={"kind": "p2pk-cluster"})
    txs = [_p2pk_alert(f"{i:064x}", 100 + i, pattern="reused" if i == 0 else "fresh") for i in range(12)]
    out = s.group(txs + [big, cluster])
    assert out[0] is big  # a single large spend still posts on its own
    [summary] = out[1:]
    assert summary.severity == "critical"  # the cluster threshold was reached
    assert summary.title == "12 Satoshi-era P2PK coins moved: 600.00 BTC in 12 transactions (blocks 100–111)"
    assert "11 to fresh addresses" in summary.body and "1 to hidden-key addresses that had received before" in summary.body
    assert "…and 2 more" in summary.body and "replay-btc 100 111" in summary.body
    assert not d.emit(txs[3]) and not d.emit(cluster)  # folded alerts never post later
    assert d.emit(summary) and [r["severity"] for r in d.store.alerts_since(0)] == ["critical"]


def test_large_custodian_outflow_is_critical_only_into_hidden_keys(tmp_path):
    from qwatch.btc import BtcAddressWatcher

    addr = "3M219KR5vEneNb47ewrPfWyb5jQ2DjxRP6"
    (tmp_path / "w.yaml").write_text(
        f"addresses:\n  - {{address: {addr}, label: Binance, group: custodian, min_btc: 1000}}\n")

    class FakeEsplora:  # every hidden-key output looks fresh
        def script_stats(self, s):
            return {"chain_stats": {"tx_count": 1, "spent_txo_count": 0}, "mempool_stats": {}}

    w = BtcAddressWatcher({"btc": {"address_watch": {"file": str(tmp_path / "w.yaml"), "critical_btc": 5000}}},
                          Store(":memory:"), FakeEsplora(), None)
    [e] = w.entries

    def tx(out_type, sats):
        return {"txid": "ab" * 32, "status": {"confirmed": True, "block_height": 979_100},
                "vin": [{"prevout": {"scriptpubkey_address": addr, "value": sats + 10**8}}],
                "vout": [{"scriptpubkey_type": out_type, "scriptpubkey": "00" * 22, "value": sats},
                         {"scriptpubkey_type": "p2sh", "scriptpubkey": "a9" * 23, "value": 10**8,
                          "scriptpubkey_address": addr}]}

    assert w._outflow_alert(e, tx("v0_p2wpkh", 40_000 * 10**8)).severity == "critical"  # migration
    assert w._outflow_alert(e, tx("v1_p2tr", 40_000 * 10**8)).severity == "warn"  # into an exposed key
    assert w._outflow_alert(e, tx("v0_p2wpkh", 2_000 * 10**8)).severity == "warn"  # below critical_btc
    assert w._outflow_alert(e, tx("v0_p2wpkh", 500 * 10**8)) is None  # below min_btc


def test_busy_eth_account_alerts_only_on_a_large_drop(tmp_path):
    from qwatch.eth import EthAccountWatcher

    (tmp_path / "a.yaml").write_text(
        "accounts:\n"
        "  - {address: '0xaa', label: quiet, min_eth: 1000}\n"
        "  - {address: '0xbb', label: busy, min_eth: 20000, busy: true}\n")
    state = {"0xaa": [1, 100_000], "0xbb": [5000, 500_000]}

    class FakeRpc:
        def batch(self, calls):
            out = []
            for method, (addr, _) in calls:
                nonce, bal = state[addr]
                out.append(hex(nonce) if method == "eth_getTransactionCount" else hex(bal * 10**18))
            return out

    class Sink:
        alerts = []

        def emit(self, a):
            self.alerts.append(a)

    w = EthAccountWatcher({"eth": {"accounts_file": str(tmp_path / "a.yaml")}}, Store(":memory:"), FakeRpc(), Sink())
    w.poll()  # baseline
    assert Sink.alerts == []

    state["0xaa"], state["0xbb"] = [2, 99_990], [5100, 490_000]  # small moves
    w.poll()
    assert [(a.title.split(":")[0], a.severity) for a in Sink.alerts] == [("quiet", "info")]

    state["0xaa"], state["0xbb"] = [3, 50_000], [5200, 400_000]  # large drops
    w.poll()
    assert [(a.title.split(":")[0], a.severity) for a in Sink.alerts[1:]] == [("quiet", "warn"), ("busy", "warn")]


class FakeSlack:
    def __init__(self):
        self.posts = []

    def post(self, text, blocks):
        self.posts.append("\n".join(b["text"]["text"] if "text" in b else b["elements"][0]["text"] for b in blocks))


def test_daily_summary_posts_key_points_once(monkeypatch):
    slack = FakeSlack()
    d = Dispatcher(Store(":memory:"), slack)
    for i, (sev, trig, title) in enumerate([
        ("critical", "T2", "Risq #7: 8,000.00 BTC sent out"),
        ("warn", "T2", "Risq #7: 2,000.00 BTC sent out"),
        ("warn", "T5", "<!channel> Design for a Bitcoin cryptography upgrade"),
        ("info", "T5", "commentary"),
        ("warn", "health", "x_accounts is failing (5 polls in a row)"),
    ]):
        d.emit(Alert(sev, trig, title, f"body {i}", "test", f"k{i}", url=f"https://e.com/{i}" if i != 1 else None))
    seen = []

    def summarize(rows):
        seen.extend(r["title"] for r in rows)
        return [{"text": "Risq #7 sent out 10,000 BTC in 2 transfers.", "alert_ids": [2, 1]},
                {"text": "Core devs <!channel> published a PQ upgrade design.", "alert_ids": [3, 99]}]

    d.send_digest(summarize, footer=["Sorsa: 9,000 of 10,000 requests left"])
    [post] = slack.posts
    assert len(seen) == 4 and not any("failing" in t for t in seen)  # health has its own footer line
    assert post.startswith("<!channel> :newspaper:")  # a point covers a critical alert
    assert "• :rotating_light: Risq #7 sent out 10,000 BTC in 2 transfers. <https://e.com/0|source>" in post
    assert "• :warning: Core devs &lt;!channel&gt; published" in post  # Claude's text is escaped too
    assert "4 alert(s) in the last 24h" in post and "Sorsa: 9,000" in post and "commentary" not in post

    d.emit(Alert("info", "T1", "new paper", "", "test", "k9"))
    d.send_digest(lambda rows: None)  # Claude unavailable: keyword rules, only the new alert
    post = slack.posts[1]
    assert not post.startswith("<!channel>")
    assert "• Algorithm named / runtime / PoC: 1 alert(s), most severe: new paper" in post
    assert "1 alert(s) since" in post and "keyword rules (Claude unavailable)" in post

    d.send_digest(summarize)
    assert "Nothing new since the last summary." in slack.posts[2] and len(seen) == 4

    d.emit(Alert("critical", "canary", "Puzzle #150 key spent", "", "test", "k10"))
    d.emit(Alert("warn", "T5", "BIP-360 reply", "", "test", "k11"))
    d.send_digest(lambda rows: [])  # Claude found nothing notable, yet a critical alert stays in
    post = slack.posts[3]
    assert post.startswith("<!channel>") and "Puzzle #150 key spent" in post and "BIP-360" not in post


def test_summarize_sends_plain_excerpts_and_keeps_five_points():
    from qwatch import triage

    t = object.__new__(triage.Triager)
    sent = {}

    def fake_request(system, schema, content, effort, max_tokens):
        sent.update(system=system, content=content, effort=effort)
        return {"points": [{"text": f"p{i}", "alert_ids": [1]} for i in range(8)]}

    t._request = fake_request
    rows = [{"id": 1, "severity": "warn", "trigger": "T2", "source": "btc_addresses", "title": "Risq #7",
             "body": "Sent to <https://mempool.space/tx/ab|ab…> &amp; more"}]
    points = t.summarize(rows)
    assert len(points) == 5 and sent["system"] is triage.DIGEST_SYSTEM and sent["effort"] == "medium"
    assert '"excerpt": "Sent to ab… & more"' in sent["content"]


def test_classify_sends_the_item_and_cuts_long_text():
    from qwatch import triage
    from qwatch.text import Item

    t = object.__new__(triage.Triager)
    t.effort = "low"
    sent = {}

    def fake_request(system, schema, content, effort, max_tokens):
        sent.update(system=system, content=content)
        return {"severity": "info"}

    t._request = fake_request
    assert t.classify(Item("ethresearch", "research", "1", "Short post", "y" * 6000)) == {"severity": "info"}
    assert sent["system"] is triage.SYSTEM and "Title: Short post" in sent["content"]
    assert "y" * 6000 in sent["content"] and "excerpt" not in sent["content"]

    t.classify(Item("ethresearch", "research", "2", "Long post", "y" * 6001))
    assert "y" * 6000 in sent["content"] and "y" * 6001 not in sent["content"]
    assert "(excerpt: the first 6,000 characters)" in sent["content"]
