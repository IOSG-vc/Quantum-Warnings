"""qwatch command line.

  python -m qwatch run            run all watchers forever (default)
  python -m qwatch once [name]    poll each watcher (or one) once, ignoring intervals
  python -m qwatch tick           poll the watchers that are due and send the daily summary if due
                                  (for cron or GitHub Actions; run it every 10 minutes)
  python -m qwatch check          test config, data sources and Slack
  python -m qwatch digest         send the daily summary now (covers everything since the last one)
  python -m qwatch replay-btc FROM [TO]   scan past blocks for P2PK spends, print only
"""

from __future__ import annotations

import argparse
import logging
import sys

from .alerts import Alert
from .config import load_config


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="qwatch")
    ap.add_argument("command", nargs="?", default="run",
                    choices=["run", "once", "tick", "check", "digest", "replay-btc"])
    ap.add_argument("args", nargs="*")
    ap.add_argument("--config", default="config.yaml")
    ap.add_argument("--dry-run", action="store_true", help="print alerts instead of posting to Slack")
    ap.add_argument("-v", "--verbose", action="store_true")
    a = ap.parse_args(argv)
    logging.basicConfig(level=logging.DEBUG if a.verbose else logging.INFO,
                        format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    logging.getLogger("httpx").setLevel(logging.WARNING)
    cfg = load_config(a.config)

    from .runner import App

    if a.command == "replay-btc":
        return replay_btc(cfg, a.args)
    app = App(cfg, dry_run=a.dry_run)
    if a.command == "run":
        try:
            app.run_forever()
        except KeyboardInterrupt:
            return 0
    try:
        if a.command == "once":
            app.once(a.args[0] if a.args else None)
        elif a.command == "tick":
            app.tick()
        elif a.command == "digest":
            app.send_digest()
        elif a.command == "check":
            return check(app)
    finally:
        app.store.close()  # fold the WAL into the database file, so it can be cached and restored as one file
    return 0


def replay_btc(cfg: dict, args: list[str]) -> int:
    from .btc import BtcBlockScanner, Esplora
    from .btc_raw import parse_block
    from .http import Http

    if not args:
        print("usage: qwatch replay-btc FROM_HEIGHT [TO_HEIGHT]")
        return 2
    start = int(args[0])
    end = int(args[1]) if len(args) > 1 else start
    import time

    from .alerts import Dispatcher
    from .btc import esplora_bases
    from .store import Store

    esplora = Esplora(Http(), esplora_bases(cfg))
    scanner = BtcBlockScanner(cfg, Store(":memory:"), esplora, None)  # throwaway state: cluster counts work
    printer = Dispatcher(Store(":memory:"), None, dry_run=True)
    found, failed = 0, []
    for h in range(start, end + 1):
        try:
            block = parse_block(esplora.raw_block(esplora.block_hash(h)))
            alerts = scanner.scan(h, block)
        except Exception as e:
            failed.append(h)
            print(f"\n[error] block {h}: {type(e).__name__}: {e}")
            continue
        for alert in alerts:
            found += 1
            if alert.severity == "info":
                print(f"\n[info] {alert.title}")
            else:
                printer._send(alert)
        time.sleep(1)  # be polite to the public API
    print(f"\nScanned blocks {start}–{end}: {found} alert(s)."
          + (f" Failed blocks: {failed}" if failed else ""))
    return 1 if failed else 0


def check(app) -> int:
    ok = True

    def step(name, fn):
        nonlocal ok
        try:
            print(f"[ok]   {name}: {fn()}")
        except Exception as e:
            ok = False
            print(f"[FAIL] {name}: {type(e).__name__}: {e}")

    step("mempool.space", lambda: f"tip height {app.esplora.tip_height():,}")
    step("Ethereum RPC", lambda: f"block {app.eth.block_number():,}")
    for src in app.cfg.get("feeds", {}).get("sources") or []:
        step(f"feed {src['name']}", lambda s=src: f"HTTP {app.http.get(s['url']).status_code}")
    step("GitHub API", lambda: f"{len(app.http.get_json('https://api.github.com/repos/bitcoin/bips/commits', params={'per_page': 1}))} commit fetched")
    if app.sorsa:
        step("Sorsa usage", lambda: app.sorsa.usage())
        from .x_sorsa import monthly_requests, tracked_accounts

        handles = tracked_accounts(app.cfg.get("x", {}))

        def handles_check():
            found = {u.get("username", "").lower() for u in app.sorsa.users(handles)}
            missing = [h for h in handles if h.lower() not in found]
            return f"{len(handles) - len(missing)}/{len(handles)} handles resolve" + (
                f"; not found: {', '.join(missing)}" if missing else "")

        step("X handles", handles_check)
        print(f"       X polling will use about {monthly_requests(app.cfg):,} Sorsa requests/month")
    else:
        print("[skip] Sorsa: SORSA_API_KEY not set")
    triager = app.pipeline.triager
    if triager:
        from .text import Item

        def triage_check():
            r = triager.classify(Item("check", "gov", "check-1", "Test item",
                                      "NIST publishes routine guidance on password storage."))
            if r is None:
                raise RuntimeError("no result (see log above)")
            return f"{r['severity']} / {r['trigger']}"

        step("Claude triage", triage_check)
    if app.dispatch.slack:
        def slack_check():
            if not app.dispatch._send(Alert("warn", "health", "qwatch check: test message",
                                            "If you can read this, Slack delivery works.", "check", "check")):
                raise RuntimeError("post failed (see log above)")
            return "test message posted"

        step("Slack webhook", slack_check)
    else:
        print("[skip] Slack: SLACK_WEBHOOK_URL not set (alerts print to stdout)")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
