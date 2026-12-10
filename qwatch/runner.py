"""Wire watchers together and run them on their intervals."""

from __future__ import annotations

import logging
import os
import time
from datetime import datetime, timezone
from pathlib import Path

from .alerts import Dispatcher, Slack
from .btc import BtcAddressWatcher, BtcBlockScanner, Esplora, esplora_bases
from .eth import EthAccountWatcher, EthContractWatcher, EthRpc
from .github import GithubWatcher
from .http import Http
from .store import Store
from .text import FeedWatcher, Keywords, TextPipeline
from .x_sorsa import Sorsa, XWatcher, account_queries, monthly_requests, tracked_accounts

log = logging.getLogger(__name__)

def is_due(store, watcher, now: float) -> bool:
    """Due on the first run in each slot: the day is cut into interval-long slots from midnight UTC
    (00:00-04:00, 04:00-08:00 ... for 4 hours). Scheduled runs start late by varying amounts (GitHub
    Actions: 5 to 25+ minutes), so two runs can be under one interval apart; comparing against the last
    run's clock time skipped those runs. Slots don't depend on when a run starts."""
    last = store.get(f"tick.last:{watcher.name}", 0)
    return now // watcher.interval != last // watcher.interval


class App:
    def __init__(self, cfg: dict, dry_run: bool = False):
        self.cfg = cfg
        self.http = Http()
        self.store = Store(cfg["state_path"])
        webhook = cfg["_secrets"]["slack_webhook"]
        if not webhook and not dry_run:
            log.warning("SLACK_WEBHOOK_URL is not set: alerts will be printed to stdout")
        slack = Slack(self.http, webhook) if webhook and not dry_run else None
        scfg = cfg.get("slack", {})
        immediate = scfg.get("post_immediately") or []
        self.dispatch = Dispatcher(self.store, slack, scfg.get("mention_channel_on_critical", False), dry_run=dry_run,
                                   immediate=[immediate] if isinstance(immediate, str) else immediate)
        triager = None
        tcfg = cfg.get("triage", {})
        federation = all(os.environ.get(k) for k in ("ANTHROPIC_FEDERATION_RULE_ID", "ANTHROPIC_ORGANIZATION_ID")) \
            and any(os.environ.get(k) for k in ("ANTHROPIC_IDENTITY_TOKEN_FILE", "ANTHROPIC_IDENTITY_TOKEN"))
        has_creds = any(os.environ.get(k) for k in ("ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_PROFILE")) \
            or federation or Path.home().joinpath(".config", "anthropic").is_dir()
        if tcfg.get("enabled", True) and not has_creds:
            log.warning("No Claude credentials found (ANTHROPIC_API_KEY, `ant auth login` or federation): keyword rules only")
        elif tcfg.get("enabled", True):
            try:
                from .triage import Triager
                triager = Triager(tcfg.get("model", "claude-opus-5-5"), tcfg.get("effort", "low"), self.dispatch)
            except Exception as e:
                log.warning("Claude triage unavailable (%s); using keyword rules only", e)
        self.pipeline = TextPipeline(Keywords(cfg.get("keywords", {})), triager, self.dispatch)
        self.esplora = Esplora(self.http, esplora_bases(cfg))
        self.eth = EthRpc(self.http, cfg.get("eth", {}).get("rpc_url", "https://ethereum-rpc.publicnode.com"))
        self.sorsa = Sorsa(self.http, cfg["_secrets"]["sorsa_key"]) if cfg["_secrets"]["sorsa_key"] else None
        self.watchers = self._build_watchers()

    def _build_watchers(self) -> list:
        c, s, d = self.cfg, self.store, self.dispatch
        ws = [
            BtcBlockScanner(c, s, self.esplora, d),
            BtcAddressWatcher(c, s, self.esplora, d),
            EthContractWatcher(c, s, self.eth, d),
            EthAccountWatcher(c, s, self.eth, d),
            FeedWatcher(c, s, self.http, self.pipeline, d),
            GithubWatcher(c, s, self.http, self.pipeline, d),
        ]
        x = c.get("x", {})
        if self.sorsa:
            official = set(x.get("official_accounts") or [])
            pages = x.get("max_pages", 5)
            ws.append(XWatcher("x_accounts", account_queries(tracked_accounts(x)), x.get("accounts_poll_minutes", 6) * 60,
                               self.sorsa, s, self.pipeline, official, require_keywords=True, max_pages=pages))
            if x.get("searches"):
                ws.append(XWatcher("x_search", x["searches"], x.get("search_poll_minutes", 60) * 60,
                                   self.sorsa, s, self.pipeline, official, require_keywords=False, max_pages=pages))
            log.info("X via Sorsa: about %s requests/month at current intervals", f"{monthly_requests(c):,}")
        else:
            log.warning("SORSA_API_KEY is not set: X watchers disabled")
        disabled = set(c.get("disabled_watchers") or [])
        return [w for w in ws if w.name not in disabled]

    def run_watcher(self, w) -> bool:
        t0 = time.time()
        try:
            w.poll()
            self.dispatch.health(w.name)
            log.debug("%s ok in %.1fs", w.name, time.time() - t0)
            return True
        except Exception as e:
            if log.isEnabledFor(logging.DEBUG):
                log.exception("%s failed", w.name)
            self.dispatch.health(w.name, e)
            return False

    def once(self, only: str | None = None) -> None:
        for w in self.watchers:
            if only and w.name != only:
                continue
            log.info("polling %s", w.name)
            self.run_watcher(w)

    def tick(self) -> None:
        """Poll the watchers whose interval has passed, then send the daily summary if it is due. For schedulers
        that start a fresh process each time (cron, GitHub Actions): run times are kept in the store. A watcher
        that fails stays due, so the next run retries it instead of waiting a whole interval."""
        now = time.time()
        for w in self.watchers:
            if is_due(self.store, w, now):
                log.info("polling %s", w.name)
                if self.run_watcher(w):
                    self.store.set(f"tick.last:{w.name}", now)
        self.maybe_digest()

    def digest_extra(self) -> list[str]:
        lines = []
        if self.sorsa:
            try:
                u = self.sorsa.usage()
                lines.append(f"Sorsa: {u['remaining_requests']:,} of {u['key_requests']:,} requests left")
            except Exception as e:
                lines.append(f"Sorsa usage check failed: {type(e).__name__}")
        return lines

    def send_digest(self) -> None:
        triager = self.pipeline.triager
        self.dispatch.send_digest(triager.summarize if triager else None, footer=self.digest_extra())

    def maybe_digest(self) -> None:
        hour = self.cfg.get("slack", {}).get("digest_hour_utc", 8)
        now = datetime.now(timezone.utc)
        today = now.strftime("%Y-%m-%d")
        if now.hour >= hour and self.store.get("digest.last_date") != today:
            try:
                self.send_digest()
                self.store.set("digest.last_date", today)
                self.store.prune_seen()
            except Exception as e:
                log.error("digest failed: %s", e)

    def run_forever(self) -> None:
        next_run = {w.name: 0.0 for w in self.watchers}
        log.info("running %d watchers: %s", len(self.watchers), ", ".join(w.name for w in self.watchers))
        while True:
            for w in self.watchers:
                if time.time() >= next_run[w.name]:
                    self.run_watcher(w)
                    next_run[w.name] = time.time() + w.interval
            self.maybe_digest()
            time.sleep(5)
