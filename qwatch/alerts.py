"""Alerts, severity routing and Slack delivery.

critical -> posted immediately, with @channel if configured
warn     -> posted immediately
info     -> held for the daily digest
"""

from __future__ import annotations

import logging
import time
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone

from .http import Http

log = logging.getLogger(__name__)

RANK = {"ignore": -1, "info": 0, "warn": 1, "critical": 2}
EMOJI = {"critical": ":rotating_light:", "warn": ":warning:", "info": ":information_source:"}

TRIGGERS = {
    "T1": "T1 · Algorithm named / runtime / PoC",
    "T2": "T2 · Dormant or exposed coins moving",
    "T3": "T3 · Custodian leaving exposed addresses",
    "T4": "T4 · Key rotation or incident",
    "T5": "T5 · Bitcoin PQ governance",
    "T6": "T6 · Ethereum PQ timelines",
    "canary": "Canary · key that only a break (or its owner) could spend",
    "health": "Monitor health",
}

HEALTH_ALERT_AFTER = 5  # consecutive failures before a source is reported as down


def esc(text: str) -> str:
    """Escape untrusted text for Slack mrkdwn (also neutralises <!channel> etc.)."""
    return str(text).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def link(url: str, text: str) -> str:
    return f"<{url.replace('>', '%3E').replace('|', '%7C')}|{esc(text)}>"


def btc(sats: int) -> str:
    return f"{sats / 1e8:,.2f} BTC"


def cap(severity: str, max_severity: str) -> str:
    return severity if RANK[severity] <= RANK[max_severity] else max_severity


@dataclass
class Alert:
    severity: str  # info | warn | critical
    trigger: str  # key of TRIGGERS
    title: str  # plain text; escaped on send
    body: str  # Slack mrkdwn; untrusted parts must already be esc()'d
    source: str
    key: str  # dedupe key: the same key never alerts twice
    url: str | None = None
    ts: float = field(default_factory=time.time)
    data: dict = field(default_factory=dict)  # structured facts for grouping; not stored or sent


class Slack:
    def __init__(self, http: Http, webhook: str):
        self.http = http
        self.webhook = webhook

    def post(self, text: str, blocks: list[dict]) -> None:
        r = self.http.request("POST", self.webhook, json={"text": text, "blocks": blocks})
        if r.text.strip() not in ("ok", ""):
            raise RuntimeError(f"Slack webhook replied: {r.text[:200]}")


def _truncate(s: str, n: int = 2900) -> str:
    return s if len(s) <= n else s[: n - 1] + "…"


class Dispatcher:
    def __init__(self, store, slack: Slack | None, mention_critical: bool = True, dry_run: bool = False):
        self.store = store
        self.slack = slack
        self.mention_critical = mention_critical
        self.dry_run = dry_run or slack is None

    # --- alerts -------------------------------------------------------------
    def emit(self, a: Alert) -> bool:
        if not self.store.mark_seen("alert", a.key):
            return False
        log.info("ALERT [%s/%s] %s", a.severity, a.trigger, a.title)
        if a.severity == "info":
            self.store.add_alert(a, delivered=False)
            return True
        delivered = self._send(a)
        self.store.add_alert(a, delivered=delivered)
        return True

    def fold(self, a: Alert) -> None:
        """Mark an alert handled without posting it, because a summary covers it."""
        self.store.mark_seen("alert", a.key)

    def _format(self, a: Alert) -> tuple[str, list[dict]]:
        head = f"{EMOJI.get(a.severity, '')} *{a.severity.upper()}* · {TRIGGERS.get(a.trigger, a.trigger)}"
        if a.severity == "critical" and self.mention_critical:
            head = "<!channel> " + head
        text = f"{head}\n*{esc(a.title)}*\n{a.body}"
        ctx = [f"source: {esc(a.source)}", datetime.fromtimestamp(a.ts, timezone.utc).strftime("%Y-%m-%d %H:%M UTC")]
        if a.url:
            ctx.append(link(a.url, "open"))
        blocks = [
            {"type": "section", "text": {"type": "mrkdwn", "text": _truncate(text)}},
            {"type": "context", "elements": [{"type": "mrkdwn", "text": " · ".join(ctx)}]},
        ]
        return f"{a.severity.upper()}: {a.title}", blocks

    def _send(self, a: Alert) -> bool:
        fallback, blocks = self._format(a)
        if self.dry_run:
            print("\n" + "=" * 70 + "\n" + blocks[0]["text"]["text"] + "\n" + blocks[1]["elements"][0]["text"])
            return False
        try:
            self.slack.post(fallback, blocks)
            return True
        except Exception as e:  # keep running; the alert stays in the log table
            log.error("Slack delivery failed for %s: %s", a.key, e)
            return False

    # --- source health ------------------------------------------------------
    def health(self, name: str, error: Exception | str | None = None) -> None:
        if error is None:
            failures, alerted = self.store.health_ok(name)
            if alerted:
                self.emit(Alert("info", "health", f"{name} recovered after {failures} failed polls", "", name,
                                f"health:{name}:recovered:{int(time.time())}"))
            return
        msg = f"{type(error).__name__}: {error}" if isinstance(error, Exception) else str(error)
        failures = self.store.health_fail(name, msg)
        log.warning("%s failed (%d in a row): %s", name, failures, msg)
        if failures == HEALTH_ALERT_AFTER:
            self.emit(Alert("warn", "health", f"{name} is failing ({failures} polls in a row)",
                            f"Last error: `{esc(msg[:300])}`\nAlerts from this source are paused until it recovers.",
                            name, f"health:{name}:down:{int(time.time())}"))
            self.store.health_mark_alerted(name)

    # --- digest -------------------------------------------------------------
    def send_digest(self, hours: int = 24, extra_lines: list[str] | None = None) -> None:
        since = time.time() - hours * 3600
        rows = self.store.alerts_since(since)
        counts = defaultdict(int)
        by_trigger = defaultdict(list)
        for r in rows:
            counts[r["severity"]] += 1
            if r["severity"] == "info":
                by_trigger[r["trigger"]].append(r)
        lines = [
            f":newspaper: *Quantum-risk monitor · daily digest* (last {hours}h)",
            f"Sent immediately: {counts['critical']} critical, {counts['warn']} warn. In this digest: {counts['info']} info.",
        ]
        shown = 0
        for trig in sorted(by_trigger):
            lines.append(f"\n*{TRIGGERS.get(trig, trig)}*")
            for r in by_trigger[trig]:
                if shown >= 40:
                    break
                title = link(r["url"], r["title"]) if r["url"] else esc(r["title"])
                lines.append(f"• {title}")
                shown += 1
        if counts["info"] > shown:
            lines.append(f"…and {counts['info'] - shown} more (see the alerts table in the state DB).")
        lines.append("\n*Sources*")
        now = time.time()
        for name, last_ok, last_error, last_error_ts, failures in self.store.health_all():
            if failures:
                lines.append(f"• :x: {esc(name)}: {failures} failed polls, last error `{esc((last_error or '')[:120])}`")
            elif last_ok:
                lines.append(f"• :white_check_mark: {esc(name)}: ok, last poll {int((now - last_ok) / 60)} min ago")
        for extra in extra_lines or []:
            lines.append(extra)
        text = "\n".join(lines)
        # Slack sections cap at 3000 chars: split on line boundaries.
        chunks, cur = [], ""
        for line in text.split("\n"):
            if len(cur) + len(line) + 1 > 2900:
                chunks.append(cur)
                cur = ""
            cur += line + "\n"
        chunks.append(cur)
        blocks = [{"type": "section", "text": {"type": "mrkdwn", "text": c}} for c in chunks if c.strip()][:45]
        if self.dry_run:
            print("\n" + "=" * 70 + "\n" + text)
            return
        self.slack.post("Quantum-risk monitor daily digest", blocks)
