"""Alerts, storage and Slack delivery.

Every alert is stored, and one short summary a day goes to Slack: a few key points written by Claude
(or one line per trigger from keyword rules if Claude is unavailable). Severities listed in
slack.post_immediately also post one by one as they happen.
"""

from __future__ import annotations

import html
import logging
import re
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
MAX_POINTS = 5  # key points in the daily summary


def esc(text: str) -> str:
    """Escape untrusted text for Slack mrkdwn (also neutralises <!channel> etc.)."""
    return str(text).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def link(url: str, text: str) -> str:
    return f"<{url.replace('>', '%3E').replace('|', '%7C')}|{esc(text)}>"


def btc(sats: int) -> str:
    return f"{sats / 1e8:,.2f} BTC"


_LINK = re.compile(r"<([^|<>]+)\|([^<>]+)>")


def plain(body: str, n: int) -> str:
    """Stored Slack mrkdwn as one line of plain text, cut to n characters."""
    text = " ".join(html.unescape(_LINK.sub(r"\2", body or "")).split())
    return text if len(text) <= n else text[: n - 1] + "…"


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
        r = self.http.request("POST", self.webhook, json={"text": text, "blocks": blocks,
                                                          "unfurl_links": False, "unfurl_media": False})
        if r.text.strip() not in ("ok", ""):
            raise RuntimeError(f"Slack webhook replied: {r.text[:200]}")


def _truncate(s: str, n: int = 2900) -> str:
    return s if len(s) <= n else s[: n - 1] + "…"


class Dispatcher:
    def __init__(self, store, slack: Slack | None, mention_critical: bool = True, dry_run: bool = False,
                 immediate=()):
        self.store = store
        self.slack = slack
        self.mention_critical = mention_critical
        self.dry_run = dry_run or slack is None
        self.immediate = set(immediate)  # severities posted as they happen, besides the daily summary

    # --- alerts -------------------------------------------------------------
    def emit(self, a: Alert) -> bool:
        if not self.store.mark_seen("alert", a.key):
            return False
        log.info("ALERT [%s/%s] %s", a.severity, a.trigger, a.title)
        if a.severity not in self.immediate:
            self.store.add_alert(a, delivered=False)  # goes into the daily summary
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

    # --- daily summary ------------------------------------------------------
    def send_digest(self, summarize=None, footer: list[str] | None = None) -> None:
        """Post the key points of every alert since the last summary. summarize(rows) returns
        [{text, alert_ids}] or None; on None (or without it) keyword rules write one line per trigger."""
        now = time.time()
        last_id, last_ts = self.store.get("digest.last_id"), self.store.get("digest.last_ts")
        rows = self.store.alerts_after(last_id) if last_id is not None else self.store.alerts_since(now - 86400)
        news = [r for r in rows if r["trigger"] != "health"]  # source health has its own line
        points = summarize(news) if news and summarize else None
        fallback = points is None
        if fallback:
            points = keyword_points(news)

        points = points[:MAX_POINTS]
        covered = {i for p in points for i in p.get("alert_ids") or []}
        missed = [r for r in news if r["severity"] == "critical" and r["id"] not in covered]
        points += keyword_points(missed)  # a critical alert is never left out, whatever Claude wrote

        by_id = {r["id"]: r for r in news}
        lines, critical = [], False
        for p in points:
            refs = [by_id[i] for i in p.get("alert_ids") or [] if i in by_id]
            severity = max((r["severity"] for r in refs), key=RANK.__getitem__, default="info")
            critical |= severity == "critical"
            mark = f"{EMOJI[severity]} " if severity in ("critical", "warn") else ""
            url = next((r["url"] for r in refs if r["url"]), None)
            text = esc(_truncate(" ".join(str(p.get("text", "")).split()), 300))
            lines.append(f"• {mark}{text}" + (f" {link(url, 'source')}" if url else ""))
        if not news:
            lines.append("Nothing new since the last summary.")
        elif not lines:
            lines.append(f"Nothing notable: {len(news)} routine alert(s).")

        head = f":newspaper: *Quantum-risk monitor · daily summary* · {datetime.fromtimestamp(now, timezone.utc):%d %b %Y}"
        if critical and self.mention_critical:
            head = "<!channel> " + head
        since = (f"since {datetime.fromtimestamp(last_ts, timezone.utc):%d %b %H:%M} UTC" if last_ts and last_id is not None
                 else "in the last 24h")
        failing = [name for name, _ok, _err, _ts, failures in self.store.health_all() if failures >= 2]
        ctx = [f"{len(news)} alert(s) {since}",
               f":x: not responding: {esc(', '.join(failing))}" if failing else "all sources ok"]
        if fallback and news:
            ctx.append("summary by keyword rules (Claude unavailable)")
        ctx += footer or []
        text = head + "\n" + "\n".join(lines)
        blocks = [{"type": "section", "text": {"type": "mrkdwn", "text": _truncate(text)}},
                  {"type": "context", "elements": [{"type": "mrkdwn", "text": _truncate(" · ".join(ctx), 1900)}]}]
        if self.dry_run:
            print("\n" + "=" * 70 + "\n" + text + "\n" + " · ".join(ctx))
            return
        self.slack.post("Quantum-risk monitor daily summary", blocks)
        self.store.set("digest.last_id", self.store.max_alert_id())
        self.store.set("digest.last_ts", now)


def keyword_points(rows) -> list[dict]:
    """One line per trigger, most severe first, for when Claude can't write the summary."""
    groups = defaultdict(list)
    for r in rows:
        groups[r["trigger"]].append(r)
    points = []
    for trig, rs in sorted(groups.items(), key=lambda kv: (-max(RANK[r["severity"]] for r in kv[1]), -len(kv[1]))):
        rs = sorted(rs, key=lambda r: (-RANK[r["severity"]], -r["id"]))  # most severe, then latest, first
        label = TRIGGERS.get(trig, trig).split(" · ", 1)[-1]
        points.append({"text": f"{label}: {len(rs)} alert(s), most severe: {_truncate(rs[0]['title'], 120)}",
                       "alert_ids": [r["id"] for r in rs]})
    return points[:MAX_POINTS]
