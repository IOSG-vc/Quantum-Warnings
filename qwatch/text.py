"""Text sources: keyword prefilter, Claude triage, and the RSS/Atom feed watcher.

Every text item (feed entry, GitHub PR, X post) goes through TextPipeline:
keywords decide whether it is worth a look, Claude (if enabled) decides the
trigger and severity, and the source's max_severity caps the result.
"""

from __future__ import annotations

import html
import logging
import re
from dataclasses import dataclass

import feedparser

from .alerts import Alert, cap, esc

log = logging.getLogger(__name__)


@dataclass
class Item:
    source: str  # e.g. "nsa", "x", "github"
    kind: str  # gov | research | ecosystem | expert | x
    item_id: str
    title: str
    text: str
    url: str | None = None
    author: str | None = None
    published: str | None = None


class Keywords:
    """An item passes if it matches a 'strong' term, or an 'incident' term together with an 'incident_context' term."""

    def __init__(self, cfg: dict):
        self.strong = {trig: re.compile("|".join(f"(?:{t})" for t in terms), re.I)
                       for trig, terms in (cfg.get("strong") or {}).items() if terms}
        self.incident = re.compile("|".join(f"(?:{t})" for t in cfg.get("incident", [])) or "(?!)", re.I)
        self.context = re.compile("|".join(f"(?:{t})" for t in cfg.get("incident_context", [])) or "(?!)", re.I)

    def match(self, text: str) -> tuple[list[str], str | None]:
        """Return (matched terms, best-guess trigger) or ([], None)."""
        hits, trigger = [], None
        for trig, rx in self.strong.items():
            found = {m.group(0).lower() for m in rx.finditer(text)}
            if found:
                hits.extend(sorted(found))
                trigger = trigger or trig
        inc = {m.group(0).lower() for m in self.incident.finditer(text)}
        ctx = {m.group(0).lower() for m in self.context.finditer(text)}
        if inc and ctx:
            hits.extend(sorted(inc | ctx))
            trigger = trigger or "T4"
        return hits, trigger


_TAG = re.compile(r"<[^>]+>")
_WS = re.compile(r"\s+")


def strip_html(s: str) -> str:
    return _WS.sub(" ", html.unescape(_TAG.sub(" ", s or ""))).strip()


class TextPipeline:
    def __init__(self, keywords: Keywords, triager, dispatcher):
        self.keywords = keywords
        self.triager = triager
        self.dispatch = dispatcher

    def handle(self, item: Item, max_severity: str = "warn", default_severity: str = "info",
               require_keywords: bool = True) -> None:
        hits, guess = self.keywords.match(f"{item.title}\n{item.text}")
        if require_keywords and not hits:
            return
        result = self.triager.classify(item) if self.triager else None
        if result:
            severity, trigger = result["severity"], result["trigger"]
            if severity == "ignore" or trigger == "none":
                log.info("triage ignored %s: %s (%s)", item.source, item.title[:80], result.get("reason", ""))
                return
            summary, reason = result["summary"], result.get("reason", "")
        else:
            severity, trigger = default_severity, guess or "T1"
            summary, reason = item.text[:400], ""
        severity = cap(severity, max_severity)
        lines = [esc(summary)]
        if reason:
            lines.append(f"_Why: {esc(reason)}_")
        meta = [esc(item.source)]
        if item.author:
            meta.append(esc(item.author))
        if item.published:
            meta.append(esc(item.published))
        if hits:
            meta.append("matched: " + esc(", ".join(hits[:8])))
        meta.append("classified by Claude" if result else "keyword rules only")
        lines.append(" · ".join(meta))
        self.dispatch.emit(Alert(severity, trigger, item.title[:200], "\n".join(lines), item.source,
                                 f"text:{item.source}:{item.item_id}", item.url))


class FeedWatcher:
    name = "feeds"

    def __init__(self, cfg: dict, store, http, pipeline: TextPipeline, dispatcher):
        f = cfg.get("feeds", {})
        self.interval = f.get("poll_minutes", 15) * 60
        self.sources = f.get("sources") or []
        self.store = store
        self.http = http
        self.pipeline = pipeline
        self.dispatch = dispatcher

    def poll(self) -> None:
        failed = 0
        for src in self.sources:
            name = src["name"]
            try:
                self._poll_one(src)
                self.dispatch.health(f"feed:{name}")
            except Exception as e:
                failed += 1
                self.dispatch.health(f"feed:{name}", e)
        if self.sources and failed == len(self.sources):
            raise RuntimeError("every feed failed")

    def _poll_one(self, src: dict) -> None:
        name = src["name"]
        parsed = feedparser.parse(self.http.get(src["url"]).content)
        if parsed.bozo and not parsed.entries:
            raise RuntimeError(f"unparseable feed: {parsed.bozo_exception}")
        baseline = not self.store.get(f"feed.baseline:{name}")
        for e in parsed.entries:
            eid = e.get("id") or e.get("link") or e.get("title", "")
            if self.store.seen(f"feed:{name}", eid):
                continue
            if baseline:
                self.store.mark_seen(f"feed:{name}", eid)
                continue
            item = Item(
                source=name, kind=src.get("kind", "ecosystem"), item_id=eid,
                title=strip_html(e.get("title", ""))[:300],
                text=strip_html(e.get("summary", "") or e.get("description", "")),
                url=e.get("link"), author=e.get("author"), published=e.get("published") or e.get("updated"),
            )
            self.pipeline.handle(item, max_severity=src.get("max_severity", "warn"),
                                 default_severity=src.get("default_severity", "info"))
            self.store.mark_seen(f"feed:{name}", eid)  # only after handling, so a crash retries the item
        if baseline:
            self.store.set(f"feed.baseline:{name}", True)
            log.info("feed %s: baseline of %d entries recorded", name, len(parsed.entries))

