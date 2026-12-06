"""GitHub watcher: BIP status changes (T5) and searches for PQ-related PRs/issues."""

from __future__ import annotations

import logging
import re
import time

from .alerts import Alert, esc, link
from .text import Item, TextPipeline

log = logging.getLogger(__name__)

API = "https://api.github.com"
_STATUS = re.compile(r"^\s*Status:\s*(.+?)\s*$", re.M)


def bip_status(text: str) -> str | None:
    m = _STATUS.search(text)
    return m.group(1) if m else None


class GithubWatcher:
    name = "github"

    def __init__(self, cfg: dict, store, http, pipeline: TextPipeline, dispatcher):
        g = cfg.get("github", {})
        self.interval = g.get("poll_minutes", 30) * 60
        self.bip_files = g.get("bip_files") or []
        self.searches = g.get("searches") or []
        token = cfg["_secrets"].get("github_token")
        self.headers = {"Accept": "application/vnd.github+json"}
        # Search allows 10 requests a minute without a token and 30 with one.
        self.search_pause = 2.5 if token else 7
        if token:
            self.headers["Authorization"] = f"Bearer {token}"
        self.store = store
        self.http = http
        self.pipeline = pipeline
        self.dispatch = dispatcher

    def poll(self) -> None:
        for path in self.bip_files:
            self._bip_file(path)
        for q in self.searches:
            self._search(q)
            time.sleep(self.search_pause)

    def _bip_file(self, path: str) -> None:
        commits = self.http.get_json(f"{API}/repos/bitcoin/bips/commits",
                                     params={"path": path, "per_page": 10}, headers=self.headers)
        if not commits:
            return
        top = commits[0]["sha"]
        key = f"gh.bip:{path}"
        state = self.store.get(key)
        if state and state["sha"] == top:
            return
        raw = self.http.get(f"https://raw.githubusercontent.com/bitcoin/bips/{top}/{path}").text
        status = bip_status(raw)
        self.store.set(key, {"sha": top, "status": status})
        if state is None:
            log.info("github: %s baseline, status %s", path, status)
            return
        shas = [c["sha"] for c in commits]
        n_new = shas.index(state["sha"]) if state["sha"] in shas else len(shas)
        msg = commits[0]["commit"]["message"].splitlines()[0]
        url = f"https://github.com/bitcoin/bips/blob/master/{path}"
        bip = path.split(".")[0].replace("bip-0", "BIP-")
        if status != state.get("status"):
            self.dispatch.emit(Alert(
                "critical", "T5", f"{bip} status changed: {state.get('status')} → {status}",
                f"Latest commit: {esc(msg)}\n{link(url, 'Read the BIP')}",
                self.name, f"gh.bip:{path}:status:{status}", url))
        else:
            self.dispatch.emit(Alert(
                "info", "T5", f"{bip} edited ({n_new} new commit{'s' if n_new != 1 else ''}): {msg[:120]}",
                f"Status unchanged ({esc(status or '?')}).", self.name, f"gh.bip:{path}:{top}", url))

    def _search(self, query: str) -> None:
        data = self.http.get_json(f"{API}/search/issues", headers=self.headers,
                                  params={"q": query, "sort": "created", "order": "desc", "per_page": 10})
        ns = f"gh.search:{query}"
        baseline = not self.store.get(ns)
        for it in data.get("items", []):
            if self.store.seen("github", it["html_url"]):
                continue
            if baseline:
                self.store.mark_seen("github", it["html_url"])
                continue
            repo = it["repository_url"].split("/repos/")[-1]
            kind = "PR" if "pull_request" in it else "issue"
            item = Item(
                source="github", kind="ecosystem", item_id=it["html_url"],
                title=f"{repo} {kind} #{it['number']}: {it['title']}",
                text=(it.get("body") or "")[:4000], url=it["html_url"],
                author=(it.get("user") or {}).get("login"), published=it.get("created_at"),
            )
            self.pipeline.handle(item, max_severity="warn", default_severity="info", require_keywords=False)
            self.store.mark_seen("github", it["html_url"])
        if baseline:
            self.store.set(ns, True)
