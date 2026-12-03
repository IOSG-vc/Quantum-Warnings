"""X (Twitter) watcher through the Sorsa API (https://api.sorsa.io/v3).

Sorsa bills per request, whatever the page size. Tracked accounts are packed
into a few `from:a OR from:b` searches so each poll costs one request per
chunk instead of one per account.
"""

from __future__ import annotations

import hashlib
import logging

from .text import Item, TextPipeline

log = logging.getLogger(__name__)

BASE = "https://api.sorsa.io/v3"
MAX_QUERY_CHARS = 400
MINUTES_PER_MONTH = 30 * 24 * 60


class Sorsa:
    def __init__(self, http, key: str):
        self.http = http
        self.headers = {"ApiKey": key}

    def search(self, query: str, cursor: str | None = None) -> dict:
        body = {"query": query, "order": "latest"}
        if cursor:
            body["next_cursor"] = cursor
        return self.http.request("POST", f"{BASE}/search-tweets", json=body, headers=self.headers).json()

    def usage(self) -> dict:
        return self.http.get_json(f"{BASE}/key-usage-info", headers=self.headers)

    def users(self, usernames: list[str]) -> list[dict]:
        params = [("usernames", u) for u in usernames]
        return self.http.get_json(f"{BASE}/info-batch", params=params, headers=self.headers).get("users", [])


def account_queries(accounts: list[str]) -> list[str]:
    queries, cur = [], []
    for a in accounts:
        candidate = " OR ".join(f"from:{x}" for x in cur + [a])
        if cur and len(candidate) > MAX_QUERY_CHARS:
            queries.append(" OR ".join(f"from:{x}" for x in cur))
            cur = [a]
        else:
            cur.append(a)
    if cur:
        queries.append(" OR ".join(f"from:{x}" for x in cur))
    return queries


def tracked_accounts(x: dict) -> list[str]:
    """Experts plus official accounts, deduplicated, in config order."""
    return list(dict.fromkeys((x.get("accounts") or []) + (x.get("official_accounts") or [])))


def monthly_requests(cfg: dict) -> int:
    x = cfg.get("x", {})
    n_acct = len(account_queries(tracked_accounts(x)))
    n_search = len(x.get("searches") or [])
    return int(n_acct * MINUTES_PER_MONTH / x.get("accounts_poll_minutes", 6)
               + n_search * MINUTES_PER_MONTH / x.get("search_poll_minutes", 60))


def item_from_tweet(t: dict) -> Item:
    orig = t.get("retweeted_status") or t
    user = (orig.get("user") or {}).get("username", "unknown")
    text = orig.get("full_text", "")
    if orig.get("quoted_status"):
        q = orig["quoted_status"]
        text += f"\n\n[Quoting @{(q.get('user') or {}).get('username', '?')}]: {q.get('full_text', '')}"
    via = ""
    if t.get("retweeted_status"):
        via = f" (reposted by @{(t.get('user') or {}).get('username', '?')})"
    return Item(
        source="x", kind="x", item_id=str(orig["id"]),
        title=f"@{user} on X{via}: {text[:140]}",
        text=text, url=f"https://x.com/{user}/status/{orig['id']}",
        author=f"@{user}", published=orig.get("created_at"),
    )


class XWatcher:
    def __init__(self, name: str, queries: list[str], interval_s: int, sorsa: Sorsa, store,
                 pipeline: TextPipeline, official: set[str], require_keywords: bool, max_pages: int = 3):
        self.name = name
        self.queries = queries
        self.interval = interval_s
        self.sorsa = sorsa
        self.store = store
        self.pipeline = pipeline
        self.official = {o.lower() for o in official}
        self.require_keywords = require_keywords
        self.max_pages = max_pages

    def poll(self) -> None:
        for q in self.queries:
            self._poll_query(q)

    def _poll_query(self, q: str) -> None:
        bkey = "x.baseline:" + hashlib.sha1(q.encode()).hexdigest()[:16]
        baseline = not self.store.get(bkey)
        cursor = None
        for _ in range(1 if baseline else self.max_pages):
            data = self.sorsa.search(q, cursor)
            tweets = data.get("tweets") or []
            new = 0
            for t in tweets:
                item = item_from_tweet(t)
                if self.store.seen("x", item.item_id):
                    continue
                new += 1
                if not baseline:
                    author = (item.author or "").lstrip("@").lower()
                    max_sev = "critical" if author in self.official else "warn"
                    self.pipeline.handle(item, max_severity=max_sev, default_severity="info",
                                         require_keywords=self.require_keywords)
                self.store.mark_seen("x", item.item_id)
            cursor = data.get("next_cursor")
            # Only page further if the whole page was new (we may have missed posts).
            if baseline or not cursor or new < len(tweets) or not tweets:
                break
        if baseline:
            self.store.set(bkey, True)
