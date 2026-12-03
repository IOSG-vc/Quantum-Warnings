"""Shared HTTP client with retry on 429/5xx and transport errors."""

from __future__ import annotations

import logging
import time

import httpx

log = logging.getLogger(__name__)

USER_AGENT = "qwatch/0.1 (+monitoring script)"


class Http:
    def __init__(self, timeout: float = 30.0):
        self.client = httpx.Client(timeout=timeout, headers={"User-Agent": USER_AGENT}, follow_redirects=True)

    def request(self, method: str, url: str, *, retries: int = 3, **kw) -> httpx.Response:
        for attempt in range(retries + 1):
            try:
                r = self.client.request(method, url, **kw)
            except httpx.TransportError:
                if attempt == retries:
                    raise
                time.sleep(2**attempt)
                continue
            if r.status_code == 429 or r.status_code >= 500:
                if attempt == retries:
                    r.raise_for_status()
                retry_after = r.headers.get("retry-after", "")
                delay = float(retry_after) if retry_after.isdigit() else 2**attempt
                log.debug("%s %s -> %s, retrying in %.0fs", method, url, r.status_code, delay)
                time.sleep(min(delay, 60))
                continue
            r.raise_for_status()
            return r
        raise RuntimeError("unreachable")

    def get(self, url: str, **kw) -> httpx.Response:
        return self.request("GET", url, **kw)

    def get_json(self, url: str, **kw):
        return self.get(url, **kw).json()

    def post_json(self, url: str, payload, **kw):
        return self.request("POST", url, json=payload, **kw).json()
