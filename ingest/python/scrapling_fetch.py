#!/usr/bin/env python3
"""
scrapling_fetch.py — Smart fetch utilities using Scrapling.

Drop-in replacements for urllib/requests in threat intel tools.
Automatically upgrades to stealth mode for known Cloudflare-protected hosts.

Usage:
    from scrapling_fetch import smart_get, smart_get_json, smart_get_text

    page    = smart_get("https://bleepingcomputer.com/feed/")
    data    = smart_get_json("https://api.example.com/data")
    text    = smart_get_text("https://example.com/feed.xml")
"""

import json
import sys
import time
from urllib.parse import urlparse

# Hosts that need stealth fetching (Cloudflare / aggressive bot protection)
STEALTH_HOSTS = {
    "www.bleepingcomputer.com",
    "bleepingcomputer.com",
    "www.darkreading.com",
    "darkreading.com",
    "securityweek.com",
    "www.securityweek.com",
}

def _needs_stealth(url: str) -> bool:
    host = urlparse(url).hostname or ""
    return host in STEALTH_HOSTS


def smart_get(url: str, timeout: int = 30, headers: dict | None = None):
    """
    Fetch a URL and return a Scrapling Adaptor (page) object.
    Falls back to plain Fetcher if stealth isn't needed.
    Falls back to urllib if Scrapling is unavailable.
    """
    try:
        from scrapling.fetchers import Fetcher, StealthyFetcher

        if _needs_stealth(url):
            try:
                page = StealthyFetcher().fetch(url, headless=True, network_idle=True)
                return page
            except Exception as e:
                print(f"[scrapling] StealthyFetcher failed for {url}: {e}, falling back to Fetcher", file=sys.stderr)

        page = Fetcher().get(url, timeout=timeout, headers=headers or {})
        return page

    except ImportError:
        # Scrapling not available — return a minimal wrapper around urllib
        import urllib.request
        req = urllib.request.Request(url, headers=headers or {"User-Agent": "Mozilla/5.0"})
        with urllib.request.urlopen(req, timeout=timeout) as r:
            class _Resp:
                status = r.status
                text = r.read().decode("utf-8", errors="replace")
                content = text.encode()
            return _Resp()


def smart_get_text(url: str, timeout: int = 30, headers: dict | None = None) -> str:
    """Fetch URL and return response body as raw text."""
    page = smart_get(url, timeout=timeout, headers=headers)
    # Scrapling Response: raw body is ._raw_body (bytes)
    if hasattr(page, "_raw_body") and page._raw_body:
        enc = getattr(page, "encoding", "utf-8") or "utf-8"
        return page._raw_body.decode(enc, errors="replace")
    # html_content fallback (parsed HTML string)
    if hasattr(page, "html_content") and page.html_content:
        return page.html_content
    # urllib fallback wrapper
    if hasattr(page, "content"):
        return page.content.decode("utf-8", errors="replace")
    return str(page)


def smart_get_json(url: str, timeout: int = 30, headers: dict | None = None,
                   retries: int = 3, backoff: float = 2.0) -> dict | list:
    """Fetch URL and return parsed JSON, retrying transient failures (5xx, empty
    body, IncompleteRead, connection blips) with exponential backoff. Upstream
    outages like the NVD API returning 503 then resolve on a later attempt
    instead of paging on a JSONDecodeError."""
    last_err = None
    for attempt in range(retries):
        try:
            text = smart_get_text(url, timeout=timeout, headers=headers)
            if not text or not text.strip():
                raise ValueError("empty response body")
            return json.loads(text)
        except Exception as e:
            last_err = e
            if attempt < retries - 1:
                time.sleep(backoff * (2 ** attempt))
    raise last_err


def smart_post_json(url: str, data: dict, timeout: int = 30, headers: dict | None = None) -> dict | list:
    """POST JSON to URL and return parsed response. Uses plain requests (no stealth needed for APIs)."""
    import urllib.request
    body = json.dumps(data).encode()
    h = {"Content-Type": "application/json", "User-Agent": "threat-intel-platform/1.0"}
    if headers:
        h.update(headers)
    req = urllib.request.Request(url, data=body, headers=h, method="POST")
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read().decode())


def smart_get_bytes(url: str, timeout: int = 30, headers: dict | None = None) -> bytes:
    """Fetch URL and return raw bytes — for gzip/binary downloads."""
    try:
        from scrapling.fetchers import Fetcher
        page = Fetcher().get(url, timeout=timeout, headers=headers or {})
        for attr in ("_raw_body", "content"):
            v = getattr(page, attr, None)
            if isinstance(v, bytes) and v:
                return v
        # Last resort
        if hasattr(page, "html_content") and page.html_content:
            return page.html_content.encode("utf-8", "replace")
    except ImportError:
        pass
    import urllib.request
    req = urllib.request.Request(url, headers=headers or {"User-Agent": "Mozilla/5.0"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read()


def smart_post(url: str, body: bytes, headers: dict | None = None,
               timeout: int = 30) -> bytes:
    """Generic POST — caller supplies the encoded body and Content-Type header.
    Returns raw response bytes. APIs aren't typically Cloudflare-protected,
    so this skips stealth and uses urllib directly."""
    import urllib.request
    h = {"User-Agent": "threat-intel-platform/1.0"}
    if headers:
        h.update(headers)
    req = urllib.request.Request(url, data=body, headers=h, method="POST")
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read()


def smart_post_json_raw(url: str, body: bytes, headers: dict | None = None,
                        timeout: int = 30) -> dict | list:
    """Like smart_post but parses the response as JSON."""
    return json.loads(smart_post(url, body, headers, timeout).decode("utf-8", "replace"))
