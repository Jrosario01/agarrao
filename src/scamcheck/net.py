"""Shared rules for the lookups that ask outside services (step 3).

Privacy: only the minimum leaves this computer. Links lose everything after "?" and
"#" (where personal tracking codes sit) and any "user@" part before the address.
Downloaded lists are public data, cached here; nothing from a message is ever cached.
"""

from __future__ import annotations

import os
import time
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

import httpx

CACHE_DIR = Path(os.environ.get("XDG_CACHE_HOME") or Path.home() / ".cache") / "scamcheck"
USER_AGENT = "scamcheck/0.1 (personal non-commercial scam checker)"  # no personal details
TIMEOUT = httpx.Timeout(10.0, connect=5.0)


def new_client() -> httpx.AsyncClient:
    return httpx.AsyncClient(timeout=TIMEOUT, headers={"User-Agent": USER_AGENT}, follow_redirects=True)


def shareable_link(url: str) -> str:
    """The link without its private parts: "https://x.example.com/a?id=jason#top" -> "https://x.example.com/a"."""
    parts = urlsplit(url.strip() if "://" in url else "http://" + url.strip())
    host = (parts.hostname or "").lower()
    try:
        port = parts.port
    except ValueError:
        port = None
    netloc = host + (f":{port}" if port else "")
    return urlunsplit((parts.scheme.lower() or "http", netloc, parts.path or "/", "", ""))


async def cached_download(client: httpx.AsyncClient, name: str, url: str, max_age_hours: float) -> tuple[bytes | None, str]:
    """A public list, downloaded at most every `max_age_hours`. Returns (content, note)."""
    path = CACHE_DIR / name
    age_hours = (time.time() - path.stat().st_mtime) / 3600 if path.exists() else None
    if age_hours is not None and age_hours < max_age_hours:
        return path.read_bytes(), f"list from {age_hours:.0f} hours ago"
    try:
        response = await client.get(url)
        response.raise_for_status()
    except httpx.HTTPError as error:
        if path.exists():
            return path.read_bytes(), f"couldn't refresh the list ({type(error).__name__}); using one from {age_hours:.0f} hours ago"
        return None, f"couldn't download the list ({type(error).__name__})"
    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(".tmp")
    temporary.write_bytes(response.content)
    temporary.replace(path)  # swap in the new copy only once it's complete
    return response.content, "list downloaded just now"
