#!/usr/bin/env python3
"""Cached, rotating Common Crawl discovery for the continuous vibe lane.

Every index page is cached on disk, so a flaky index only hurts the first
attempt. Older crawls are reused for 30 days; the newest crawl refreshes every
12 hours. No step here touches the Hugging Face feed.
"""
from __future__ import annotations

import json
import os
import random
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent
CACHE_DIR = ROOT / "vibe_cache"
INDEX_BASE = "https://index.commoncrawl.org"
UA = ("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")
BUILDERS = (
    "lovable.app", "base44.app", "replit.app", "bolt.host", "glitch.me",
    "web.app", "firebaseapp.com", "surge.sh", "onrender.com", "deno.dev",
    "workers.dev", "vercel.app", "netlify.app",
)
FALLBACK_CRAWLS = (
    "CC-MAIN-2026-47", "CC-MAIN-2026-43", "CC-MAIN-2026-39",
    "CC-MAIN-2026-34", "CC-MAIN-2026-30", "CC-MAIN-2026-25",
)
PAGES = 4
LATEST_TTL = 12 * 3600
OLD_TTL = 30 * 86400
COLLINFO_TTL = 24 * 3600
MAX_INDEX_BYTES = 8 * 1024 * 1024
MAX_HOSTS_PER_PAGE = 5000
TIMEOUT = 45
_CRAWL_IDS: list[str] | None = None


def _now() -> float:
    return time.time()


def _cache_path(crawl: str, builder: str, page: int) -> Path:
    return CACHE_DIR / f"{crawl}__{builder}__{page}.json"


def _fresh(path: Path, ttl: int) -> bool:
    try:
        return _now() - path.stat().st_mtime < ttl
    except FileNotFoundError:
        return False


def crawl_ids(force: bool = False) -> list[str]:
    global _CRAWL_IDS
    if not force and _CRAWL_IDS:
        return _CRAWL_IDS
    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    path = CACHE_DIR / "crawls.json"
    if not force and _fresh(path, COLLINFO_TTL):
        try:
            data = json.loads(path.read_text())
            if data:
                _CRAWL_IDS = data
                return data
        except Exception:
            pass
    try:
        req = urllib.request.Request(INDEX_BASE + "/collinfo.json", headers={"User-Agent": UA})
        with urllib.request.urlopen(req, timeout=TIMEOUT) as response:
            data = [row["id"] for row in json.load(response) if row.get("id")]
        if data:
            path.write_text(json.dumps(data[:12], indent=2))
            _CRAWL_IDS = data[:12]
            return _CRAWL_IDS
    except Exception:
        pass
    if path.is_file():
        try:
            _CRAWL_IDS = json.loads(path.read_text())
            return _CRAWL_IDS
        except Exception:
            pass
    _CRAWL_IDS = list(FALLBACK_CRAWLS)
    return _CRAWL_IDS


def parse_hosts(lines, builder: str) -> list[str]:
    out, seen = [], set()
    for line in lines:
        try:
            url = json.loads(line).get("url") or ""
            parsed = urllib.parse.urlparse(url)
            host = parsed.netloc.lower()
            if parsed.scheme not in ("http", "https"):
                continue
            if host == builder or not host.endswith("." + builder):
                continue
            if host in seen:
                continue
            seen.add(host)
            out.append(host)
            if len(out) >= MAX_HOSTS_PER_PAGE:
                break
        except (ValueError, json.JSONDecodeError, AttributeError):
            continue
    return out


def _read_page(url: str) -> list[str]:
    req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=TIMEOUT) as response:
        raw = response.read(MAX_INDEX_BYTES + 1)
    if len(raw) > MAX_INDEX_BYTES:
        raise ValueError("index page too large")
    return raw.decode("utf-8", "replace").splitlines()


def page_hosts(crawl: str, builder: str, page: int, force: bool = False) -> list[str]:
    path = _cache_path(crawl, builder, page)
    ttl = LATEST_TTL if crawl == crawl_ids()[0] else OLD_TTL
    if not force and _fresh(path, ttl):
        try:
            return json.loads(path.read_text()).get("hosts") or []
        except Exception:
            pass
    params = [
        ("url", f"*.{builder}/"), ("output", "json"),
        ("filter", "status:200"), ("filter", "mimetype:text/html"),
        ("collapse", "urlkey"), ("page", str(page)),
    ]
    url = f"{INDEX_BASE}/{crawl}-index?" + urllib.parse.urlencode(params)
    last_error = None
    for attempt in range(5):
        try:
            try:
                lines = _read_page(url)
                hosts = parse_hosts(lines, builder)
                status = 200
            except urllib.error.HTTPError as exc:
                if exc.code in (400, 404):
                    hosts, status = [], exc.code
                else:
                    raise
            CACHE_DIR.mkdir(parents=True, exist_ok=True)
            path.write_text(json.dumps({
                "crawl": crawl, "builder": builder, "page": page,
                "status": status, "fetched_at": _now(), "hosts": hosts,
            }))
            return hosts
        except Exception as exc:
            last_error = f"{type(exc).__name__}: {exc}"
            if attempt < 4:
                time.sleep((2 ** attempt) + random.random())
    if path.is_file():
        try:
            data = json.loads(path.read_text())
            data["stale"] = True
            data["last_error"] = last_error
            path.write_text(json.dumps(data))
            return data.get("hosts") or []
        except Exception:
            pass
    raise RuntimeError(f"index page failed {crawl}/{builder}/{page}: {last_error}")


def _round_robin(pools: dict[str, list[str]], limit: int) -> list[str]:
    out, names = [], list(pools)
    while len(out) < limit and names:
        for name in list(names):
            if pools[name]:
                out.append(pools[name].pop(0))
                if len(out) >= limit:
                    break
            else:
                names.remove(name)
    return out


def collect_targets(target: int, seen: set[str], batch_no: int = 0,
                    builders: tuple[str, ...] = BUILDERS, crawls: list[str] | None = None,
                    per_builder_cap: int | None = None) -> dict:
    """Return unseen target URLs plus per-builder counts.

    Builders and crawls rotate by batch, so consecutive runs do not hammer the
    same corner of the index. The function uses only cached/live index pages;
    callers decide whether a short result is enough to dispatch.
    """
    target = max(1, int(target))
    per_builder_cap = per_builder_cap or max(30, (target // max(1, len(builders))) * 2)
    crawls = crawls or crawl_ids()
    order = list(builders)
    if order:
        shift = int(batch_no) % len(order)
        order = order[shift:] + order[:shift]
    pools: dict[str, list[str]] = {}
    totals: dict[str, int] = {}
    for builder in order:
        found: list[str] = []
        local = set()
        for crawl in crawls:
            for page in range(PAGES):
                try:
                    hosts = page_hosts(crawl, builder, page)
                except Exception:
                    hosts = []
                for host in hosts:
                    if host in seen or host in local:
                        continue
                    local.add(host)
                    found.append(host)
                    if len(found) >= per_builder_cap:
                        break
                if len(found) >= per_builder_cap:
                    break
            if len(found) >= per_builder_cap:
                break
        if found:
            pools[builder] = found
            totals[builder] = len(found)
        if sum(len(v) for v in pools.values()) >= target * 2:
            break
    urls = _round_robin(pools, target)
    return {
        "urls": [f"https://{host}/" for host in urls],
        "builders": totals,
        "available": len(urls),
        "crawls": crawls,
    }


def split_shards(urls: list[str], size: int = 50) -> dict[str, list[str]]:
    return {str(i // size): urls[i:i + size] for i in range(0, len(urls), size)}
