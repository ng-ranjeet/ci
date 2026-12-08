#!/usr/bin/env python3
"""Bounded vibe-site JS secret scan for one GitHub Actions shard."""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from html.parser import HTMLParser
from pathlib import Path

import extract

BUILDERS = ["lovable.app", "base44.app", "replit.app"]
SHARDS_PER_BUILDER = 4
SITES_PER_SHARD = 50
MAX_JS_FILES = 10
MAX_SITE_BYTES = 5 * 1024 * 1024
MAX_FILE_BYTES = 2 * 1024 * 1024
MAX_INDEX_BYTES = 8 * 1024 * 1024
TIMEOUT = 15
UA = ("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")
MAP_RE = re.compile(r"//[#@]\s*sourceMappingURL=([^\s]+)")


def assignment(shard: int) -> tuple[str, int]:
    if shard < 0 or shard >= len(BUILDERS) * SHARDS_PER_BUILDER:
        raise ValueError("shard must be 0..11")
    return BUILDERS[shard // SHARDS_PER_BUILDER], shard % SHARDS_PER_BUILDER


class Scripts(HTMLParser):
    def __init__(self):
        super().__init__()
        self.sources: list[str] = []

    def handle_starttag(self, tag, attrs):
        if tag.lower() != "script":
            return
        src = dict(attrs).get("src")
        if src:
            self.sources.append(src)


def script_urls(html: str, base: str) -> list[str]:
    parser = Scripts()
    parser.feed(html)
    host = urllib.parse.urlparse(base).netloc.lower()
    out = []
    for src in parser.sources:
        url = urllib.parse.urljoin(base, src)
        parsed = urllib.parse.urlparse(url)
        if parsed.scheme in ("http", "https") and parsed.netloc.lower() == host:
            out.append(url)
    return list(dict.fromkeys(out))


def map_urls(text: str, base: str) -> list[str]:
    host = urllib.parse.urlparse(base).netloc.lower()
    out = []
    for target in MAP_RE.findall(text):
        url = urllib.parse.urljoin(base, target.strip())
        parsed = urllib.parse.urlparse(url)
        if parsed.scheme in ("http", "https") and parsed.netloc.lower() == host:
            out.append(url)
    return list(dict.fromkeys(out))


def _fetch_once(url: str, limit: int) -> tuple[str, str]:
    req = urllib.request.Request(url, headers={
        "User-Agent": UA, "Accept": "text/html,application/javascript,text/javascript,application/json,text/plain,*/*;q=0.2",
        "Accept-Encoding": "identity",
    })
    with urllib.request.urlopen(req, timeout=TIMEOUT) as response:
        length = response.headers.get("Content-Length")
        if length and int(length) > limit:
            raise ValueError("response too large")
        raw = response.read(limit + 1)
        if len(raw) > limit:
            raise ValueError("response too large")
        final = response.geturl()
        return final, raw.decode("utf-8", "replace")


def fetch(url: str, limit: int = MAX_FILE_BYTES) -> tuple[str, str]:
    last_error = None
    for attempt in range(3):
        try:
            return _fetch_once(url, limit)
        except urllib.error.HTTPError as exc:
            last_error = exc
            if exc.code not in (429, 500, 502, 503, 504) or attempt == 2:
                raise
            time.sleep(1 + attempt * 2)
        except ValueError:
            raise
        except Exception as exc:
            last_error = exc
            if attempt == 2:
                raise
            time.sleep(1 + attempt * 2)
    raise last_error  # type: ignore[misc]


def public_anon_jwt(key: str) -> bool:
    try:
        payload = key.split(".")[1]
        payload += "=" * (-len(payload) % 4)
        return json.loads(base64.urlsafe_b64decode(payload)).get("role") == "anon"
    except Exception:
        return False


def findings_from_text(text: str, url: str) -> list[dict]:
    parsed = urllib.parse.urlparse(url)
    ex = extract.Extractor()
    ex.feed(text, source_url=url)
    out = []
    for row in ex.rows:
        key = row.get("key") or ""
        if (row.get("secret_type") == "jwt" and public_anon_jwt(key)) or not key:
            continue
        out.append({
            "key": key,
            "secret_type": row.get("secret_type") or "unknown",
            "provider": row.get("provider") or "generic",
            "source_url": url,
            "context": (row.get("notes") or "")[:500],
            "repo": parsed.netloc.lower()[:220],
            "path": parsed.path[:300],
            "content_hash": hashlib.sha256(key.encode()).hexdigest(),
            "detector": "extract",
            "confidence": "",
        })
    return out


def post_findings(base: str, token: str, worker: str, findings: list[dict]) -> int:
    accepted = 0
    for start in range(0, len(findings), 100):
        body = json.dumps({"worker": worker, "findings": findings[start:start + 100]}).encode()
        req = urllib.request.Request(base.rstrip("/") + "/v1/findings", data=body, method="POST", headers={
            "Authorization": "Bearer " + token,
            "Content-Type": "application/json",
            "User-Agent": "kh-vibe-worker/1",
        })
        for attempt in range(3):
            try:
                with urllib.request.urlopen(req, timeout=30) as response:
                    result = json.loads(response.read().decode())
                    accepted += int(result.get("accepted") or 0)
                break
            except urllib.error.HTTPError as exc:
                if exc.code not in (429, 500, 502, 503, 504) or attempt == 2:
                    raise
                time.sleep(2 + attempt * 2)
            except Exception:
                if attempt == 2:
                    raise
                time.sleep(2 + attempt * 2)
    return accepted


def discover(shard: int, limit: int) -> list[str]:
    builder, page = assignment(shard)
    with urllib.request.urlopen("https://index.commoncrawl.org/collinfo.json", timeout=TIMEOUT) as response:
        index = json.load(response)[0]["cdx-api"]
    params = [
        ("url", f"*.{builder}/"), ("output", "json"),
        ("filter", "status:200"), ("filter", "mimetype:text/html"),
        ("collapse", "urlkey"), ("page", str(page)),
    ]
    req = urllib.request.Request(index + "?" + urllib.parse.urlencode(params), headers={"User-Agent": UA})
    with urllib.request.urlopen(req, timeout=30) as response:
        raw = response.read(MAX_INDEX_BYTES + 1)
    if len(raw) > MAX_INDEX_BYTES:
        raise ValueError("index page too large")
    urls = []
    hosts = set()
    for line in raw.decode("utf-8", "replace").splitlines():
        try:
            url = json.loads(line).get("url") or ""
            parsed = urllib.parse.urlparse(url)
            host = parsed.netloc.lower()
            if parsed.scheme not in ("http", "https") or not host.endswith("." + builder) or host in hosts:
                continue
            hosts.add(host)
            urls.append(f"{parsed.scheme}://{host}/")
            if len(urls) >= limit:
                break
        except (ValueError, json.JSONDecodeError):
            continue
    return urls


def scan_site(url: str) -> dict:
    result = {"js_files": 0, "bytes": 0, "findings": [], "errors": 0}
    try:
        final, html = fetch(url)
        scripts = script_urls(html, final)
    except Exception:
        result["errors"] += 1
        return result
    queue = scripts[:MAX_JS_FILES]
    seen = set()
    while queue and result["js_files"] < MAX_JS_FILES and result["bytes"] < MAX_SITE_BYTES:
        script = queue.pop(0)
        if script in seen:
            continue
        seen.add(script)
        try:
            final_script, text = fetch(script, min(MAX_FILE_BYTES, MAX_SITE_BYTES - result["bytes"]))
            result["js_files"] += 1
            result["bytes"] += len(text.encode("utf-8", "replace"))
            result["findings"].extend(findings_from_text(text, final_script))
            for source_map in map_urls(text, final_script):
                if source_map not in seen and len(queue) + result["js_files"] < MAX_JS_FILES:
                    queue.append(source_map)
        except Exception:
            result["errors"] += 1
        time.sleep(0.1)
    return result


def read_targets(path: Path, shard: int, limit: int) -> list[str]:
    data = json.loads(path.read_text())
    return (data.get(str(shard)) or [])[:limit]


def load_targets(shard: int, limit: int) -> list[str]:
    path = Path(__file__).with_name("vibe_targets.json")
    if path.is_file():
        return read_targets(path, shard, limit)
    return discover(shard, limit)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--shard", type=int, required=True)
    ap.add_argument("--limit", type=int, default=SITES_PER_SHARD)
    ap.add_argument("--discovery-only", action="store_true")
    ap.add_argument("--deadline", type=int, default=1500)
    args = ap.parse_args()
    limit = max(1, min(args.limit, SITES_PER_SHARD))
    sites = load_targets(args.shard, limit)
    print(json.dumps({"shard": args.shard, "assignment": assignment(args.shard), "discovered": len(sites)}), flush=True)
    if args.discovery_only:
        return 0

    started = time.monotonic()
    summary = {"sites": 0, "js_files": 0, "bytes": 0, "candidates": 0, "accepted": 0, "errors": 0, "deadline_hit": False}
    for site in sites:
        if time.monotonic() - started >= args.deadline:
            summary["deadline_hit"] = True
            break
        result = scan_site(site)
        summary["sites"] += 1
        for field in ("js_files", "bytes", "errors"):
            summary[field] += result[field]
        findings = result["findings"]
        summary["candidates"] += len(findings)
        if findings:
            summary["accepted"] += post_findings(
                os.environ["KH_API_URL"],
                os.environ["KH_API_TOKEN"],
                f"vibe-{args.shard}", findings)
        print(json.dumps({"site": site, "js": result["js_files"], "candidates": len(findings), "errors": result["errors"]}), flush=True)
    print(json.dumps({"shard": args.shard, **summary}), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
