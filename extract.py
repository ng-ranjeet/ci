#!/usr/bin/env python3
"""Shared secret extractors. One regex set, one dedupe, no I/O.

`detect()` classifies a bare string (used to type a row from an old export);
`Extractor.feed()` pulls every candidate out of a blob of text and drops
repeats of the same secret. Specific patterns run before the generic
`*_API_KEY=` rule, so a labelled AIza lands as google_api_key, not unknown.
"""

from __future__ import annotations

import json
import re
import urllib.parse

# secret_type -> provider label written to the store
PROVIDERS = {
    "google_api_key": "google",
    "github_pat": "github",
    "slack_token": "slack",
    "stripe_key": "stripe",
    "sendgrid_key": "sendgrid",
    "npm_token": "npm",
    "discord_webhook": "discord",
    "aws_access_key_id": "aws",
    "aws_secret_access_key": "aws",
    "postgres_uri": "postgres",
    "mongo_uri": "mongodb",
    "lemonsqueezy": "lemonsqueezy",
    "xai": "xai",
    "telegram_bot": "telegram",
    "astra_token": "astra",
    "clerk_secret": "clerk",
    "vapi": "vapi",
    "jwt": "jwt",
    "facebook_token": "facebook",
    "tavily": "tavily",
    "nvidia": "nvidia",
    "apify": "apify",
    "resend": "resend",
    "replicate": "replicate",
    "shopify": "shopify",
    "discord_bot": "discord",
    "google_oauth_secret": "google",
    "clerk_publishable": "clerk",
    "deepseek": "deepseek",
    "slack_webhook": "slack",
    "openai": "openai",
    "anthropic": "anthropic",
    "openrouter": "openrouter",
    "groq": "groq",
    # providers added by the unknown-identification pass (2026-11-29): each was
    # proven with an auth-only read on a live key before the validator landed.
    "cohere": "cohere",
    "elevenlabs": "elevenlabs",
    "mistral": "mistral",
    "newsapi": "newsapi",
    "openweathermap": "openweathermap",
    "tmdb": "tmdb",
    "pinecone": "pinecone",
    "serper": "serper",
    "serpapi": "serpapi",
    "finnhub": "finnhub",
    "together": "together",
    "deepgram": "deepgram",
    "assemblyai": "assemblyai",
    "langfuse": "langfuse",
    "huggingface": "huggingface",
    "pexels": "pexels",
    "fmp": "fmp",
    "twelvedata": "twelvedata",
    "fred": "fred",
    "coingecko": "coingecko",
    "gnews": "gnews",
    "cerebras": "cerebras",
    "roboflow": "roboflow",
    "mapbox": "mapbox",
    "deepl": "deepl",
    "brevo": "brevo",
    "pushover": "pushover",
    "twilio": "twilio",
    "livekit": "livekit",
    "unknown": "generic",
}

# (type, compiled pattern, min_len, max_len) — order matters.
FINDERS: list[tuple[str, re.Pattern, int, int]] = [
    ("google_api_key", re.compile(r"(?<![0-9A-Za-z_\-])AIza[0-9A-Za-z_\-]{35}(?![0-9A-Za-z_\-])"), 39, 39),
    ("github_pat", re.compile(r"(?<![0-9A-Za-z_])(?:ghp|gho|ghu|ghs)_[A-Za-z0-9]{36,255}"), 40, 300),
    ("github_pat", re.compile(r"github_pat_[A-Za-z0-9_]{50,255}"), 60, 300),
    ("slack_token", re.compile(r"xox[abprs]-[A-Za-z0-9-]{10,120}"), 14, 200),
    ("stripe_key", re.compile(r"(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{24,120}"), 32, 200),
    ("sendgrid_key", re.compile(r"SG\.[A-Za-z0-9_\-]{16,64}\.[A-Za-z0-9_\-]{16,64}"), 40, 200),
    ("npm_token", re.compile(r"npm_[A-Za-z0-9]{36}"), 40, 40),
    ("discord_webhook", re.compile(
        r"https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/\d{15,25}/[A-Za-z0-9_\-]{30,120}"), 40, 220),
    ("slack_webhook", re.compile(
        r"https://hooks\.slack\.com/services/[A-Za-z0-9/]{20,90}"), 40, 130),
    ("aws_access_key_id", re.compile(r"(?<![A-Z0-9])(?:AKIA|ASIA)[0-9A-Z]{16}(?![A-Z0-9])"), 20, 20),
    ("postgres_uri", re.compile(r"postgres(?:ql)?://[^\s\"'<>`]{10,300}"), 14, 300),
    ("mongo_uri", re.compile(r"mongodb(?:\+srv)?://[^\s\"'<>`]{10,300}"), 14, 300),
    ("lemonsqueezy", re.compile(r"lsv2_(?:pt|sk)_[A-Za-z0-9_]{20,80}"), 25, 120),
    ("xai", re.compile(r"xai-[A-Za-z0-9]{40,120}"), 44, 140),
    ("telegram_bot", re.compile(r"\d{8,12}:[A-Za-z0-9_-]{20,60}"), 30, 80),
    ("astra_token", re.compile(r"AstraCS:[A-Za-z0-9+:/=_-]{60,140}"), 70, 160),
    ("clerk_secret", re.compile(r"csk[-_][A-Za-z0-9]{20,90}"), 24, 110),
    ("vapi", re.compile(r"vapi_secret_[A-Za-z0-9_]{20,80}"), 32, 100),
    ("facebook_token", re.compile(r"EAA[A-Za-z0-9]{50,300}"), 53, 320),
    ("jwt", re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"), 40, 2000),
    ("openrouter", re.compile(r"sk-or-v1-[A-Za-z0-9]{20,120}"), 30, 140),
    ("groq", re.compile(r"gsk_[A-Za-z0-9]{40,120}"), 44, 130),
    # AI Studio keys minted after the AIza format: AQ.Ab8... (still ?key= auth)
    ("google_api_key", re.compile(r"AQ\.[A-Za-z0-9_\-]{40,120}"), 43, 130),
    ("anthropic", re.compile(r"sk-ant-[A-Za-z0-9_\-]{20,200}"), 30, 220),
    # DeepSeek: sk- + 32 hex. Must sit above the generic sk- rule.
    ("deepseek", re.compile(r"sk-[a-f0-9]{32}"), 35, 35),
    ("tavily", re.compile(r"tvly-(?:dev-)?[A-Za-z0-9]{20,64}"), 25, 80),
    ("nvidia", re.compile(r"nvapi-[A-Za-z0-9_\-]{40,80}"), 46, 90),
    ("apify", re.compile(r"apify_api_[A-Za-z0-9]{30,45}"), 40, 60),
    ("resend", re.compile(r"re_[A-Za-z0-9]{20,40}"), 23, 45),
    ("replicate", re.compile(r"r8_[A-Za-z0-9]{30,50}"), 33, 55),
    ("shopify", re.compile(r"shp(?:at|ca|ss)_[A-Za-z0-9]{32,40}"), 38, 50),
    ("discord_bot", re.compile(r"[MN][A-Za-z\d]{23,25}\.[\w-]{6}\.[\w-]{27,40}"), 59, 80),
    # Provider-prefixed shapes proven live in the 2026-11-29 unknown pass.
    ("elevenlabs", re.compile(r"sk_[0-9a-f]{48}"), 51, 51),
    ("together", re.compile(r"tgp_v1_[A-Za-z0-9_\-]{30,80}"), 38, 90),
    ("langfuse", re.compile(r"sk-lf-[0-9a-f-]{36}"), 42, 42),
    ("google_oauth_secret", re.compile(r"GOCSPX-[A-Za-z0-9_\-]{28}"), 35, 35),
    ("clerk_publishable", re.compile(r"pcsk_[A-Za-z0-9_]{60,120}"), 70, 130),
    ("openai", re.compile(r"sk-(?:proj|svcacct)-[A-Za-z0-9_\-]{20,180}"), 40, 220),
    ("openai", re.compile(r"y?sk-proj-[A-Za-z0-9_\-]{20,180}"), 41, 220),
    ("openai", re.compile(r"sk-[A-Za-z0-9]{20,180}"), 20, 220),
]

# Generic assignment: NAME=value where NAME looks like a credential variable.
GENERIC_RX = re.compile(
    r"(?:^|[\s{,;])(?P<name>[A-Za-z][A-Za-z0-9_]{2,60}"
    r"(?:_API_KEY|_TOKEN|_SECRET|_SECRET_KEY|_ACCESS_KEY|_PASSWORD|_PASS|_WEBHOOK_URL))"
    r"\s*[:=]\s*[\"']?(?P<val>[A-Za-z0-9_.\-:/+%]{12,1200})",
    re.M,
)

HARD_PLACEHOLDERS = ("xxxx", "your", "placeholder", "changeme",
                     "redacted", "dummy", "***", "...", "<")

# Placeholder strings that survive the pattern match. Applied to unclassified
# captures only: a real discord webhook starts with https:// and a real key can
# start with almost anything, so these are junk markers, not key rules.
JUNK_PREFIX = (
    "replace-with", "replace-", "change-this", "change-me", "test-secret",
    "super-secret", "superduper", "super_secret", "process.env.", "st.",
    "secrets.", "settings", "warnings.", "./path", "/tmp/", "webhook-secr",
    "whisper_proc", "um-token-sim", "you-google", "your-", "https://",
    "http://local", "http://comfy", "http://localhost", "api_key", "apikey",
    "token_", "secret_", "openai-api-k", "openai-secre", "gemini-api-k",
    "gemini-api-", "GEMINI_API_K", "TWILIO_AUTH_", "groq-api-key",
    "tavily-api-k", "123456:ABC-D", "op://", "dev-secret", "dev-client",
    "dev-token", "dev-only", "my-secret", "my-secret-key", "choose-", "friend",
    "my-", "test-", "demo-", "sample-", "hf-", "tts_", "supersec", "not-",
)

INTERNAL_HOSTS = ("host", "localhost", "127.0.0.1", "::1", "db", "postgres",
                  "postgresql", "mongo", "mongodb", "database", "redis")

# The other half of an AWS pair. The secret access key has no prefix, so the
# only reliable read is the variable name or raw adjacency to the id.
AWS_SECRET_RX = re.compile(
    r"(?:aws_?)?secret_?access_?key[\"']?\s*[:=]\s*[\"']?([A-Za-z0-9/+=]{40})(?![A-Za-z0-9/+=])",
    re.I)
AWS_TOKEN_RX = re.compile(
    r"(?:aws_?)?(?:session|security)_?token[\"']?\s*[:=]\s*[\"']?([A-Za-z0-9/+=_-]{80,2500})",
    re.I)
BARE40_RX = re.compile(r"(?<![A-Za-z0-9/+=])([A-Za-z0-9/+]{40})(?![A-Za-z0-9/+=])")
AWS_ID_RX = re.compile(r"(?<![A-Z0-9])(?:AKIA|ASIA)[0-9A-Z]{16}(?![A-Z0-9])")

PUBLIC_SUFFIX = (".supabase.co", ".neon.tech", ".mongodb.net", ".rds.amazonaws.com",
                 ".azure.com", ".render.com", ".railway.app", ".fly.dev", ".aivencloud.com",
                 ".digitalocean.com", ".linode.com")

STRIP = "-_.,;:'\"`)`}]"


def classify(secret: str) -> str | None:
    for stype, rx, lo, hi in FINDERS:
        if lo <= len(secret) <= hi and rx.fullmatch(secret):
            return stype
    return None


def detect(secret: str) -> str | None:
    """Type of a whole string, tolerant of trailing punctuation."""
    return classify(secret.rstrip(STRIP))


def provider_for(secret_type: str) -> str:
    return PROVIDERS.get(secret_type, "generic")


def is_placeholder(secret: str, stype: str = "") -> bool:
    low = secret.lower()
    if any(m in low for m in HARD_PLACEHOLDERS):
        return True
    # "example" is only a marker as a whole segment — but real DSNs routinely
    # point at db.example.com, so URIs are exempt.
    if not low.startswith(("postgres", "mongodb")) and \
            re.search(r"(?:^|[_\-/:.])examples?(?:[_\-/:.@]|$)", low):
        return True
    body = re.sub(r"[^A-Za-z0-9]", "", secret)
    if len(body) < 12:
        return True
    if len(set(body)) <= 4:
        return True
    # generic assignments often capture the variable NAME, not a value
    if stype == "unknown":
        if re.fullmatch(r"[A-Z][A-Z0-9_]{3,}", secret):
            return True
        if low.startswith(("change-me", "change_me", "changeme", "deploy_", "generate-",
                           "generate_", "your", "example", "placeholder", "dummy", "todo",
                           "sample", "default", "secret_", "api_key", "apikey", "token_",
                           "rapid_", "next_public_", "not-real", "notreal",
                           "process.env.", "config.", "os.environ", "import.", "+", "-",
                           "$", "{{", "<", "(")):
            return True
        if low.startswith("aiza") and len(secret) != 39:
            return True
        if re.fullmatch(r"[A-Za-z_]+", secret) and len(secret) < 40:
            return True
    return False


def junk_reason(secret: str) -> str | None:
    """Why an unclassified capture is not a credential, or None if unsure."""
    # Zhipu/BigModel keys are 32 hex chars, a dot, then 16 alnum chars.
    if re.fullmatch(r"[0-9a-f]{32}\.[A-Za-z0-9]{16}", secret):
        return None
    low = secret.lower()
    for p in JUNK_PREFIX:
        if low.startswith(p.lower()):
            return p
    if re.fullmatch(r"[A-Z][A-Z0-9_]{3,}", secret):
        return "variable name"
    if re.fullmatch(r"[A-Za-z_]+", secret) and len(secret) < 40:
        return "bare word"
    if ("***" in secret or "..." in secret) and len(secret) < 40:
        return "masked display"
    if len(secret) <= 64 and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z0-9_]+)+", secret):
        return "code fragment"
    return None


def internal_uri_host(uri: str) -> tuple[bool, str]:
    """Cheap static check: does this DB URI point somewhere only its own
    network can reach? No DNS, so it is safe to call on the ingest path."""
    try:
        host = (urllib.parse.urlsplit(uri).hostname or "").lower()
    except Exception:
        return True, "no-host"
    if not host:
        return True, "no-host"
    if host in INTERNAL_HOSTS or "." not in host:
        return True, host
    return False, host


def pair_aws_group(text: str) -> list[dict]:
    """Every AWS half in one text, paired where the text allows it.

    A key id with no secret is worth nothing, so the pair is resolved at scrape
    time while the file is still in memory: named `AWS_SECRET_ACCESS_KEY` first,
    then a bare 40-char blob sitting within 400 chars of the id. When ids and
    named secrets are the same count they pair by order, which handles the
    common two-key .env without crossing the halves.
    """
    ids = [(m.start(), m.group(0)) for m in AWS_ID_RX.finditer(text)]
    if not ids:
        return []
    named = [m.group(1) for m in AWS_SECRET_RX.finditer(text)]
    tokens = [m.group(1) for m in AWS_TOKEN_RX.finditer(text)]
    out = []
    for i, (pos, key) in enumerate(ids):
        meta = {"access_key_id": key}
        if named:
            meta["secret_access_key"] = named[i] if len(named) == len(ids) else named[0]
            meta["pair"] = "named"
        else:
            window = text[max(0, pos - 400):pos + 400]
            m = BARE40_RX.search(window)
            if m:
                meta["secret_access_key"] = m.group(1)
                meta["pair"] = "adjacent"
        if meta.get("secret_access_key") and tokens:
            meta["session_token"] = tokens[0] if len(tokens) == 1 else tokens[min(i, len(tokens) - 1)]
        out.append(meta)
    return out


def classify_candidate(secret: str, stype: str = "unknown") -> dict:
    """One decision for a freshly scraped value.

    Returns {"secret_type", "junk", "internal", "host"}. A named shape wins, so
    a `tvly-` capture that landed as `unknown` gets its real type here rather
    than waiting for a manual triage pass. Junk only ever applies to values
    that no pattern named.
    """
    out = {"secret_type": stype, "junk": None, "internal": False, "host": ""}
    named = detect(secret)
    if named:
        out["secret_type"] = named
        stype = named
    if stype in ("postgres_uri", "mongo_uri"):
        out["internal"], out["host"] = internal_uri_host(secret)
        return out
    if out["secret_type"] in ("unknown", "generic") or not named:
        out["junk"] = junk_reason(secret)
    return out


class Extractor:
    """Dedupe-on-secret collector. Same secret twice → one row."""

    def __init__(self, types: set[str] | None = None, generic: bool = True) -> None:
        self.types = types
        self.generic = generic
        self.seen: set[str] = set()
        self.rows: list[dict] = []

    def feed(self, text: str, source_url: str | None = None) -> int:
        if not text:
            return 0
        added = 0
        aws_meta = pair_aws_group(text) if "AKIA" in text or "ASIA" in text else []
        for stype, rx, lo, hi in FINDERS:
            if self.types and stype not in self.types:
                continue
            for m in rx.finditer(text):
                secret = m.group(0).rstrip(STRIP)
                if not lo <= len(secret) <= hi or secret in self.seen:
                    continue
                if is_placeholder(secret, stype):
                    continue
                self.seen.add(secret)
                row = {"key": secret, "secret_type": stype,
                       "provider": provider_for(stype),
                       "source_url": source_url}
                if stype == "aws_access_key_id" and aws_meta:
                    meta = next((m for m in aws_meta
                                 if m.get("access_key_id") == secret), None)
                    if meta:
                        row["meta"] = json.dumps(meta)
                        row["notes"] = ("aws pair + session token"
                                        if meta.get("session_token")
                                        else f"aws pair ({meta.get('pair')})")
                self.rows.append(row)
                added += 1
        if self.generic:
            for m in GENERIC_RX.finditer(text):
                secret = m.group("val").rstrip(STRIP)
                if secret in self.seen or len(secret) < 12:
                    continue
                known = classify(secret)
                if known and (self.types and known not in self.types):
                    continue
                stype = known or "unknown"
                if is_placeholder(secret, stype):
                    continue
                self.seen.add(secret)
                self.rows.append({"key": secret, "secret_type": stype,
                                  "provider": provider_for(stype),
                                  "source_url": source_url,
                                  "notes": f"var={m.group('name')[:40]}"})
                added += 1
        return added

    def extend(self, text: str, source_url: str | None = None) -> int:
        return self.feed(text, source_url)
