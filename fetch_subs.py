#!/usr/bin/env python3
"""
Ali baba Auto-Subscription Collector (Web Mode)
Scrapes public Telegram channels (t.me/s/...) and raw/base64 subscription URLs,
deduplicates configs, filters out dead/offline servers via fast parallel TCP
checks, and writes sub.txt, sub_b64.txt, and meta.json.
Pure Python standard library (zero pip dependencies).
"""

import base64
import concurrent.futures
import html
import json
import pathlib
import re
import socket
import time
import urllib.parse
import urllib.request
from datetime import datetime, timezone

ROOT = pathlib.Path(__file__).resolve().parent
SOURCES_FILE = ROOT / "sources.txt"
OUT_PLAIN = ROOT / "sub.txt"
OUT_B64 = ROOT / "sub_b64.txt"
OUT_META = ROOT / "meta.json"

MAX_LIVE_CONFIGS = 160
TCP_TIMEOUT_SEC = 1.8
MAX_WORKERS = 40
USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/128.0.0.0 Safari/537.36"
)

CONFIG_REGEX = re.compile(
    r"""(?:vless|vmess|trojan|ss|hy2|hysteria2)://[^\s<>"'`\]\)\}]+""",
    re.IGNORECASE,
)


def fetch_url(url: str, timeout: int = 15) -> str:
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read().decode("utf-8", errors="ignore")


def normalize_channel(line: str) -> str | None:
    s = line.strip()
    if not s or s.startswith("#"):
        return None
    if s.startswith("@"):
        return s[1:].strip("/")
    m = re.match(r"https?://(?:t\.me|telegram\.me)/(?:s/)?([A-Za-z0-9_]+)", s)
    if m:
        return m.group(1)
    if re.match(r"^[A-Za-z0-9_]{4,}$", s):
        return s
    return None


def clean_uri(raw: str) -> str:
    uri = html.unescape(raw).strip()
    uri = re.sub(r"[.,;!?]+$", "", uri)
    for bad in ("<br", "</", "&lt;", "&gt;"):
        idx = uri.find(bad)
        if idx != -1:
            uri = uri[:idx]
    return uri.strip()


def extract_configs_from_text(text: str) -> list[str]:
    found = [clean_uri(m.group(0)) for m in CONFIG_REGEX.finditer(text)]
    if not found and len(text.strip()) > 32 and "://" not in text[:200]:
        try:
            raw_b64 = re.sub(r"\s+", "", text.strip())
            padded = raw_b64 + "=" * (-len(raw_b64) % 4)
            decoded = base64.b64decode(padded).decode("utf-8", errors="ignore")
            found = [clean_uri(m.group(0)) for m in CONFIG_REGEX.finditer(decoded)]
        except Exception:
            pass
    return [u for u in found if len(u) > 20]


def scrape_telegram_channel(channel: str) -> list[str]:
    url = f"https://t.me/s/{channel}"
    try:
        page = fetch_url(url)
    except Exception as exc:
        print(f"[WARN] Failed to fetch @{channel}: {exc}")
        return []
    configs = extract_configs_from_text(page)
    configs.reverse()  # Newest messages first
    print(f"[OK] @{channel}: {len(configs)} configs found")
    return configs


def scrape_raw_url(url: str) -> list[str]:
    try:
        text = fetch_url(url)
    except Exception as exc:
        print(f"[WARN] Failed to fetch {url}: {exc}")
        return []
    configs = extract_configs_from_text(text)
    print(f"[OK] {url}: {len(configs)} configs found")
    return configs


def parse_host_port_and_key(uri: str) -> tuple[str, int, str] | None:
    try:
        scheme = uri.split("://", 1)[0].lower()
        if scheme == "vmess":
            b64 = uri[8:].split("#", 1)[0].strip()
            b64 += "=" * (-len(b64) % 4)
            obj = json.loads(base64.b64decode(b64).decode("utf-8", errors="ignore"))
            host = str(obj.get("add", "")).strip()
            port = int(obj.get("port", 0))
            uid = str(obj.get("id", "")).strip()
            if host and 1 <= port <= 65535:
                return host, port, f"vmess|{host}|{port}|{uid}"
            return None

        parsed = urllib.parse.urlsplit(uri)
        host = parsed.hostname or ""
        port = parsed.port or 0
        user = parsed.username or ""

        if scheme == "ss" and (not host or not port):
            body = uri[5:].split("#", 1)[0].split("?", 1)[0]
            if "@" not in body:
                body += "=" * (-len(body) % 4)
                decoded = base64.b64decode(body).decode("utf-8", errors="ignore")
                if "@" in decoded:
                    cred, addr = decoded.rsplit("@", 1)
                    if ":" in addr:
                        h, p = addr.rsplit(":", 1)
                        host, port, user = h.strip("[]"), int(p), cred

        if host and 1 <= port <= 65535:
            return host, port, f"{scheme}|{host}|{port}|{user}"
    except Exception:
        return None
    return None


def tcp_probe(item: tuple[int, str, str, int]) -> tuple[int, float, str] | None:
    priority, uri, host, port = item
    start = time.monotonic()
    try:
        with socket.create_connection((host, port), timeout=TCP_TIMEOUT_SEC):
            latency_ms = (time.monotonic() - start) * 1000.0
            return priority, latency_ms, uri
    except Exception:
        return None


def main() -> None:
    if not SOURCES_FILE.exists():
        raise SystemExit("sources.txt not found")

    lines = [
        ln.strip()
        for ln in SOURCES_FILE.read_text(encoding="utf-8").splitlines()
        if ln.strip() and not ln.strip().startswith("#")
    ]

    seen_keys: set[str] = set()
    candidates: list[tuple[int, str, str, int]] = []

    for idx, src in enumerate(lines):
        priority = 0 if idx == 0 else 1  # Priority 0 for primary channel (ex_proxies)
        channel = normalize_channel(src)
        if channel:
            raw_configs = scrape_telegram_channel(channel)
        elif src.startswith("http://") or src.startswith("https://"):
            raw_configs = scrape_raw_url(src)
        else:
            continue

        for uri in raw_configs:
            parsed = parse_host_port_and_key(uri)
            if not parsed:
                continue
            host, port, key = parsed
            if key in seen_keys:
                continue
            seen_keys.add(key)
            candidates.append((priority, uri, host, port))

    print(f"[INFO] Total unique candidates to TCP-check: {len(candidates)}")

    live: list[tuple[int, float, str]] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=MAX_WORKERS) as pool:
        for res in pool.map(tcp_probe, candidates):
            if res is not None:
                live.append(res)

    live.sort(key=lambda x: (x[0], x[1]))
    final_uris = [x[2] for x in live[:MAX_LIVE_CONFIGS]]

    plain_text = "\n".join(final_uris) + ("\n" if final_uris else "")
    OUT_PLAIN.write_text(plain_text, encoding="utf-8")
    OUT_B64.write_text(
        base64.b64encode(plain_text.encode("utf-8")).decode("ascii"),
        encoding="utf-8",
    )

    meta = {
        "updated_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "live_count": len(final_uris),
        "total_unique_scanned": len(candidates),
        "sources_count": len(lines),
    }
    OUT_META.write_text(json.dumps(meta, indent=2), encoding="utf-8")
    print(f"[DONE] Saved {len(final_uris)} live configs to sub.txt & sub_b64.txt")


if __name__ == "__main__":
    main()
