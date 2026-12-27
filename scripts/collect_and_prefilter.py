#!/usr/bin/env python3
"""
Stage 1: Collect, decode, security-filter, normalize, deduplicate, and balance
candidate proxy URIs for Alibaba-Subs before xray-knife verification.

Key guarantees:
- Supports both raw/Base64 subscription URLs AND public Telegram channels
  (https://t.me/<channel> or https://t.me/s/<channel>), automatically decoding
  Telegram HTML entities (&amp; -> &) and prioritizing newest Telegram posts.
- Priority ordering:
    1. Existing sub.txt survivors (proven working nodes re-verified first)
    2. Public Telegram channels (highest-quality curated channel posts)
    3. Balanced round-robin across bulk GitHub/Worker subscription pools
- Drops unencrypted nodes (e.g. VLESS security=none, plain HTTP/SOCKS, unencrypted VMess)
  so Xray-core 26.2.6+ clients (Ali baba Android / Sandbad Windows) never hit
  unencrypted-connection errors.
- Normalizes weak REALITY uTLS fingerprints (ios/android/edge/360/qq/random)
  to 'chrome' for Xray 26.9.8+ X25519MLKEM768 compatibility.
"""

from __future__ import annotations

import argparse
import base64
import concurrent.futures
import html
import json
import random
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from collections import defaultdict
from pathlib import Path
from typing import Dict, List, Optional, Tuple

URI_SCHEME_RE = re.compile(r"^(vless|trojan|vmess|ss|hy2|hysteria2|tuic)://", re.IGNORECASE)
EMBEDDED_URI_RE = re.compile(
    r"(?:vless|trojan|vmess|ss|hy2|hysteria2|tuic)://[^\s\"'<>`\\]+",
    re.IGNORECASE,
)
TG_URL_RE = re.compile(
    r"^https?://(?:t\.me|telegram\.me)/(?:s/)?([A-Za-z0-9_]{3,})/?(?:\?.*)?$",
    re.IGNORECASE,
)
HTML_TAG_RE = re.compile(r"<[^>]+>")

# Xray 26.9.8+ REALITY servers require X25519MLKEM768 in ClientHello.
# chrome, firefox, and safari pass; these fingerprints fail against modern REALITY servers.
WEAK_REALITY_FPS = {"", "ios", "android", "edge", "360", "qq", "random", "randomized"}

# Weak/unencrypted VMess ciphers when TLS is disabled
UNSAFE_VMESS_SCY = {"none", "zero", ""}

# Private / loopback / invalid hosts to drop immediately
BAD_HOSTS = {"", "127.0.0.1", "localhost", "0.0.0.0", "::1", "::"}

USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/131.0.0.0 Safari/537.36"
)


def is_telegram_source(url: str) -> Optional[str]:
    """Return canonical https://t.me/s/<channel> URL if input is a Telegram channel, else None."""
    s = url.strip()
    if s.startswith("@") and len(s) > 3 and "/" not in s:
        return f"https://t.me/s/{s[1:]}"
    m = TG_URL_RE.match(s)
    if m:
        return f"https://t.me/s/{m.group(1)}"
    return None


def safe_b64decode(raw: str) -> Optional[str]:
    s = raw.strip()
    if not s:
        return None
    s = s.replace("-", "+").replace("_", "/")
    s = re.sub(r"\s+", "", s)
    if len(s) < 12:
        return None
    pad = (-len(s)) % 4
    try:
        decoded = base64.b64decode(s + ("=" * pad), validate=False)
        return decoded.decode("utf-8", errors="ignore")
    except Exception:
        return None


def extract_uris_from_telegram_html(page_html: str) -> List[str]:
    """Extract proxy URIs from public Telegram t.me/s/<channel> HTML (newest first)."""
    if not page_html:
        return []
    # Replace tags with newlines so configs inside <code>/<br> don't merge
    stripped = HTML_TAG_RE.sub("\n", page_html)
    unescaped = html.unescape(stripped)
    found = EMBEDDED_URI_RE.findall(unescaped)
    cleaned: List[str] = []
    for raw_u in found:
        u = raw_u.strip().rstrip(".,;)]}")
        if u:
            cleaned.append(u)
    # Telegram web preview lists oldest at top, newest at bottom -> reverse for newest first
    cleaned.reverse()
    return cleaned


def extract_uris_from_text(text: str, is_tg: bool = False) -> List[str]:
    if not text:
        return []
    if is_tg or "<html" in text[:1024].lower() or "tgme_widget_message" in text[:4096]:
        return extract_uris_from_telegram_html(text)

    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
    direct = [ln for ln in lines if URI_SCHEME_RE.match(ln)]
    if direct:
        return direct

    # Try Base64 decoding entire payload
    decoded = safe_b64decode(text)
    if decoded:
        dlines = [ln.strip() for ln in decoded.splitlines() if ln.strip()]
        found = [ln for ln in dlines if URI_SCHEME_RE.match(ln)]
        if found:
            return found

    # Fallback: try line-by-line base64 or embedded URIs
    found_any: List[str] = []
    for ln in lines:
        dec = safe_b64decode(ln)
        if dec:
            for sub_ln in dec.splitlines():
                sub_ln = sub_ln.strip()
                if URI_SCHEME_RE.match(sub_ln):
                    found_any.append(sub_ln)
    if found_any:
        return found_any

    return [u.strip().rstrip(".,;)]}") for u in EMBEDDED_URI_RE.findall(text)]


def is_private_or_bad_host(host: str) -> bool:
    h = (host or "").strip().lower().strip("[]")
    if h in BAD_HOSTS or ("." not in h and ":" not in h):
        return True
    if h.startswith(("10.", "192.168.", "127.", "0.", "169.254.")):
        return True
    if h.startswith("172."):
        parts = h.split(".")
        if len(parts) == 4 and parts[1].isdigit() and 16 <= int(parts[1]) <= 31:
            return True
    return False


def parse_and_sanitize_uri(uri: str) -> Optional[Tuple[str, str, str, str]]:
    """
    Validate, security-filter, and normalize a single proxy URI.
    Returns (normalized_uri, protocol, host, canonical_key) or None if rejected.
    """
    uri = uri.strip()
    if not uri or len(uri) > 4096 or any(ch in uri for ch in ("\r", "\n", "\t")):
        return None

    m = URI_SCHEME_RE.match(uri)
    if not m:
        return None
    proto = m.group(1).lower()
    if proto == "hysteria2":
        proto = "hy2"

    # ---- VMESS (base64 JSON) ----
    if proto == "vmess":
        payload = uri[len("vmess://"):].split("#", 1)[0].strip()
        decoded = safe_b64decode(payload)
        if not decoded:
            return None
        try:
            obj = json.loads(decoded)
        except Exception:
            return None
        if not isinstance(obj, dict):
            return None

        host = str(obj.get("add") or "").strip().lower()
        port = str(obj.get("port") or "").strip()
        uid = str(obj.get("id") or "").strip()
        tls = str(obj.get("tls") or "").strip().lower()
        scy = str(obj.get("scy") or "auto").strip().lower()
        net = str(obj.get("net") or "tcp").strip().lower()
        path = str(obj.get("path") or "").strip()
        sni = str(obj.get("sni") or obj.get("host") or "").strip().lower()

        if is_private_or_bad_host(host) or not port.isdigit() or not uid:
            return None
        # Reject unencrypted VMess (no TLS and scy=none/zero)
        if tls not in ("tls", "reality") and scy in UNSAFE_VMESS_SCY:
            return None

        key = f"vmess|{host}|{port}|{uid}|{net}|{path}|{sni}|{tls}"
        return (uri, "vmess", host, key)

    # ---- SHADOWSOCKS (SIP002 or legacy base64) ----
    if proto == "ss":
        host = ""
        port = None
        userinfo = ""
        try:
            parsed = urllib.parse.urlsplit(uri)
            host = (parsed.hostname or "").lower()
            port = parsed.port
            userinfo = parsed.username or ""
            if parsed.password:
                userinfo = f"{userinfo}:{parsed.password}"
        except Exception:
            host = ""
            port = None
            userinfo = ""

        if not host or not port:
            # Legacy ss://base64(method:pass@host:port)#remark
            raw_body = uri[len("ss://"):].split("#", 1)[0].split("?", 1)[0]
            dec = safe_b64decode(raw_body)
            if not dec or "@" not in dec:
                return None
            cred, hp = dec.rsplit("@", 1)
            if ":" not in hp:
                return None
            host, port_s = hp.rsplit(":", 1)
            host = host.strip().lower().strip("[]")
            if not port_s.isdigit():
                return None
            port = int(port_s)
            userinfo = cred

        if is_private_or_bad_host(host) or not (1 <= int(port) <= 65535):
            return None

        # Check cipher isn't literally 'none' or 'plain'
        cred_dec = userinfo
        if ":" not in cred_dec:
            maybe = safe_b64decode(userinfo)
            if maybe:
                cred_dec = maybe
        method = cred_dec.split(":", 1)[0].strip().lower() if ":" in cred_dec else ""
        if method in ("none", "plain", "dummy"):
            return None

        key = f"ss|{host}|{port}|{userinfo}"
        return (uri, "ss", host, key)

    # ---- URL-based protocols: VLESS, TROJAN, HY2, TUIC ----
    try:
        parsed = urllib.parse.urlsplit(uri)
        host = (parsed.hostname or "").lower()
        port = parsed.port
        user = parsed.username or ""
    except Exception:
        return None

    if is_private_or_bad_host(host) or not port or not (1 <= port <= 65535) or not user:
        return None

    q_pairs = urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)
    q_map: Dict[str, str] = {}
    for k, v in q_pairs:
        q_map[k.lower()] = v

    security = q_map.get("security", "").strip().lower()
    encryption = q_map.get("encryption", "none").strip().lower()
    net_type = q_map.get("type", "tcp").strip().lower()
    path = q_map.get("path", "").strip()
    sni = q_map.get("sni", "").strip().lower()
    pbk = q_map.get("pbk", "").strip()

    # CRITICAL: Xray 26.2.6+ blocks unencrypted VLESS connections.
    # Require TLS or REALITY (or non-none VLESS encryption such as ML-KEM).
    if proto == "vless":
        if security not in ("tls", "reality"):
            if encryption in ("", "none"):
                return None
        if security == "reality" and not pbk:
            return None

    if proto == "trojan":
        if security == "none":
            return None

    # Normalize weak REALITY uTLS fingerprints to 'chrome' for Xray 26.9.8+
    normalized_uri = uri
    if security == "reality":
        fp = q_map.get("fp", "").strip().lower()
        if fp in WEAK_REALITY_FPS:
            new_pairs = [(k, v) for k, v in q_pairs if k.lower() != "fp"]
            new_pairs.append(("fp", "chrome"))
            new_query = urllib.parse.urlencode(new_pairs, safe=":/@!$&'()*+,;=-._~")
            normalized_uri = urllib.parse.urlunsplit(
                (parsed.scheme, parsed.netloc, parsed.path, new_query, parsed.fragment)
            )

    key = f"{proto}|{host}|{port}|{user}|{security}|{net_type}|{path}|{sni}|{pbk}"
    return (normalized_uri, proto, host, key)


def fetch_url(url: str, timeout: int = 20) -> Tuple[str, str, bool, Optional[str]]:
    tg_url = is_telegram_source(url)
    target_url = tg_url if tg_url else url
    req = urllib.request.Request(
        target_url,
        headers={
            "User-Agent": USER_AGENT,
            "Accept": "text/html,text/plain,*/*",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = resp.read(16 * 1024 * 1024)  # 16 MiB safety cap
            return (url, data.decode("utf-8", errors="ignore"), bool(tg_url), None)
    except Exception as exc:
        return (url, "", bool(tg_url), str(exc))


def load_sources(path: Path) -> List[str]:
    if not path.exists():
        return []
    urls: List[str] = []
    for ln in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        s = ln.strip()
        if not s or s.startswith("#"):
            continue
        urls.append(s)
    return urls


def main() -> int:
    parser = argparse.ArgumentParser(description="Collect and prefilter proxy URIs for xray-knife.")
    parser.add_argument("--sources", default="sources.txt", help="Path to upstream sources file")
    parser.add_argument("--existing", default="sub.txt", help="Existing sub.txt to seed survivors")
    parser.add_argument("--output", default="/tmp/candidates.txt", help="Output candidate URI file")
    parser.add_argument("--max-candidates", type=int, default=900, help="Maximum candidates to send to xray-knife")
    parser.add_argument("--max-per-host", type=int, default=4, help="Maximum raw candidates per unique host")
    parser.add_argument("--timeout", type=int, default=20, help="Per-source HTTP timeout in seconds")
    parser.add_argument("--seed", type=int, default=None, help="Optional RNG seed for reproducibility")
    args = parser.parse_args()

    rng = random.Random(args.seed)
    seen_keys = set()
    host_counts: Dict[str, int] = defaultdict(int)

    survivors: List[Tuple[str, str, str]] = []      # Tier 0: existing sub.txt survivors
    tg_priority: List[Tuple[str, str, str]] = []    # Tier 1: Telegram channel configs (newest first)
    fresh_by_proto: Dict[str, List[Tuple[str, str, str]]] = defaultdict(list)  # Tier 2: bulk subs

    stats = {
        "sources_total": 0,
        "sources_ok": 0,
        "tg_sources_ok": 0,
        "tg_accepted": 0,
        "raw_uris": 0,
        "dropped_security_or_invalid": 0,
        "dropped_duplicate": 0,
        "dropped_host_cap": 0,
        "survivors_seeded": 0,
    }

    # 1. Seed existing sub.txt survivors first (priority re-check)
    existing_path = Path(args.existing)
    if existing_path.exists():
        existing_uris = extract_uris_from_text(existing_path.read_text(encoding="utf-8", errors="ignore"))
        for u in existing_uris:
            stats["raw_uris"] += 1
            parsed = parse_and_sanitize_uri(u)
            if not parsed:
                stats["dropped_security_or_invalid"] += 1
                continue
            norm_uri, proto, host, key = parsed
            if key in seen_keys:
                stats["dropped_duplicate"] += 1
                continue
            seen_keys.add(key)
            host_counts[host] += 1
            survivors.append((norm_uri, proto, host))
            stats["survivors_seeded"] += 1

    # 2. Fetch upstream sources concurrently (preserving sources.txt order for Telegram priority)
    source_urls = load_sources(Path(args.sources))
    stats["sources_total"] = len(source_urls)

    fetched_map: Dict[str, Tuple[str, bool]] = {}
    if source_urls:
        with concurrent.futures.ThreadPoolExecutor(max_workers=min(8, len(source_urls))) as pool:
            futs = [pool.submit(fetch_url, u, args.timeout) for u in source_urls]
            for fut in concurrent.futures.as_completed(futs):
                url, body, is_tg, err = fut.result()
                if err:
                    print(f"[warn] Source failed ({url}): {err}", file=sys.stderr)
                else:
                    stats["sources_ok"] += 1
                    if is_tg:
                        stats["tg_sources_ok"] += 1
                    fetched_map[url] = (body, is_tg)

    # Process Telegram channels first (in sources.txt order so Priority 0 channel comes first!)
    for url in source_urls:
        if url not in fetched_map:
            continue
        body, is_tg = fetched_map[url]
        if not is_tg:
            continue
        for u in extract_uris_from_text(body, is_tg=True):
            stats["raw_uris"] += 1
            parsed = parse_and_sanitize_uri(u)
            if not parsed:
                stats["dropped_security_or_invalid"] += 1
                continue
            norm_uri, proto, host, key = parsed
            if key in seen_keys:
                stats["dropped_duplicate"] += 1
                continue
            if host_counts[host] >= args.max_per_host:
                stats["dropped_host_cap"] += 1
                continue
            seen_keys.add(key)
            host_counts[host] += 1
            tg_priority.append((norm_uri, proto, host))
            stats["tg_accepted"] += 1

    # Process bulk GitHub / Worker subscription feeds
    for url in source_urls:
        if url not in fetched_map:
            continue
        body, is_tg = fetched_map[url]
        if is_tg:
            continue
        for u in extract_uris_from_text(body, is_tg=False):
            stats["raw_uris"] += 1
            parsed = parse_and_sanitize_uri(u)
            if not parsed:
                stats["dropped_security_or_invalid"] += 1
                continue
            norm_uri, proto, host, key = parsed
            if key in seen_keys:
                stats["dropped_duplicate"] += 1
                continue
            if host_counts[host] >= args.max_per_host:
                stats["dropped_host_cap"] += 1
                continue
            seen_keys.add(key)
            host_counts[host] += 1
            fresh_by_proto[proto].append((norm_uri, proto, host))

    # 3. Assemble candidate list: Tier 0 (survivors) -> Tier 1 (Telegram) -> Tier 2 (bulk round-robin)
    proto_order = ["vless", "trojan", "hy2", "tuic", "vmess", "ss"]
    for p in list(fresh_by_proto.keys()):
        if p not in proto_order:
            proto_order.append(p)
        rng.shuffle(fresh_by_proto[p])

    selected: List[str] = [item[0] for item in survivors[: args.max_candidates]]
    for item in tg_priority:
        if len(selected) >= args.max_candidates:
            break
        selected.append(item[0])

    # Cap Shadowsocks to 12% of candidate pool so xray-knife focuses on
    # DPI-resilient VLESS/Trojan/VMess/HY2/TUIC protocols for Iranian SIMs
    max_ss_candidates = max(15, int(args.max_candidates * 0.12))
    ss_selected = sum(1 for item in survivors[: args.max_candidates] if item[1] == "ss")
    ss_selected += sum(1 for item in tg_priority if item[1] == "ss")

    proto_indices = {p: 0 for p in proto_order}
    while len(selected) < args.max_candidates:
        progressed = False
        for p in proto_order:
            if len(selected) >= args.max_candidates:
                break
            if p == "ss" and ss_selected >= max_ss_candidates:
                continue
            bucket = fresh_by_proto.get(p, [])
            idx = proto_indices[p]
            burst = 3 if p == "vless" else (2 if p in ("trojan", "vmess") else 1)
            for _ in range(burst):
                if p == "ss" and ss_selected >= max_ss_candidates:
                    break
                if idx < len(bucket) and len(selected) < args.max_candidates:
                    selected.append(bucket[idx][0])
                    idx += 1
                    if p == "ss":
                        ss_selected += 1
                    progressed = True
            proto_indices[p] = idx
        if not progressed:
            break

    out_path = Path(args.output)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text("\n".join(selected) + ("\n" if selected else ""), encoding="utf-8")

    print(
        f"[collect] sources={stats['sources_ok']}/{stats['sources_total']} "
        f"(tg_ok={stats['tg_sources_ok']} tg_accepted={stats['tg_accepted']}) "
        f"raw={stats['raw_uris']} survivors={stats['survivors_seeded']} "
        f"dropped_unsafe={stats['dropped_security_or_invalid']} "
        f"dropped_dup={stats['dropped_duplicate']} "
        f"selected={len(selected)} -> {out_path}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
