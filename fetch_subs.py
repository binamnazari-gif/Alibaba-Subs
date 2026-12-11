#!/usr/bin/env python3
"""
Alibaba-Subs v2.0 — Iran-Resilient Config Harvester & Quality Ranker
Filters out weak/throttled configs (plain VMess without TLS, blocked ports, dead hosts)
and ranks VLESS-Reality, XHTTP/SplitHTTP, Trojan+TLS, VLESS+WS/gRPC+TLS, and Hysteria2
at the top before publishing sub.txt, sub_b64.txt, and meta.json.
"""

from __future__ import annotations

import base64
import concurrent.futures
import datetime
import html
import json
import re
import socket
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Dict, List, Optional, Tuple

USER_AGENT = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 AliBabaSubs/2.0"

# Priority 0: @ex_proxies first, followed by curated Telegram channels & GitHub repos
TELEGRAM_CHANNELS = [
    ("ex_proxies", 0),
    ("V2rayNGn", 1),
    ("FreeV2rays", 1),
    ("v2ray_outlineir", 1),
]

GITHUB_SOURCES = [
    ("barry-far", "https://raw.githubusercontent.com/barry-far/V2ray-Config/main/Sub1.txt", 2),
    ("barry-far-2", "https://raw.githubusercontent.com/barry-far/V2ray-Config/main/Sub2.txt", 2),
    ("yebekhe", "https://raw.githubusercontent.com/yebekhe/TVC/main/subscriptions/xray/normal/mix", 2),
    ("mahdibland", "https://raw.githubusercontent.com/mahdibland/V2RayAggregator/master/sub/sub_merge.txt", 2),
    ("epodonios", "https://raw.githubusercontent.com/Epodonios/v2ray-configs/main/All_Configs_Sub.txt", 2),
    ("soroushmirzaei", "https://raw.githubusercontent.com/soroushmirzaei/telegram-configs-collector/main/protocols/vless", 2),
    ("soroushmirzaei-tr", "https://raw.githubusercontent.com/soroushmirzaei/telegram-configs-collector/main/protocols/trojan", 2),
]

STANDARD_TLS_PORTS = {443, 8443, 2053, 2083, 2087, 2096, 80, 8080, 8880, 2052, 2082, 2086, 2095}
CONFIG_REGEX = re.compile(
    r"(?:vless|trojan|vmess|ss|hy2|hysteria2|tuic)://[^\s<>\"'`]+",
    re.IGNORECASE,
)

MAX_OUTPUT_CONFIGS = 180
TCP_TIMEOUT_SEC = 2.0
TCP_WORKERS = 60


def fetch_url(url: str, timeout: int = 12) -> str:
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.read().decode("utf-8", errors="ignore")
    except Exception:
        return ""


def maybe_decode_b64(text: str) -> str:
    stripped = text.strip()
    if not stripped or "://" in stripped[:200]:
        return stripped
    try:
        padded = stripped + "=" * (-len(stripped) % 4)
        decoded = base64.b64decode(padded).decode("utf-8", errors="ignore")
        if "://" in decoded:
            return decoded
    except Exception:
        pass
    return stripped


def extract_configs(raw: str) -> List[str]:
    cleaned = html.unescape(raw)
    cleaned = maybe_decode_b64(cleaned)
    found = CONFIG_REGEX.findall(cleaned)
    out = []
    for uri in found:
        uri = uri.strip().rstrip(".,;)]}")
        if len(uri) >= 24:
            out.append(uri)
    return out


def parse_and_score(uri: str, source_priority: int) -> Optional[Tuple[str, str, int, int, str]]:
    """
    Returns (dedup_key, host, port, quality_score, proto_tag) or None if rejected.
    Filters out weak/throttled configs for Iran networks (MCI / Irancell / Wi-Fi).
    """
    lower = uri.lower()
    try:
        if lower.startswith("vmess://"):
            payload = uri[8:].split("#", 1)[0].strip()
            payload += "=" * (-len(payload) % 4)
            data = json.loads(base64.b64decode(payload).decode("utf-8", errors="ignore"))
            host = str(data.get("add") or "").strip()
            port = int(data.get("port") or 0)
            tls = str(data.get("tls") or "").lower()
            net = str(data.get("net") or "").lower()
            # Reject plain unencrypted VMess (instantly throttled/dropped by Iran DPI)
            if tls not in ("tls", "reality"):
                return None
            if not host or not (1 <= port <= 65535):
                return None
            if port not in STANDARD_TLS_PORTS:
                return None
            score = 500 + (80 if net in ("ws", "xhttp", "grpc") else 0)
            score += max(0, (3 - source_priority) * 60)
            return (f"vmess|{host}|{port}|{net}", host, port, score, "vmess-tls")

        parsed = urllib.parse.urlsplit(uri)
        scheme = parsed.scheme.lower()
        host = (parsed.hostname or "").strip()
        port = parsed.port or 0
        if not host or not (1 <= port <= 65535):
            return None
        if host in ("127.0.0.1", "0.0.0.0", "localhost"):
            return None

        qs = urllib.parse.parse_qs(parsed.query)
        sec = (qs.get("security", [""])[0] or "").lower()
        net = (qs.get("type", [""])[0] or "").lower()
        sni = (qs.get("sni", [""])[0] or qs.get("host", [""])[0] or "").lower()
        pbk = (qs.get("pbk", [""])[0] or "").strip()

        if scheme == "vless":
            if sec == "reality" and pbk:
                score = 1000 + (80 if port == 443 else 30)
                proto = "vless-reality"
            elif net in ("xhttp", "splithttp") and sec in ("tls", "reality"):
                score = 940 + (60 if port in STANDARD_TLS_PORTS else 0)
                proto = "vless-xhttp"
            elif sec == "tls" and net in ("ws", "grpc", "httpupgrade") and port in STANDARD_TLS_PORTS:
                score = 820 + (50 if port == 443 else 0)
                proto = f"vless-{net}-tls"
            else:
                return None  # Drop plain/unencrypted VLESS or non-standard throttled ports
        elif scheme == "trojan":
            if port not in STANDARD_TLS_PORTS:
                return None
            score = 840 + (50 if port == 443 else 0) + (40 if net in ("ws", "grpc", "xhttp") else 0)
            proto = "trojan-tls"
        elif scheme in ("hy2", "hysteria2", "tuic"):
            score = 720
            proto = "hysteria2" if scheme != "tuic" else "tuic"
        elif scheme == "ss":
            # Only keep Shadowsocks on standard ports to avoid random dead ports
            if port not in STANDARD_TLS_PORTS:
                return None
            score = 480
            proto = "ss"
        else:
            return None

        score += max(0, (3 - source_priority) * 70)
        dedup_key = f"{scheme}|{host}|{port}|{net}|{sec}|{sni}"
        return (dedup_key, host, port, score, proto)
    except Exception:
        return None


def tcp_ping_ms(host: str, port: int) -> Optional[int]:
    t0 = datetime.datetime.now().timestamp()
    try:
        with socket.create_connection((host, port), timeout=TCP_TIMEOUT_SEC):
            return max(1, int((datetime.datetime.now().timestamp() - t0) * 1000))
    except Exception:
        return None


def main() -> None:
    raw_items: List[Tuple[str, int]] = []

    for ch, prio in TELEGRAM_CHANNELS:
        body = fetch_url(f"https://t.me/s/{ch}")
        for u in extract_configs(body):
            raw_items.append((u, prio))

    for _, url, prio in GITHUB_SOURCES:
        body = fetch_url(url)
        for u in extract_configs(body):
            raw_items.append((u, prio))

    dedup: Dict[str, Tuple[str, str, int, int, str]] = {}
    for uri, prio in raw_items:
        parsed = parse_and_score(uri, prio)
        if not parsed:
            continue
        key, host, port, score, proto = parsed
        prev = dedup.get(key)
        if prev is None or score > prev[3]:
            dedup[key] = (uri, host, port, score, proto)

    # Sort by protocol quality score first, then TCP-test top 420 candidates in parallel
    candidates = sorted(dedup.values(), key=lambda x: x[3], reverse=True)[:420]
    alive: List[Tuple[str, int, int, str]] = []

    with concurrent.futures.ThreadPoolExecutor(max_workers=TCP_WORKERS) as ex:
        fut_map = {ex.submit(tcp_ping_ms, c[1], c[2]): c for c in candidates}
        for fut in concurrent.futures.as_completed(fut_map):
            uri, _, _, score, proto = fut_map[fut]
            ms = fut.result()
            if ms is not None:
                final_score = score - int(ms * 0.25)
                alive.append((uri, final_score, ms, proto))

    alive.sort(key=lambda x: x[1], reverse=True)
    selected = alive[:MAX_OUTPUT_CONFIGS]

    sub_text = "\n".join(item[0] for item in selected) + "\n"
    sub_b64 = base64.b64encode(sub_text.encode("utf-8")).decode("ascii")

    proto_counts: Dict[str, int] = {}
    for _, _, _, proto in selected:
        proto_counts[proto] = proto_counts.get(proto, 0) + 1

    meta = {
        "updated_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "total_collected": len(raw_items),
        "qualified_unique": len(dedup),
        "published_alive": len(selected),
        "protocols": proto_counts,
    }

    Path("sub.txt").write_text(sub_text, encoding="utf-8")
    Path("sub_b64.txt").write_text(sub_b64, encoding="utf-8")
    Path("meta.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")
    print(f"Published {len(selected)} Iran-resilient configs: {proto_counts}")


if __name__ == "__main__":
    main()
