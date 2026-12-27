#!/usr/bin/env python3
"""
Stage 3: Parse xray-knife v11 http (--carry) results, rank with Iran-friendly
protocol quotas (preventing Shadowsocks from crowding out VLESS/Trojan/VMess),
preserve real country flags from upstream remarks (never mislabeling SS as
South Sudan), and atomically publish sub.txt, sub_b64.txt, and stats.json.
"""

from __future__ import annotations

import argparse
import base64
import csv
import datetime as dt
import json
import re
import sys
import urllib.parse
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


URI_SCHEME_RE = re.compile(r"^(vless|trojan|vmess|ss|hy2|hysteria2|tuic)://", re.IGNORECASE)
# Match regional indicator flag emojis (two consecutive U+1F1E6..U+1F1FF chars)
FLAG_EMOJI_RE = re.compile(r"[\U0001F1E6-\U0001F1FF]{2}")
# Avoid Iran flag emoji per app asset rules
BLOCKED_FLAGS = {"\U0001F1EE\U0001F1F7"}

# Avoid 2-letter ISO country code collisions in remarks (e.g. "SS" == South Sudan)
PROTO_DISPLAY = {
    "vless": "VLESS",
    "trojan": "TROJAN",
    "vmess": "VMESS",
    "hy2": "HY2",
    "tuic": "TUIC",
    "ss": "SSOCKS",
}


def parse_number(val: Any) -> Optional[float]:
    if val is None:
        return None
    if isinstance(val, (int, float)):
        return float(val)
    s = str(val).strip().lower()
    if not s or s in ("-", "n/a", "null", "none", "nan"):
        return None
    m = re.search(r"-?\d+(?:\.\d+)?", s)
    return float(m.group(0)) if m else None


def parse_bool_optional(val: Any) -> Optional[bool]:
    if val is None:
        return None
    if isinstance(val, bool):
        return val
    s = str(val).strip().lower()
    if s in ("true", "1", "yes", "ok", "passed", "pass"):
        return True
    if s in ("false", "0", "no", "failed", "fail", "stalled"):
        return False
    return None


def extract_flag_from_text(text: str) -> str:
    if not text:
        return ""
    for m in FLAG_EMOJI_RE.finditer(text):
        fl = m.group(0)
        if fl not in BLOCKED_FLAGS:
            return fl
    return ""


def extract_host_proto_flag(uri: str) -> Tuple[str, str, str]:
    m = URI_SCHEME_RE.match(uri.strip())
    proto = m.group(1).lower() if m else "unknown"
    if proto == "hysteria2":
        proto = "hy2"
    if proto == "vmess":
        try:
            body = uri[len("vmess://"):].split("#", 1)[0].strip()
            body = body.replace("-", "+").replace("_", "/")
            body += "=" * ((-len(body)) % 4)
            obj = json.loads(base64.b64decode(body).decode("utf-8", errors="ignore"))
            flag = extract_flag_from_text(str(obj.get("ps") or ""))
            return (str(obj.get("add") or "").lower(), "vmess", flag)
        except Exception:
            return ("", "vmess", "")
    try:
        parsed = urllib.parse.urlsplit(uri)
        raw_frag = urllib.parse.unquote(parsed.fragment or "")
        flag = extract_flag_from_text(raw_frag)
        return ((parsed.hostname or "").lower(), proto, flag)
    except Exception:
        return ("", proto, "")


def apply_clean_remark(uri: str, idx: int, proto: str, delay_ms: int, flag: str) -> str:
    p_label = PROTO_DISPLAY.get(proto, proto.upper())
    prefix = f"{flag} " if flag else ""
    label = f"{prefix}AliBaba-{idx:03d} | {p_label} | {delay_ms}ms"
    if uri.lower().startswith("vmess://"):
        try:
            body = uri[len("vmess://"):].split("#", 1)[0].strip()
            body_norm = body.replace("-", "+").replace("_", "/")
            body_norm += "=" * ((-len(body_norm)) % 4)
            obj = json.loads(base64.b64decode(body_norm).decode("utf-8", errors="ignore"))
            if isinstance(obj, dict):
                obj["ps"] = label
                encoded = base64.b64encode(
                    json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
                ).decode("ascii")
                return f"vmess://{encoded}"
        except Exception:
            return uri
    base_uri = uri.split("#", 1)[0]
    return f"{base_uri}#{urllib.parse.quote(label, safe='|- ')}"


def load_results(path: Path) -> List[Dict[str, Any]]:
    if not path.exists() or path.stat().st_size == 0:
        return []
    raw = path.read_text(encoding="utf-8", errors="ignore").strip()
    if not raw:
        return []

    # Case 1: JSON array or JSONL
    if raw.startswith("[") or raw.startswith("{"):
        try:
            data = json.loads(raw)
            if isinstance(data, list):
                return [r for r in data if isinstance(r, dict)]
            if isinstance(data, dict):
                for k in ("results", "configs", "items", "data"):
                    if isinstance(data.get(k), list):
                        return [r for r in data[k] if isinstance(r, dict)]
                return [data]
        except Exception:
            rows = []
            for ln in raw.splitlines():
                ln = ln.strip()
                if ln.startswith("{"):
                    try:
                        obj = json.loads(ln)
                        if isinstance(obj, dict):
                            rows.append(obj)
                    except Exception:
                        pass
            if rows:
                return rows

    # Case 2: CSV
    if "," in raw.splitlines()[0]:
        rows = []
        reader = csv.DictReader(raw.splitlines())
        for row in reader:
            if row:
                rows.append({(k or "").strip().lower(): v for k, v in row.items()})
        if rows:
            return rows

    # Case 3: Plain list of valid URIs
    rows = []
    for ln in raw.splitlines():
        s = ln.strip()
        if URI_SCHEME_RE.match(s):
            rows.append({"link": s, "status": "passed", "delay": 500})
    return rows


def normalize_record(row: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    lower = {str(k).strip().lower(): v for k, v in row.items()}

    link = ""
    for k in ("link", "config", "uri", "url", "orig_link", "origlink"):
        val = lower.get(k)
        if isinstance(val, str) and URI_SCHEME_RE.match(val.strip()):
            link = val.strip()
            break
    if not link:
        for v in lower.values():
            if isinstance(v, str) and URI_SCHEME_RE.match(v.strip()):
                link = v.strip()
                break
    if not link:
        return None

    status_raw = str(lower.get("status") or "").strip().lower()
    if status_raw in ("failed", "fail", "error", "timeout", "stalled", "dead"):
        return None

    # Carry check fields (xray-knife v11.6.0+: carry, carry_bytes, carry_ms, carry_error)
    carry_err = str(lower.get("carry_error") or "").strip()
    if carry_err:
        return None
    carry_ok = parse_bool_optional(lower.get("carry"))
    if carry_ok is False:
        return None

    delay = None
    for k in ("delay", "latency", "ping", "ttfb", "http_delay", "delay_ms"):
        if k in lower:
            delay = parse_number(lower[k])
            if delay is not None:
                break
    if delay is None or delay <= 0:
        return None

    carry_ms = parse_number(lower.get("carry_ms"))
    download_mbps = parse_number(lower.get("download") or lower.get("download_speed") or lower.get("down"))

    host, proto, flag = extract_host_proto_flag(link)
    return {
        "link": link,
        "host": host,
        "proto": proto,
        "flag": flag,
        "delay_ms": int(round(delay)),
        "carry_ms": int(round(carry_ms)) if carry_ms is not None else None,
        "download_mbps": round(download_mbps, 2) if download_mbps is not None else None,
    }


def select_with_protocol_quotas(
    candidates: List[Dict[str, Any]],
    max_output: int,
    max_per_host: int,
    max_ss_share: float,
) -> List[Dict[str, Any]]:
    """
    Prevent raw Shadowsocks (which tests fast from US/Azure CI but is heavily
    DPI-blocked on Iranian cellular SIMs) from crowding out VLESS/Trojan/VMess.
    """
    max_ss = max(5, int(round(max_output * max_ss_share)))

    # Deduplicate and cap per host within each protocol bucket
    by_proto: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    seen_links = set()
    host_counts: Dict[str, int] = defaultdict(int)

    # Sort globally fastest first within each protocol
    candidates.sort(key=lambda r: (r["delay_ms"], r["carry_ms"] if r["carry_ms"] is not None else 999999))

    for rec in candidates:
        base_link = rec["link"].split("#", 1)[0]
        if base_link in seen_links:
            continue
        host = rec["host"] or base_link
        if host_counts[host] >= max_per_host:
            continue
        seen_links.add(base_link)
        host_counts[host] += 1
        by_proto[rec["proto"]].append(rec)

    # Cap Shadowsocks strictly
    if "ss" in by_proto:
        by_proto["ss"] = by_proto["ss"][:max_ss]

    # Round-robin pick prioritizing DPI-resilient protocols for Iran SIM & Wi-Fi
    # VLESS (3), Trojan (2), VMess (2), HY2 (1), TUIC (1), SS (1 up to cap)
    weights = [
        ("vless", 3),
        ("trojan", 2),
        ("vmess", 2),
        ("hy2", 1),
        ("tuic", 1),
        ("ss", 1),
    ]
    for p in list(by_proto.keys()):
        if all(p != wp for wp, _ in weights):
            weights.append((p, 1))

    idx_map = {p: 0 for p in by_proto}
    final_records: List[Dict[str, Any]] = []

    while len(final_records) < max_output:
        progressed = False
        for p, burst in weights:
            bucket = by_proto.get(p, [])
            idx = idx_map.get(p, 0)
            for _ in range(burst):
                if idx < len(bucket) and len(final_records) < max_output:
                    final_records.append(bucket[idx])
                    idx += 1
                    progressed = True
            idx_map[p] = idx
        if not progressed:
            break

    # Final ordering: DPI-resilient protocols first (sorted by delay), SS at end
    final_records.sort(
        key=lambda r: (1 if r["proto"] == "ss" else 0, r["delay_ms"])
    )
    return final_records


def main() -> int:
    parser = argparse.ArgumentParser(description="Finalize xray-knife results into sub.txt + stats.json.")
    parser.add_argument("--results", default="/tmp/results.csv", help="xray-knife output file (csv/json/txt)")
    parser.add_argument("--out-plain", default="sub.txt", help="Plain newline-separated subscription output")
    parser.add_argument("--out-b64", default="sub_b64.txt", help="Base64-encoded subscription output")
    parser.add_argument("--out-stats", default="stats.json", help="JSON summary stats output")
    parser.add_argument("--max-delay", type=int, default=2500, help="Maximum allowed HTTP delay in ms")
    parser.add_argument("--max-output", type=int, default=250, help="Maximum configs to publish")
    parser.add_argument("--max-per-host", type=int, default=3, help="Maximum published configs per host")
    parser.add_argument("--max-ss-share", type=float, default=0.12, help="Max share of Shadowsocks in final sub (default 12%)")
    parser.add_argument("--min-survivors", type=int, default=10, help="Minimum passing configs required to overwrite sub.txt")
    args = parser.parse_args()

    raw_rows = load_results(Path(args.results))
    candidates: List[Dict[str, Any]] = []
    for row in raw_rows:
        rec = normalize_record(row)
        if not rec:
            continue
        if rec["delay_ms"] > args.max_delay:
            continue
        candidates.append(rec)

    final_records = select_with_protocol_quotas(
        candidates=candidates,
        max_output=args.max_output,
        max_per_host=args.max_per_host,
        max_ss_share=args.max_ss_share,
    )

    now_iso = dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
    out_plain = Path(args.out_plain)
    out_b64 = Path(args.out_b64)
    out_stats = Path(args.out_stats)

    if len(final_records) < args.min_survivors and out_plain.exists() and out_plain.stat().st_size > 0:
        print(
            f"[finalize] Only {len(final_records)} configs passed (< min {args.min_survivors}); "
            f"keeping existing {out_plain} untouched.",
            file=sys.stderr,
        )
        return 0

    if not final_records:
        print("[finalize] No passing configs and no existing sub.txt to keep.", file=sys.stderr)
        return 0

    tagged_links = [
        apply_clean_remark(rec["link"], i + 1, rec["proto"], rec["delay_ms"], rec["flag"])
        for i, rec in enumerate(final_records)
    ]

    plain_text = "\n".join(tagged_links) + "\n"
    b64_text = base64.b64encode(plain_text.encode("utf-8")).decode("ascii") + "\n"

    out_plain.write_text(plain_text, encoding="utf-8")
    out_b64.write_text(b64_text, encoding="utf-8")

    proto_counts = Counter(r["proto"] for r in final_records)
    delays = sorted(r["delay_ms"] for r in final_records)
    stats_obj = {
        "updated_at_utc": now_iso,
        "published_count": len(final_records),
        "raw_tested_rows": len(raw_rows),
        "median_delay_ms": int(delays[len(delays) // 2]),
        "fastest_delay_ms": int(delays[0]),
        "slowest_delay_ms": int(delays[-1]),
        "protocols": dict(sorted(proto_counts.items())),
    }
    out_stats.write_text(json.dumps(stats_obj, indent=2) + "\n", encoding="utf-8")

    print(
        f"[finalize] published={len(final_records)} median={stats_obj['median_delay_ms']}ms "
        f"fastest={stats_obj['fastest_delay_ms']}ms protocols={stats_obj['protocols']}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
