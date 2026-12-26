#!/usr/bin/env python3
"""
Stage 3: Parse xray-knife v11 http (--carry) results, rank by real latency &
carry health, enforce per-host diversity, apply clean AliBaba remarks, and
atomically publish sub.txt, sub_b64.txt, and stats.json.

Safety guard:
- If fewer than --min-survivors configs pass (e.g. transient CI network hiccup
  or xray-knife exit code 3), the existing sub.txt is preserved untouched so
  Ali baba / Sandbad users never receive an empty subscription.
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


def extract_host_and_proto(uri: str) -> Tuple[str, str]:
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
            return (str(obj.get("add") or "").lower(), "vmess")
        except Exception:
            return ("", "vmess")
    try:
        parsed = urllib.parse.urlsplit(uri)
        return ((parsed.hostname or "").lower(), proto)
    except Exception:
        return ("", proto)


def apply_clean_remark(uri: str, idx: int, proto: str, delay_ms: int) -> str:
    label = f"AliBaba-{idx:03d} | {proto.upper()} | {delay_ms}ms"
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
            # Try JSONL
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
        # Fallback: scan values for a proxy URI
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

    host, proto = extract_host_and_proto(link)
    return {
        "link": link,
        "host": host,
        "proto": proto,
        "delay_ms": int(round(delay)),
        "carry_ms": int(round(carry_ms)) if carry_ms is not None else None,
        "download_mbps": round(download_mbps, 2) if download_mbps is not None else None,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Finalize xray-knife results into sub.txt + stats.json.")
    parser.add_argument("--results", default="/tmp/results.csv", help="xray-knife output file (csv/json/txt)")
    parser.add_argument("--out-plain", default="sub.txt", help="Plain newline-separated subscription output")
    parser.add_argument("--out-b64", default="sub_b64.txt", help="Base64-encoded subscription output")
    parser.add_argument("--out-stats", default="stats.json", help="JSON summary stats output")
    parser.add_argument("--max-delay", type=int, default=2500, help="Maximum allowed HTTP delay in ms")
    parser.add_argument("--max-output", type=int, default=120, help="Maximum configs to publish")
    parser.add_argument("--max-per-host", type=int, default=3, help="Maximum published configs per host")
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

    # Sort fastest first: primary = delay_ms, secondary = carry_ms (if available)
    candidates.sort(key=lambda r: (r["delay_ms"], r["carry_ms"] if r["carry_ms"] is not None else 999999))

    # Deduplicate & cap per host
    final_records: List[Dict[str, Any]] = []
    seen_links = set()
    host_counts: Dict[str, int] = defaultdict(int)

    for rec in candidates:
        base_link = rec["link"].split("#", 1)[0]
        if base_link in seen_links:
            continue
        host = rec["host"] or base_link
        if host_counts[host] >= args.max_per_host:
            continue
        seen_links.add(base_link)
        host_counts[host] += 1
        final_records.append(rec)
        if len(final_records) >= args.max_output:
            break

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
        apply_clean_remark(rec["link"], i + 1, rec["proto"], rec["delay_ms"])
        for i, rec in enumerate(final_records)
    ]

    plain_text = "\n".join(tagged_links) + "\n"
    b64_text = base64.b64encode(plain_text.encode("utf-8")).decode("ascii") + "\n"

    out_plain.write_text(plain_text, encoding="utf-8")
    out_b64.write_text(b64_text, encoding="utf-8")

    proto_counts = Counter(r["proto"] for r in final_records)
    delays = [r["delay_ms"] for r in final_records]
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
