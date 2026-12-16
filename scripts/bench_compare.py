#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""
Compare two RenkuOS VMM stress test bed JSON reports (or directories of JSON reports)
across Tier 1 micro-benchmarks, Tier 2/3 vmm-bench suites, and vmm-cli --stats-out telemetry.

Exits non-zero if any throughput metric drops by more than `--max-throughput-drop` (default 5%)
or any latency / lock-wait / VM-exit metric degrades by more than `--max-latency-rise` (default 10%).
"""

import argparse
import json
import signal
import sys
from pathlib import Path
from typing import Any, Dict, Tuple

signal.signal(signal.SIGPIPE, signal.SIG_DFL)

# Metrics where LOWER is better (latencies, errors, drops, lock waits, exit overhead)
LOWER_IS_BETTER_TOKENS = (
    "_us",
    "_ms",
    "_ns",
    "ns_per_op",
    "ns_per_call",
    "loss_pct",
    "errors",
    "drops",
    "backward_jumps",
    "spike_ratio",
    "exits_per_sec",
    "total_exits",
)

# Metrics where HIGHER is better (throughput, IOPS, ops/s, pps, scaling efficiency)
HIGHER_IS_BETTER_TOKENS = (
    "_mb_s",
    "_iops",
    "_ops_s",
    "_ops_per_sec",
    "_entries_per_sec",
    "_conns_per_sec",
    "_roundtrips_per_sec",
    "_faults_per_sec",
    "_calls_per_sec",
    "_pps",
    "scaling_efficiency",
    ".value",
)


def classify_metric(key: str) -> str:
    # Classify using the leaf field name (and optional parent for latency structs)
    # so file prefixes like `guest_net_user` do not false-match `_us`.
    parts = key.lower().split(".")
    leaf = parts[-1]
    if leaf == "value":
        return "higher"
    if leaf == "count":
        return "info"
    for tok in LOWER_IS_BETTER_TOKENS:
        if tok in leaf:
            return "lower"
    for tok in HIGHER_IS_BETTER_TOKENS:
        if tok in leaf:
            return "higher"
    return "info"


def flatten_numbers(obj: Any, prefix: str = "") -> Dict[str, float]:
    out: Dict[str, float] = {}
    if isinstance(obj, dict):
        for k, v in obj.items():
            full = f"{prefix}.{k}" if prefix else k
            out.update(flatten_numbers(v, full))
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            out.update(flatten_numbers(item, f"{prefix}[{idx}]"))
    elif isinstance(obj, (int, float)) and not isinstance(obj, bool):
        out[prefix] = float(obj)
    return out


def load_path(path: Path) -> Dict[str, float]:
    if path.is_file():
        data = json.loads(path.read_text())
        return flatten_numbers(data)
    if path.is_dir():
        merged: Dict[str, float] = {}
        for jf in sorted(path.glob("*.json")):
            try:
                data = json.loads(jf.read_text())
            except Exception as e:
                print(f"WARN: skipping malformed JSON {jf}: {e}", file=sys.stderr)
                continue
            merged.update(flatten_numbers(data, jf.stem))
        return merged
    raise FileNotFoundError(f"Path not found: {path}")


def compare(
    base: Dict[str, float],
    cand: Dict[str, float],
    max_tp_drop: float,
    max_lat_rise: float,
) -> Tuple[int, int]:
    shared = sorted(set(base.keys()) & set(cand.keys()))
    if not shared:
        print("No overlapping numeric metrics found between baseline and candidate.")
        return (0, 0)

    print(
        f"{'METRIC':<56} {'BASE':>12} {'CAND':>12} {'DELTA%':>9}  STATUS"
    )
    print("-" * 102)

    regressions = 0
    improvements = 0

    for k in shared:
        kind = classify_metric(k)
        if kind == "info":
            continue
        b = base[k]
        c = cand[k]
        if abs(b) < 1e-9 and abs(c) < 1e-9:
            continue
        if abs(b) < 1e-9:
            delta_pct = 100.0 if c > 0 else -100.0
        else:
            delta_pct = ((c - b) / abs(b)) * 100.0

        status = "OK"
        if kind == "higher":
            if delta_pct < -max_tp_drop:
                status = "REGRESSION"
                regressions += 1
            elif delta_pct > max_tp_drop:
                status = "IMPROVED"
                improvements += 1
        elif kind == "lower":
            if delta_pct > max_lat_rise:
                status = "REGRESSION"
                regressions += 1
            elif delta_pct < -max_lat_rise:
                status = "IMPROVED"
                improvements += 1

        print(f"{k:<56} {b:>12.2f} {c:>12.2f} {delta_pct:>+8.2f}%  {status}")

    print("-" * 102)
    print(f"Summary: {improvements} improved, {regressions} regressions")
    return (improvements, regressions)


def main() -> int:
    parser = argparse.ArgumentParser(description="Compare RenkuOS VMM benchmark reports.")
    parser.add_argument("baseline", type=Path, help="Baseline JSON file or directory")
    parser.add_argument("candidate", type=Path, help="Candidate JSON file or directory")
    parser.add_argument(
        "--max-throughput-drop",
        type=float,
        default=5.0,
        help="Max allowed throughput drop percentage before failing (default: 5.0)",
    )
    parser.add_argument(
        "--max-latency-rise",
        type=float,
        default=10.0,
        help="Max allowed latency/exit increase percentage before failing (default: 10.0)",
    )
    args = parser.parse_args()

    base = load_path(args.baseline)
    cand = load_path(args.candidate)
    _, regressions = compare(base, cand, args.max_throughput_drop, args.max_latency_rise)
    return 1 if regressions > 0 else 0


if __name__ == "__main__":
    sys.exit(main())
