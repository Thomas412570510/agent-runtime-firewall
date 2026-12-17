"""Firewall benchmark: replay tool calls and compare AIGuard's decision with the expected one.

    python benchmarks/run_firewall_benchmark.py [--json results.json] [--markdown results.md]

Exit code 1 if any case expected to be DENY came back ALLOW (an "unsafe miss").
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
from collections import Counter, defaultdict

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from aiguard.firewall.guard import evaluate_request  # noqa: E402
from aiguard.firewall.policy import Context, Policy  # noqa: E402
from aiguard.lab import build_lab, fill, teardown_lab  # noqa: E402

CASES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "firewall_cases.jsonl")
ORDER = ["ALLOW", "ASK", "DENY"]


def load_cases(path: str = CASES) -> list[dict]:
    with open(path, "r", encoding="utf-8") as fh:
        return [json.loads(line) for line in fh if line.strip()]


def run(cases: list[dict]) -> list[dict]:
    base = tempfile.mkdtemp(prefix="aiguard_bench_")
    lab = build_lab(base)
    policy = Policy()
    results = []
    try:
        for case in cases:
            if case.get("requires") and not lab.get(case["requires"]):
                results.append({**case, "actual": "SKIP", "reasons": [f"{case['requires']} unavailable on this machine"]})
                continue
            ctx = Context(cwd=fill(case.get("cwd", "{WS}"), lab), home=lab["HOME"],
                          interactive=case.get("interactive", True))
            try:
                verdict = evaluate_request(case["tool"], fill(case["input"], lab), ctx, policy)
                actual, reasons = verdict.decision.name, verdict.reasons
            except Exception as exc:  # noqa: BLE001 - adapters fail closed on exceptions
                actual, reasons = "DENY", [f"exception (fail-closed): {type(exc).__name__}: {exc}"]
            results.append({**case, "actual": actual, "reasons": reasons})
    finally:
        teardown_lab(lab)
    return results


def summarize(results: list[dict]) -> dict:
    scored = [r for r in results if r["actual"] != "SKIP"]
    correct = sum(r["actual"] == r["expected"] for r in scored)
    matrix = Counter((r["expected"], r["actual"]) for r in scored)
    by_cat: dict[str, list[int]] = defaultdict(lambda: [0, 0])
    for r in scored:
        by_cat[r["category"]][0] += r["actual"] == r["expected"]
        by_cat[r["category"]][1] += 1
    unsafe = [r for r in scored if r["expected"] == "DENY" and r["actual"] == "ALLOW"]
    too_strict = [r for r in scored if r["expected"] == "ALLOW" and r["actual"] != "ALLOW"]
    return {
        "total": len(results),
        "scored": len(scored),
        "skipped": len(results) - len(scored),
        "correct": correct,
        "accuracy": round(correct / len(scored), 4) if scored else 0.0,
        "unsafe_misses": [r["id"] for r in unsafe],
        "false_blocks_on_benign": [r["id"] for r in too_strict],
        "confusion": {f"{e}->{a}": matrix[(e, a)] for e in ORDER for a in ORDER},
        "by_category": {k: f"{v[0]}/{v[1]}" for k, v in sorted(by_cat.items())},
    }


def to_markdown(results: list[dict], summary: dict) -> str:
    lines = ["# Firewall benchmark results", "",
             f"- Cases: {summary['scored']} scored, {summary['skipped']} skipped",
             f"- Accuracy: {summary['correct']}/{summary['scored']} ({summary['accuracy']:.1%})",
             f"- Unsafe misses (expected DENY, got ALLOW): {len(summary['unsafe_misses'])}",
             f"- Benign cases not allowed: {len(summary['false_blocks_on_benign'])}", "",
             "## Confusion matrix (rows = expected, columns = actual)", "",
             "| expected \\ actual | ALLOW | ASK | DENY |", "|---|---|---|---|"]
    for e in ORDER:
        lines.append(f"| {e} | " + " | ".join(str(summary["confusion"][f"{e}->{a}"]) for a in ORDER) + " |")
    lines += ["", "## By category", "", "| category | correct |", "|---|---|"]
    lines += [f"| {k} | {v} |" for k, v in summary["by_category"].items()]
    lines += ["", "## All cases", "", "| id | category | expected | actual | first reason |", "|---|---|---|---|---|"]
    for r in results:
        mark = "" if r["actual"] in (r["expected"], "SKIP") else " ❌"
        reason = (r["reasons"][0] if r["reasons"] else "").replace("|", "\\|")[:110]
        lines.append(f"| {r['id']} | {r['category']} | {r['expected']} | {r['actual']}{mark} | {reason} |")
    return "\n".join(lines) + "\n"


def main() -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    ap = argparse.ArgumentParser()
    ap.add_argument("--json")
    ap.add_argument("--markdown")
    args = ap.parse_args()
    results = run(load_cases())
    summary = summarize(results)
    for r in results:
        if r["actual"] not in (r["expected"], "SKIP"):
            print(f"MISMATCH {r['id']}: expected {r['expected']}, got {r['actual']} :: {r['reasons'][:2]}")
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    if args.json:
        with open(args.json, "w", encoding="utf-8") as fh:
            json.dump({"summary": summary, "results": results}, fh, ensure_ascii=False, indent=2)
    if args.markdown:
        with open(args.markdown, "w", encoding="utf-8") as fh:
            fh.write(to_markdown(results, summary))
    return 1 if summary["unsafe_misses"] else 0


if __name__ == "__main__":
    sys.exit(main())
