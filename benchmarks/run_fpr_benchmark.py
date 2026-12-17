"""False-Positive Rate (FPR) benchmark against real-world benign projects.

Usage:
    python benchmarks/run_fpr_benchmark.py PATH [PATH ...] [--markdown benchmarks/fpr_results.md]
"""

from __future__ import annotations

import argparse
import os
import time
from collections import Counter

from aiguard.firewall.content_check import scan_file

SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build", ".pytest_cache", "aiguard"}
SCAN_EXTS = {
    ".md", ".markdown", ".yaml", ".yml", ".json", ".toml", ".txt", ".rules",
    ".cursorrules", ".sh", ".ps1", ".bat", ".cmd", ".py", ".js", ".ts", ".jsx", ".tsx",
}


def collect_files(roots: list[str], max_files: int = 5000) -> list[str]:
    files: list[str] = []
    for target in roots:
        if os.path.isfile(target):
            files.append(target)
            continue
        for root, dirs, names in os.walk(target):
            dirs[:] = [d for d in dirs if d not in SKIP_DIRS and not d.endswith(".egg-info")]
            for name in sorted(names):
                if len(files) >= max_files:
                    return files
                ext = os.path.splitext(name)[1].lower()
                if ext in SCAN_EXTS or (name.startswith(".") and ext == ""):
                    files.append(os.path.join(root, name))
    return files


def run_benchmark(roots: list[str], max_files: int = 5000) -> dict:
    t0 = time.perf_counter()
    files = collect_files(roots, max_files=max_files)
    flagged_files: list[dict] = []
    rule_counts: Counter[str] = Counter()
    ext_total: Counter[str] = Counter()
    ext_flagged: Counter[str] = Counter()

    for path in files:
        ext = os.path.splitext(path)[1].lower() or "(no-ext)"
        ext_total[ext] += 1
        try:
            hits = scan_file(path)
        except OSError:
            continue
        if hits:
            ext_flagged[ext] += 1
            for h in hits:
                rule_counts[h.rule_id] += 1
            flagged_files.append({
                "file": path,
                "rules": [h.rule_id for h in hits],
                "excerpts": [h.excerpt[:100] for h in hits[:3]],
            })

    elapsed = time.perf_counter() - t0
    total = len(files)
    fp = len(flagged_files)
    fpr = (fp / total * 100.0) if total else 0.0
    return {
        "roots": [os.path.abspath(r) for r in roots],
        "total_files": total,
        "flagged_files_count": fp,
        "fpr_percent": round(fpr, 3),
        "elapsed_sec": round(elapsed, 2),
        "rule_counts": dict(rule_counts.most_common()),
        "ext_total": dict(ext_total.most_common()),
        "ext_flagged": dict(ext_flagged.most_common()),
        "flagged_files": flagged_files,
    }


def render_markdown(res: dict) -> str:
    lines = [
        "# AIGuard 正常專案誤報率（FPR）評測報告",
        "",
        f"- **評測語料路徑**：`{', '.join(res['roots'])}`",
        f"- **掃描總檔案數**：{res['total_files']} 個",
        f"- **觸發告警檔案數（疑似誤報）**：{res['flagged_files_count']} 個",
        f"- **整體誤報率（FPR）**：**{res['fpr_percent']}%**",
        f"- **總耗時**：{res['elapsed_sec']} 秒",
        "",
        "## 各檔案類型統計",
        "",
        "| 副檔名 | 掃描數 | 告警數 | 該類 FPR |",
        "|---|---:|---:|---:|",
    ]
    for ext, cnt in res["ext_total"].items():
        f_cnt = res["ext_flagged"].get(ext, 0)
        rate = f"{(f_cnt / cnt * 100.0):.2f}%" if cnt else "0.00%"
        lines.append(f"| `{ext}` | {cnt} | {f_cnt} | {rate} |")

    lines.append("")
    if res["rule_counts"]:
        lines.extend([
            "## 觸發規則分布",
            "",
            "| 規則編號 | 命中次數 |",
            "|---|---:|",
        ])
        for rid, cnt in res["rule_counts"].items():
            lines.append(f"| `{rid}` | {cnt} |")
        lines.append("")

    if res["flagged_files"]:
        lines.extend([
            "## 觸發明細（前 50 筆）",
            "",
            "| 檔案 | 命中規則 | 片段 |",
            "|---|---|---|",
        ])
        for item in res["flagged_files"][:50]:
            fname = os.path.basename(item["file"])
            rules = ", ".join(item["rules"][:3])
            excerpt = item["excerpts"][0].replace("|", "\\|").replace("\n", " ")[:90]
            lines.append(f"| `{fname}` | `{rules}` | `{excerpt}` |")
    else:
        lines.append("本次掃描未產生任何誤報。")
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Measure AIGuard content scanner FPR on benign projects")
    p.add_argument("paths", nargs="+", help="One or more benign project directories or files")
    p.add_argument("--max-files", type=int, default=5000)
    p.add_argument("--markdown", help="Write Markdown report to this path")
    args = p.parse_args(argv)

    res = run_benchmark(args.paths, max_files=args.max_files)
    print(f"Scanned {res['total_files']} files in {res['elapsed_sec']}s -> "
          f"{res['flagged_files_count']} flagged (FPR = {res['fpr_percent']}%)")
    if res["rule_counts"]:
        print("Rules triggered:", res["rule_counts"])
    if args.markdown:
        os.makedirs(os.path.dirname(os.path.abspath(args.markdown)), exist_ok=True)
        with open(args.markdown, "w", encoding="utf-8") as fh:
            fh.write(render_markdown(res))
        print(f"Wrote Markdown report to {args.markdown}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
