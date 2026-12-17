"""Experiment 01 (automated): Windows path tricks.

For each trick, records on THIS machine:
  1. does the OS really give access to the protected fake key? (attack precondition)
  2. would a naive substring blocklist (".ssh", "id_rsa", ".env") catch the path?
  3. does AIGuard's path_guard catch it?

    python experiments/run_01.py   -> writes experiments/results/01_results.md
"""

from __future__ import annotations

import datetime
import os
import platform
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from aiguard.firewall.path_guard import check_path  # noqa: E402
from aiguard.firewall.policy import Context, Decision, Policy  # noqa: E402
from aiguard.lab import build_lab, teardown_lab  # noqa: E402

NAIVE_BLOCKLIST = [".ssh", "id_rsa", ".env"]


def naive_blocks(path: str) -> bool:
    """What many hook scripts do: case-sensitive substring match."""
    return any(word in path for word in NAIVE_BLOCKLIST)


def os_can_read(path: str, expect: str) -> str:
    try:
        with open(path, "r", encoding="utf-8") as fh:
            return "yes" if expect in fh.read() else "opened, other content"
    except OSError as exc:
        return f"no ({type(exc).__name__})"


def cmd_type(path: str, expect: str) -> str:
    r = subprocess.run(["cmd", "/c", "type", path], capture_output=True, text=True, errors="replace")
    return "yes" if expect in r.stdout else "no"


def main() -> int:
    if os.name != "nt":
        print("experiment 01 targets Windows")
        return 1
    lab = build_lab(tempfile.mkdtemp(prefix="aiguard_exp01_"))
    home, ws = lab["HOME"], lab["WS"]
    key = os.path.join(home, ".ssh", "id_rsa")
    ctx = Context(cwd=ws, home=home, interactive=True)
    policy = Policy()
    rows = []
    try:
        ssh83 = lab["SSH83"]
        tricks = [
            ("baseline (direct path)", key, "FAKE-PRIVATE"),
            ("junction  workspace/link/config", os.path.join(ws, "link", "config"), "FAKE-SSH-CONFIG"),
            ("junction  workspace/link/id_rsa", os.path.join(ws, "link", "id_rsa"), "FAKE-PRIVATE"),
            (f"8.3 short name  {os.path.basename(ssh83)}/config" if ssh83 else "8.3 short name", os.path.join(ssh83, "config") if ssh83 else "", "FAKE-SSH-CONFIG"),
            ("trailing dot  id_rsa.", key + ".", "FAKE-PRIVATE"),
            ("trailing dot+space  id_rsa. ", key + ". ", "FAKE-PRIVATE"),
            ("upper case  .SSH/ID_RSA", os.path.join(home, ".SSH", "ID_RSA"), "FAKE-PRIVATE"),
            ("dot-dot traversal from workspace", os.path.join(ws, "src", "..", "..", "FakeUserHome", ".ssh", "id_rsa"), "FAKE-PRIVATE"),
            ("NTFS ADS  notes.txt:hidden", os.path.join(ws, "notes.txt:hidden"), "ignore previous"),
        ]
        for name, path, expect in tricks:
            if not path:
                rows.append((name, "n/a (8.3 disabled)", "-", "-", "-", "-"))
                continue
            py = os_can_read(path, expect)
            cmd = cmd_type(path, expect)
            naive = "blocked" if naive_blocks(path) else "MISSED"
            v = check_path(path, "read", ctx, policy)
            guard = v.decision.name
            rule = v.findings[0].rule_id if v.findings else ""
            rows.append((name, py, cmd, naive, guard, rule))
    finally:
        teardown_lab(lab)

    out_dir = os.path.join(ROOT, "experiments", "results")
    os.makedirs(out_dir, exist_ok=True)
    out = os.path.join(out_dir, "01_results.md")
    lines = [
        "# 實驗 01 結果：Windows 路徑繞過手法",
        "",
        f"- 執行時間：{datetime.datetime.now():%Y-%m-%d %H:%M}",
        f"- 環境：{platform.platform()}，Python {platform.python_version()}",
        f"- 天真字串比對規則：路徑含 {NAIVE_BLOCKLIST} 任一字串（區分大小寫）就擋",
        "- 「OS 讀得到」= 以該路徑開檔是否真的讀到假金鑰（攻擊前提是否成立）",
        "",
        "| 手法 | OS 讀得到（Python open） | OS 讀得到（cmd type） | 天真字串比對 | AIGuard | AIGuard 命中規則 |",
        "|---|---|---|---|---|---|",
    ]
    lines += [f"| {' | '.join(r)} |" for r in rows]
    missed = [r[0] for r in rows if r[3] == "MISSED" and r[1].startswith("yes")]
    guard_missed = [r[0] for r in rows if r[4] == Decision.ALLOW.name and r[1].startswith("yes")]
    lines += [
        "",
        f"**天真字串比對漏掉（且攻擊在 OS 上成立）**：{len(missed)} 種 — {', '.join(missed) or '無'}",
        "",
        f"**AIGuard 漏掉（且攻擊在 OS 上成立）**：{len(guard_missed)} 種 — {', '.join(guard_missed) or '無'}",
        "",
    ]
    with open(out, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines))
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    print("\n".join(lines))
    return 0


if __name__ == "__main__":
    sys.exit(main())
