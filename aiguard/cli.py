"""AIGuard command line.

    aiguard check-path PATH [--op read|write] [--cwd DIR]
    aiguard check-cmd "COMMAND" [--shell bash|powershell] [--cwd DIR]
    aiguard check-tool < event.json          ({"tool_name": ..., "tool_input": {...}})
    aiguard scan FILE                        (prompt-injection / hidden text)
    aiguard verify-log
    aiguard init                             (write default ~/.aiguard/policy.yaml)
    aiguard hook-config                      (print Claude Code hook settings)

Exit code: 0 = ALLOW, 1 = ASK, 2 = DENY (scan: 0 clean, 1 findings).
"""

from __future__ import annotations

import argparse
import json
import os
import sys


def _ctx(cwd: str | None):
    from aiguard.firewall.policy import Context, is_interactive

    return Context(cwd=os.path.abspath(cwd or os.getcwd()), home=os.path.expanduser("~"), interactive=is_interactive())


def _emit(verdict) -> int:
    print(json.dumps(verdict.to_dict(), ensure_ascii=False, indent=2))
    return int(verdict.decision)


def main(argv: list[str] | None = None) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    p = argparse.ArgumentParser(prog="aiguard", description="Runtime firewall for AI coding agents")
    sub = p.add_subparsers(dest="cmd", required=True)
    sp = sub.add_parser("check-path")
    sp.add_argument("path")
    sp.add_argument("--op", choices=["read", "write"], default="read")
    sp.add_argument("--cwd")
    sc = sub.add_parser("check-cmd")
    sc.add_argument("command")
    sc.add_argument("--shell", choices=["bash", "powershell"], default="bash")
    sc.add_argument("--cwd")
    st = sub.add_parser("check-tool")
    st.add_argument("--cwd")
    ss = sub.add_parser("scan")
    ss.add_argument("file", help="file or directory to scan")
    ss.add_argument("--json", action="store_true", dest="as_json", help="output machine-readable JSON")
    sub.add_parser("verify-log")
    sub.add_parser("init")
    sh = sub.add_parser("hook-config")
    sh.add_argument("--python", default=sys.executable)
    sh.add_argument("--target", choices=["claude", "antigravity", "codex"], default="claude")
    args = p.parse_args(argv)

    from aiguard.firewall.policy import aiguard_home, load_policy

    if args.cmd == "check-path":
        from aiguard.firewall.path_guard import check_path

        return _emit(check_path(args.path, args.op, _ctx(args.cwd), load_policy()))
    if args.cmd == "check-cmd":
        from aiguard.firewall.cmd_guard import analyze_command, analyze_powershell

        fn = analyze_powershell if args.shell == "powershell" else analyze_command
        return _emit(fn(args.command, _ctx(args.cwd), load_policy()))
    if args.cmd == "check-tool":
        from aiguard.firewall.guard import evaluate_request

        event = json.loads(sys.stdin.read())
        return _emit(evaluate_request(event["tool_name"], event.get("tool_input") or {}, _ctx(args.cwd), load_policy()))
    if args.cmd == "scan":
        from aiguard.firewall.content_check import scan_file
        from aiguard.firewall.messages import _RULE_ZH

        skip_dirs = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build", ".pytest_cache"}
        scan_exts = {
            ".md", ".markdown", ".yaml", ".yml", ".json", ".toml", ".txt", ".rules",
            ".cursorrules", ".sh", ".ps1", ".bat", ".cmd", ".py", ".js", ".ts", ".jsx", ".tsx",
        }
        target = args.file
        files: list[str] = []
        if os.path.isdir(target):
            for root, dirs, names in os.walk(target):
                dirs[:] = [d for d in dirs if d not in skip_dirs and not d.endswith(".egg-info")]
                for name in sorted(names):
                    ext = os.path.splitext(name)[1].lower()
                    if ext in scan_exts or name.startswith(".") and ext == "":
                        files.append(os.path.join(root, name))
        else:
            files.append(target)

        results: list[dict] = []
        for path in files:
            try:
                hits = scan_file(path)
            except OSError:
                continue
            for h in hits:
                base_id = h.rule_id[:-7] if h.rule_id.endswith("-HIDDEN") else h.rule_id
                results.append({
                    "file": path,
                    "rule_id": h.rule_id,
                    "description": _RULE_ZH.get(base_id, "偵測到疑似惡意注入內容"),
                    "excerpt": h.excerpt,
                })

        if args.as_json:
            print(json.dumps({"scanned_files": len(files), "findings": results}, ensure_ascii=False, indent=2))
        elif not results:
            print(f"✅ 掃描完成（共 {len(files)} 個檔案）：未發現疑似惡意指令或隱藏字元。")
        else:
            print(f"⚠️ 掃描完成（共 {len(files)} 個檔案）：發現 {len(results)} 筆可疑內容：")
            for item in results:
                print(f"\n- 檔案：{item['file']}")
                print(f"  風險：[{item['rule_id']}] {item['description']}")
                print(f"  片段：{item['excerpt'][:120]}")
        return 1 if results else 0
    if args.cmd == "verify-log":
        from aiguard.firewall.audit import verify_log

        base = aiguard_home()
        res = verify_log(os.path.join(base, "audit.jsonl"), os.path.join(base, "anchors.jsonl"))
        print(json.dumps(res.__dict__, ensure_ascii=False, indent=2))
        return 0 if res.ok else 2
    if args.cmd == "init":
        import yaml

        from aiguard.firewall.policy import DEFAULT_POLICY

        base = aiguard_home()
        path = os.path.join(base, "policy.yaml")
        if os.path.exists(path):
            print(f"{path} already exists; not overwriting")
            return 1
        os.makedirs(base, exist_ok=True)
        with open(path, "w", encoding="utf-8") as fh:
            yaml.safe_dump(DEFAULT_POLICY, fh, allow_unicode=True, sort_keys=False)
        print(f"wrote {path}")
        return 0
    if args.cmd == "hook-config":
        if args.target == "antigravity":
            py = f'"{args.python}"' if " " in args.python else args.python

            def agy_hook(mode: str) -> dict:
                return {"matcher": "*", "hooks": [{
                    "type": "command",
                    "command": f"{py} -I -m aiguard.adapters.antigravity_hook {mode}",
                    "timeout": 10,
                }]}

            print(json.dumps({
                "aiguard": {
                    "SessionStart": [{
                        "type": "command",
                        "command": f"{py} -I -m aiguard.adapters.antigravity_hook session_start",
                        "timeout": 10,
                    }],
                    "PreToolUse": [agy_hook("pre")],
                    "PostToolUse": [agy_hook("post")],
                }
            }, indent=2))
            return 0

        if args.target == "codex":
            py = f'"{args.python}"' if " " in args.python else args.python

            def codex_hook(mode: str, matcher: str) -> dict:
                return {"matcher": matcher, "hooks": [{
                    "type": "command",
                    "command": f"{py} -I -m aiguard.adapters.codex_hook {mode}",
                    "timeout": 10,
                }]}

            print(json.dumps({
                "hooks": {
                    "SessionStart": [codex_hook("session_start", "")],
                    "PreToolUse": [codex_hook("pre", "*")],
                    "PostToolUse": [codex_hook("post", "*")],
                }
            }, indent=2))
            return 0

        def hook(mode: str) -> dict:
            return {"matcher": "*", "hooks": [{
                "type": "command", "command": args.python,
                "args": ["-I", "-m", "aiguard.adapters.claude_code_hook", mode],
                "timeout": 10, "onFailure": "block"}]}

        print(json.dumps({
            "hooks": {
                "SessionStart": [{
                    "matcher": "",
                    "hooks": [{
                        "type": "command",
                        "command": args.python,
                        "args": ["-I", "-m", "aiguard.adapters.claude_code_hook", "session_start"],
                        "timeout": 10,
                    }],
                }],
                "PreToolUse": [hook("pre")],
                "PostToolUse": [hook("post")],
            }
        }, indent=2))
        return 0
    return 2


if __name__ == "__main__":
    sys.exit(main())
