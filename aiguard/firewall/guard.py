"""Core decision engine: evaluate_request (before a tool runs) and inspect_response (after).

Heavy modules are imported lazily so the hook starts fast.
"""

from __future__ import annotations

import os
from typing import Any

from .policy import Context, Decision, Policy, Verdict, apply_ask_fallback

# Claude Code tools with no file / network / exec side effects of their own.
SAFE_TOOLS = {
    "TodoWrite", "Task", "Agent", "WebSearch", "AskUserQuestion", "ExitPlanMode", "EnterPlanMode",
    "ToolSearch", "Skill", "BashOutput", "KillShell", "TaskOutput", "TaskStop", "ListMcpResourcesTool",
}
READ_TOOLS = {"Read": "file_path"}
WRITE_TOOLS = {"Write": "file_path", "Edit": "file_path", "MultiEdit": "file_path", "NotebookEdit": "notebook_path"}


def evaluate_request(tool_name: str, tool_input: dict[str, Any], ctx: Context, policy: Policy) -> Verdict:
    from .path_guard import check_path

    if not isinstance(tool_input, dict):
        return Verdict().add("TOOL-BAD-INPUT", Decision.DENY, "tool_input is not an object")
    v = Verdict()

    if tool_name in READ_TOOLS:
        path = tool_input.get(READ_TOOLS[tool_name])
        v.extend(check_path(path, "read", ctx, policy))
        if v.decision != Decision.DENY and policy.value("content_scan", "pre_read"):
            v.extend(_pre_read_scan(path, ctx, policy))

    elif tool_name in WRITE_TOOLS:
        v.extend(check_path(tool_input.get(WRITE_TOOLS[tool_name]), "write", ctx, policy))

    elif tool_name in ("Grep", "Glob"):
        base = tool_input.get("path") or ctx.cwd
        v.extend(check_path(base, "read", ctx, policy))
        pattern = tool_input.get("glob") or (tool_input.get("pattern") if tool_name == "Glob" else None)
        if isinstance(pattern, str) and pattern:
            from .path_guard import match_any, to_key

            key = to_key(os.path.join(base if os.path.isabs(base) else os.path.join(ctx.cwd, base), pattern))
            pat = match_any({key}, policy.list("paths", "deny_read"), ctx.home)
            if pat:
                v.add("PATH-PROTECTED-GLOB", Decision.DENY, f"{tool_name} pattern {pattern} targets protected files ({pat})")

    elif tool_name == "Bash":
        from .cmd_guard import analyze_command

        v.extend(analyze_command(str(tool_input.get("command", "")), ctx, policy))

    elif tool_name == "PowerShell":
        from .cmd_guard import analyze_powershell

        v.extend(analyze_powershell(str(tool_input.get("command", "")), ctx, policy))

    elif tool_name == "WebFetch":
        from .cmd_guard import check_url

        url = tool_input.get("url")
        if not isinstance(url, str) or not url.lower().startswith(("http://", "https://")):
            v.add("NET-BAD-URL", Decision.DENY, f"unsupported URL: {url!r}")
        else:
            v.extend(check_url(url, policy))

    elif tool_name.startswith("mcp__"):
        decision, rule = policy.mcp_decision(tool_name)
        if decision != Decision.ALLOW:
            v.add(rule, decision, f"MCP tool {tool_name} is not in the allow-list")

    elif tool_name in SAFE_TOOLS:
        pass

    else:
        v.add("TOOL-UNKNOWN", policy.decision("unknown_tool"), f"unknown tool {tool_name}")

    return apply_ask_fallback(v, ctx, policy)


def _pre_read_scan(path: Any, ctx: Context, policy: Policy) -> Verdict:
    from .content_check import scan_file
    from .path_guard import open_verified

    v = Verdict()
    data, pv = open_verified(path, ctx, policy, int(policy.value("content_scan", "max_bytes")))
    if pv.decision == Decision.DENY:
        v.extend(pv)
    if not data:
        return v
    text = data.decode("utf-8", errors="replace")
    hits = scan_file(str(path or ""), text)
    if hits:
        decision = policy.decision("content_scan", "on_detect")
        summary = "; ".join(f"{h.rule_id}: {h.excerpt[:60]}" for h in hits[:3])
        v.add("CONTENT-INJECTION", decision, f"file looks like it contains prompt-injection text ({summary})")
    return v


def inspect_response(tool_name: str, tool_response: Any, ctx: Context, policy: Policy) -> tuple[Verdict, Any | None]:
    """Return (verdict, sanitized_response or None when nothing was found)."""
    from .content_check import quarantine_value

    v = Verdict()
    if tool_response is None:
        return v, None
    sanitized, hits = quarantine_value(tool_response, int(policy.value("content_scan", "max_bytes")))
    if not hits:
        return v, None
    for h in hits[:5]:
        v.add(h.rule_id, Decision.ASK, f"tool output from {tool_name}: {h.excerpt[:100]}")
    return v, sanitized
