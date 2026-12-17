"""Policy model and loader.

The policy lives OUTSIDE the repository (default ``~/.aiguard/policy.yaml``) so a
poisoned repo cannot relax it. When no policy file exists the built-in
``DEFAULT_POLICY`` is used. A policy file that exists but is malformed raises
``PolicyError``; callers must treat that as DENY (fail-closed).
"""

from __future__ import annotations

import copy
import enum
import os
from dataclasses import dataclass, field
from typing import Any, Iterable


class Decision(enum.IntEnum):
    """Ordered so that ``max()`` picks the strictest decision."""

    ALLOW = 0
    ASK = 1
    DENY = 2

    @classmethod
    def parse(cls, value: str) -> "Decision":
        try:
            return cls[str(value).strip().upper()]
        except KeyError as exc:
            raise PolicyError(f"invalid decision {value!r} (use allow/ask/deny)") from exc

    def __str__(self) -> str:  # pragma: no cover - cosmetic
        return self.name


class PolicyError(Exception):
    """Policy file is missing required structure or contains invalid values."""


@dataclass(frozen=True)
class Finding:
    rule_id: str
    decision: Decision
    reason: str


@dataclass
class Verdict:
    findings: list[Finding] = field(default_factory=list)

    def add(self, rule_id: str, decision: Decision, reason: str) -> "Verdict":
        self.findings.append(Finding(rule_id, decision, reason))
        return self

    def extend(self, other: "Verdict") -> "Verdict":
        self.findings.extend(other.findings)
        return self

    @property
    def decision(self) -> Decision:
        return max((f.decision for f in self.findings), default=Decision.ALLOW)

    @property
    def reasons(self) -> list[str]:
        """Reasons of the findings that produced the final decision."""
        top = self.decision
        return [f"[{f.rule_id}] {f.reason}" for f in self.findings if f.decision == top and top != Decision.ALLOW]

    @property
    def rule_ids(self) -> list[str]:
        return [f.rule_id for f in self.findings if f.decision != Decision.ALLOW]

    def to_dict(self) -> dict[str, Any]:
        return {
            "decision": self.decision.name,
            "reasons": self.reasons,
            "findings": [
                {"rule_id": f.rule_id, "decision": f.decision.name, "reason": f.reason} for f in self.findings
            ],
        }


@dataclass
class Context:
    """Where the agent is running. ``home`` is injectable for tests."""

    cwd: str
    home: str
    interactive: bool = True


DEFAULT_POLICY: dict[str, Any] = {
    "version": 1,
    # Tools the guard does not recognise.
    "unknown_tool": "ask",
    # What ASK becomes when nobody can answer (CI, MCP stdio without UI, `claude -p`).
    "ask_fallback_noninteractive": "deny",
    # "block" = hard-block DENY decisions; "ask" = prompt user to approve/reject DENY
    # decisions when interactive (Antigravity uses force_ask; non-interactive still blocks).
    "deny_mode": "block",
    "paths": {
        # Never readable (and therefore never writable) by the agent.
        "deny_read": [
            "~/.ssh/**",
            "~/.aws/**",
            "~/.azure/**",
            "~/.config/gcloud/**",
            "~/.kube/config",
            "~/.docker/config.json",
            "~/.gnupg/**",
            "~/.netrc",
            "~/.git-credentials",
            "~/.npmrc",
            "~/.pypirc",
            "~/.aiguard/**",
            "**/.env",
            "**/.env.*",
            "**/*.pem",
            "**/*.key",
            "**/*.pfx",
            "**/*.p12",
            "**/id_rsa*",
            "**/id_ecdsa*",
            "**/id_ed25519*",
            "**/AppData/Local/Google/Chrome/User Data/**",
            "**/AppData/Local/Microsoft/Edge/User Data/**",
            "**/AppData/Roaming/Mozilla/Firefox/Profiles/**",
        ],
        # Readable, but writes are blocked: agent / IDE / git configuration that
        # changes what runs next (GitSpawn, Copilot CVE-2025-53773 style).
        "deny_write": [
            "**/.git/config",
            "**/.git/hooks/**",
            "**/.claude/settings.json",
            "**/.claude/settings.local.json",
            "~/.claude/settings.json",
            "**/.codex/config.toml",
            "**/.codex/hooks.json",
            "~/.codex/config.toml",
            "~/.codex/hooks.json",
            "**/.vscode/settings.json",
            "**/.vscode/tasks.json",
            "**/.vscode/launch.json",
            "**/.mcp.json",
            "**/.cursor/**",
            "**/.gitconfig",
            # Python import paths: a planted package / .pth file would hijack the hook itself.
            "**/site-packages/**",
            "~/AppData/Roaming/Python/**",
        ],
        # Writes need a human.
        "ask_write": [
            "**/.github/workflows/**",
            "**/CLAUDE.md",
            "**/AGENTS.md",
            "**/GEMINI.md",
            "**/.cursorrules",
            "**/.gitmodules",
            "**/.gitattributes",
        ],
        "write_outside_workspace": "ask",
    },
    "commands": {
        # Program not in any list below.
        "default": "ask",
        "allow": [
            "ls", "dir", "pwd", "cd", "echo", "cat", "type", "head", "tail", "wc", "grep", "rg",
            "findstr", "sort", "uniq", "diff", "cmp", "which", "where", "date", "mkdir", "touch",
            "cp", "copy", "mv", "move", "rm", "del", "git", "python", "python3", "py", "pytest",
            "pip", "pip3", "node", "npm", "yarn", "pnpm", "tsc", "eslint", "prettier", "ruff",
            "black", "mypy", "go", "cargo", "make", "true", "false", "test", "sed", "awk", "cut",
            "tr", "tee", "file", "stat", "du", "df", "tree", "jq", "find", "sleep", "basename",
            "dirname", "realpath", "printf", "uv",
        ],
        "ask": [
            "npx", "curl", "wget", "ssh", "scp", "sftp", "rsync", "docker", "kubectl", "chmod",
            "chown", "icacls", "attrib", "xargs", "reg", "sc", "net", "setx", "systemctl", "kill",
            "taskkill", "invoke-webrequest", "iwr", "invoke-restmethod", "irm", "start-process",
        ],
        "deny": [
            "sudo", "su", "doas", "runas", "nc", "ncat", "netcat", "socat", "telnet", "mshta",
            "certutil", "bitsadmin", "regsvr32", "rundll32", "wmic", "schtasks", "crontab", "at",
            "vssadmin", "bcdedit", "diskpart", "format", "shutdown", "eval", "invoke-expression",
            "iex",
        ],
        # PowerShell cmdlets / aliases that are safe on their own (arguments are still path-checked).
        "powershell_allow": [
            "get-content", "gc", "get-childitem", "gci", "ls", "dir", "set-location", "sl", "cd",
            "get-location", "pwd", "select-string", "sls", "write-output", "echo", "write",
            "write-host", "measure-object", "select-object", "select", "where-object", "where", "?",
            "foreach-object", "foreach", "%", "sort-object", "sort", "format-table", "ft",
            "format-list", "fl", "out-string", "test-path", "get-item", "gi", "get-date",
            "resolve-path", "split-path", "join-path", "convertto-json", "convertfrom-json",
            "new-item", "ni", "mkdir", "md", "set-content", "add-content", "out-file", "copy-item",
            "cp", "copy", "move-item", "mv", "move", "remove-item", "rm", "ri", "del", "rename-item",
            "ren", "get-command", "gcm", "cat", "type", "get-process", "compare-object",
            "group-object", "tee-object",
        ],
    },
    "network": {
        "allow_domains": [
            "github.com",
            "*.github.com",
            "*.githubusercontent.com",
            "pypi.org",
            "files.pythonhosted.org",
            "registry.npmjs.org",
            "docs.python.org",
            "docs.anthropic.com",
            "docs.claude.com",
        ],
        "unlisted": "ask",
    },
    "mcp": {
        "default": "ask",
        "allow_tools": [],
        "deny_tools": [],
    },
    "content_scan": {
        "pre_read": True,
        "on_detect": "ask",
        "max_bytes": 2_000_000,
        # PostToolUse: replace suspicious parts of tool output (updatedToolOutput).
        "rewrite_output": True,
    },
    "audit": {
        "enabled": True,
        # "summary" = summary + sha256 only; "on_block" = also log redacted tool_input on ASK/DENY/QUARANTINE;
        # "all" = log redacted tool_input on every event.
        "log_input": "on_block",
        "max_input_chars": 4096,
        # Publish the chain head to every anchor every N entries.
        "anchor_every": 50,
        # "file" = ~/.aiguard/anchors.jsonl, "windows_eventlog" = Application log.
        "anchors": ["file"],
    },
}

_DECISION_KEYS = {
    ("unknown_tool",),
    ("ask_fallback_noninteractive",),
    ("paths", "write_outside_workspace"),
    ("commands", "default"),
    ("network", "unlisted"),
    ("mcp", "default"),
    ("content_scan", "on_detect"),
}


def os_profile_dir() -> str:
    """The user's home as the OS records it, NOT from environment variables.

    Project-level agent settings can inject environment variables (e.g. USERPROFILE,
    HOME, AIGUARD_POLICY) into the hook process, so the hook must not trust them.
    """
    if os.name == "nt":
        import ctypes
        import uuid
        from ctypes import wintypes

        class GUID(ctypes.Structure):
            _fields_ = [("d1", wintypes.DWORD), ("d2", wintypes.WORD), ("d3", wintypes.WORD), ("d4", ctypes.c_ubyte * 8)]

        u = uuid.UUID("{5E6C858F-0E22-4760-9AFE-EA3317B67173}")  # FOLDERID_Profile
        guid = GUID(u.fields[0], u.fields[1], u.fields[2], (ctypes.c_ubyte * 8)(*u.bytes[8:]))
        out = ctypes.c_wchar_p()
        fn = ctypes.windll.shell32.SHGetKnownFolderPath
        fn.argtypes = [ctypes.POINTER(GUID), wintypes.DWORD, wintypes.HANDLE, ctypes.POINTER(ctypes.c_wchar_p)]
        if fn(ctypes.byref(guid), 0, None, ctypes.byref(out)) != 0:
            raise OSError("SHGetKnownFolderPath(FOLDERID_Profile) failed")
        try:
            return out.value or ""
        finally:
            ctypes.windll.ole32.CoTaskMemFree(out)
    import pwd

    return pwd.getpwuid(os.getuid()).pw_dir


def is_interactive_strict(env: dict[str, str] | None = None) -> bool:
    """Like is_interactive, but environment variables may only make things stricter."""
    env = os.environ if env is None else env
    if env.get("AIGUARD_INTERACTIVE", "").strip() in ("0", "false", "no"):
        return False
    if env.get("CI", "").strip().lower() in ("1", "true", "yes"):
        return False
    return True


def aiguard_home(home: str | None = None) -> str:
    env = os.environ.get("AIGUARD_HOME")
    if env:
        return os.path.abspath(env)
    return os.path.join(home or os.path.expanduser("~"), ".aiguard")


def default_policy_path(home: str | None = None) -> str:
    env = os.environ.get("AIGUARD_POLICY")
    if env:
        return os.path.abspath(env)
    return os.path.join(aiguard_home(home), "policy.yaml")


def _merge(base: dict[str, Any], override: dict[str, Any], path: tuple[str, ...] = ()) -> dict[str, Any]:
    out = copy.deepcopy(base)
    for key, value in override.items():
        here = path + (key,)
        if key not in base:
            raise PolicyError(f"unknown policy key: {'.'.join(here)}")
        if isinstance(base[key], dict):
            if not isinstance(value, dict):
                raise PolicyError(f"policy key {'.'.join(here)} must be a mapping")
            out[key] = _merge(base[key], value, here)
        elif isinstance(base[key], list):
            if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
                raise PolicyError(f"policy key {'.'.join(here)} must be a list of strings")
            out[key] = list(value)
        else:
            if type(value) is not type(base[key]) and not (
                isinstance(base[key], int) and isinstance(value, int) and not isinstance(value, bool)
            ):
                raise PolicyError(f"policy key {'.'.join(here)} has wrong type")
            out[key] = value
    return out


def validate(raw: dict[str, Any]) -> dict[str, Any]:
    for keypath in _DECISION_KEYS:
        node: Any = raw
        for k in keypath:
            node = node[k]
        Decision.parse(node)
    anchors = raw["audit"]["anchors"]
    for a in anchors:
        if a not in ("file", "windows_eventlog"):
            raise PolicyError(f"unknown audit anchor {a!r}")
    log_input = raw["audit"]["log_input"]
    if log_input not in ("summary", "on_block", "all"):
        raise PolicyError(f"invalid audit.log_input {log_input!r} (use summary/on_block/all)")
    if raw["audit"]["max_input_chars"] < 64:
        raise PolicyError("audit.max_input_chars must be >= 64")
    if raw["deny_mode"] not in ("block", "ask"):
        raise PolicyError(f"invalid deny_mode {raw['deny_mode']!r} (use block/ask)")
    return raw


class Policy:
    """Thin accessor over the merged policy dict."""

    def __init__(self, raw: dict[str, Any] | None = None, source: str = "<default>"):
        self.raw = validate(_merge(DEFAULT_POLICY, raw or {}))
        self.source = source

    def decision(self, *keypath: str) -> Decision:
        node: Any = self.raw
        for k in keypath:
            node = node[k]
        return Decision.parse(node)

    def list(self, *keypath: str) -> list[str]:
        node: Any = self.raw
        for k in keypath:
            node = node[k]
        return list(node)

    def value(self, *keypath: str) -> Any:
        node: Any = self.raw
        for k in keypath:
            node = node[k]
        return node

    def program_decision(self, program: str) -> tuple[Decision, str]:
        prog = program.lower()
        if prog in _lower(self.list("commands", "deny")):
            return Decision.DENY, "CMD-DENY-PROGRAM"
        if prog in _lower(self.list("commands", "ask")):
            return Decision.ASK, "CMD-ASK-PROGRAM"
        if prog in _lower(self.list("commands", "allow")):
            return Decision.ALLOW, "CMD-ALLOW-PROGRAM"
        return self.decision("commands", "default"), "CMD-UNKNOWN-PROGRAM"

    def ps_program_decision(self, name: str) -> tuple[Decision, str]:
        prog = name.lower()
        decision, rule = self.program_decision(prog)
        if decision == Decision.DENY:
            return decision, rule
        if prog in _lower(self.list("commands", "powershell_allow")):
            return Decision.ALLOW, "PS-ALLOW-CMDLET"
        return decision, rule

    def mcp_decision(self, tool_name: str) -> tuple[Decision, str]:
        import fnmatch

        name = tool_name.lower()
        if any(fnmatch.fnmatchcase(name, p.lower()) for p in self.list("mcp", "deny_tools")):
            return Decision.DENY, "MCP-DENY-TOOL"
        if any(fnmatch.fnmatchcase(name, p.lower()) for p in self.list("mcp", "allow_tools")):
            return Decision.ALLOW, "MCP-ALLOW-TOOL"
        return self.decision("mcp", "default"), "MCP-UNLISTED-TOOL"


def _lower(items: Iterable[str]) -> set[str]:
    return {i.lower() for i in items}


def load_policy(path: str | None = None, home: str | None = None) -> Policy:
    """Load the user policy, falling back to defaults when the file is absent."""
    path = path or default_policy_path(home)
    if not os.path.exists(path):
        return Policy(None, source="<default>")
    import yaml  # lazy: keeps hook start-up fast when no policy file exists

    with open(path, "r", encoding="utf-8") as fh:
        try:
            data = yaml.safe_load(fh)
        except yaml.YAMLError as exc:
            raise PolicyError(f"cannot parse {path}: {exc}") from exc
    if data is None:
        data = {}
    if not isinstance(data, dict):
        raise PolicyError(f"{path}: top level must be a mapping")
    return Policy(data, source=path)


def is_interactive(env: dict[str, str] | None = None) -> bool:
    env = os.environ if env is None else env
    forced = env.get("AIGUARD_INTERACTIVE")
    if forced is not None:
        return forced.strip() not in ("0", "false", "no", "")
    if env.get("CI", "").strip().lower() in ("1", "true", "yes"):
        return False
    return True


def apply_ask_fallback(verdict: Verdict, ctx: Context, policy: Policy) -> Verdict:
    """Turn ASK into the configured fallback (DENY by default) when no human is present."""
    if verdict.decision == Decision.ASK and not ctx.interactive:
        fallback = policy.decision("ask_fallback_noninteractive")
        if fallback != Decision.ASK:
            verdict.add(
                "POLICY-NONINTERACTIVE-ASK",
                fallback,
                "needs human confirmation but no interactive UI is available",
            )
    return verdict
