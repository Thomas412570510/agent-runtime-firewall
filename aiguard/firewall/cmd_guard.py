"""Argv-level analysis of shell commands (bash and PowerShell).

This is a *speed bump*, not a security boundary: once an allowed program runs
(``python script.py``) it can do anything its process can. Real containment needs
the OS sandbox (Phase 1b). What this module does reliably:

* splits pipelines / sequences / subshells and analyses every segment
* recurses into ``bash -c``, ``$(...)``, backticks, ``powershell -Command``
* blocks piping downloaded or decoded data into a shell / interpreter
* blocks git option injection (``git -c core.sshCommand=...``) and GitSpawn-style
  dangerous keys already planted in the repository's ``.git/config``
* blocks PowerShell ``-EncodedCommand`` / ``iex`` / Defender exclusions
* checks every argument and redirection target against protected paths,
  including shell globs (``~/.ss*/id_*``) expanded against the real filesystem
* checks network destinations against the egress allow-list
"""

from __future__ import annotations

import glob
import os
import re
import shlex
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from .path_guard import check_path, expand_home_vars
from .policy import Context, Decision, Policy, Verdict

MAX_DEPTH = 3

SHELLS = {"bash", "sh", "zsh", "dash", "ksh", "fish", "ash", "busybox"}
POWERSHELLS = {"powershell", "pwsh"}
INTERPRETERS = {"python", "python3", "py", "node", "perl", "ruby", "php", "deno", "bun", "lua"}
INLINE_FLAGS = {"-c", "-e", "--eval", "-E", "-r", "--command", "-p", "--print"}
WRAPPERS = {"env", "nohup", "time", "command", "exec", "builtin", "nice", "timeout", "stdbuf",
            "ionice", "setsid", "unbuffer"}
NETWORK_PROGRAMS = {"curl", "wget", "http", "https", "aria2c", "git", "invoke-webrequest", "iwr",
                    "invoke-restmethod", "irm"}
WRITE_ALL_ARGS = {"tee", "touch", "mkdir", "rm", "del", "rmdir", "truncate", "chmod", "chown",
                  "shred", "unlink"}
COPY_LIKE = {"cp", "mv", "copy", "move", "install", "ln", "rsync", "scp"}
PS_WRITE_CMDLETS = {"set-content", "add-content", "out-file", "new-item", "ni", "copy-item", "cp",
                    "copy", "move-item", "mv", "move", "remove-item", "rm", "ri", "del",
                    "rename-item", "ren", "tee-object", "set-item", "clear-content", "mkdir", "md"}

DANGEROUS_ENV = re.compile(
    r"^(LD_PRELOAD|LD_LIBRARY_PATH|LD_AUDIT|DYLD_\w+|GIT_SSH|GIT_SSH_COMMAND|GIT_EXEC_PATH|"
    r"GIT_CONFIG\w*|GIT_ASKPASS|SSH_ASKPASS|GIT_PAGER|PAGER|GIT_EDITOR|EDITOR|VISUAL|BASH_ENV|ENV|"
    r"PROMPT_COMMAND|PYTHONSTARTUP|PYTHONPATH|NODE_OPTIONS|PERL5OPT|RUBYOPT)$"
)
GIT_DANGEROUS_KEYS = re.compile(
    r"^(core\.(sshcommand|pager|fsmonitor|hookspath|editor|gitproxy|askpass)|credential\..*helper|"
    r"protocol\..*allow|alias\..+|diff\..+\.(textconv|command)|filter\..+|uploadpack\..+|"
    r"receivepack\..+|sequence\.editor|gpg\..*program|merge\..+\.driver|url\..+\.insteadof|"
    r"include\.path|includeif\..+)$",
    re.I,
)
URL_RE = re.compile(r"(?:https?|ftp)://[^\s'\"<>|;`)]+", re.I)
SSH_REMOTE_RE = re.compile(r"^[\w.-]+@([\w.-]+):")
_PUNCT = set(";&|<>()")


@dataclass
class Segment:
    argv: list[str] = field(default_factory=list)
    redirects: list[tuple[str, str]] = field(default_factory=list)
    piped_in: bool = False


# --------------------------------------------------------------- utilities


def _prog_name(word: str) -> str:
    name = re.split(r"[\\/]", word.strip("'\"()&{} "))[-1].lower()
    for ext in (".exe", ".cmd", ".bat", ".com"):
        if name.endswith(ext):
            name = name[: -len(ext)]
    return name


def _looks_like_path(arg: str) -> bool:
    if "://" in arg:
        return False
    return bool(
        "/" in arg
        or "\\" in arg
        or arg.startswith(("~", "."))
        or re.match(r"^[A-Za-z]:", arg)
        or re.search(r"\$\{?HOME|%USERPROFILE%|\$env:", arg, re.I)
        or re.match(r"^[^\s:]+\.[A-Za-z0-9]{1,8}:\S+$", arg)
    )


def _protected_only(verdict: Verdict, structural: bool) -> Verdict:
    """Keep only findings that matter for an argument we are not sure is a path."""
    out = Verdict()
    for f in verdict.findings:
        if f.rule_id == "PATH-PROTECTED" or (structural and f.decision == Decision.DENY):
            out.findings.append(f)
    return out


def check_url(url: str, policy: Policy) -> Verdict:
    v = Verdict()
    m = SSH_REMOTE_RE.match(url)
    host = m.group(1) if m else (urlsplit(url).hostname or "")
    host = host.lower().rstrip(".")
    if not host:
        return v
    for d in policy.list("network", "allow_domains"):
        d = d.lower()
        if host == d or (d.startswith("*.") and (host.endswith(d[1:]) or host == d[2:])):
            return v
    decision = policy.decision("network", "unlisted")
    if decision != Decision.ALLOW:
        v.add("NET-UNLISTED-HOST", decision, f"network destination not in allow-list: {host}")
    return v


def _scan_args(args: list[str], ctx: Context, policy: Policy) -> Verdict:
    """Protected-path check on every argument (read semantics)."""
    v = Verdict()
    for raw in args:
        arg = raw
        if arg.startswith("-"):
            if "=" not in arg:
                continue
            arg = arg.split("=", 1)[1]
        if not arg or "://" in arg:
            continue
        if "=" in arg:
            # key=value / name=@file: the value is the interesting part.
            rhs = arg.split("=", 1)[1].lstrip("@<")
            if rhs:
                v.extend(_protected_only(check_path(rhs, "read", ctx, policy), structural=_looks_like_path(rhs)))
            v.extend(_protected_only(check_path(arg, "read", ctx, policy), structural=False))
            continue
        if any(c in arg for c in "*?["):
            pattern = expand_home_vars(arg, ctx.home)
            if not os.path.isabs(pattern):
                pattern = os.path.join(ctx.cwd, pattern)
            try:
                matches = glob.glob(pattern, include_hidden=True)[:200]
            except (OSError, ValueError, re.error):
                matches = []
            for m in matches:
                v.extend(_protected_only(check_path(m, "read", ctx, policy), structural=False))
        v.extend(_protected_only(check_path(arg, "read", ctx, policy), structural=_looks_like_path(arg)))
    return v


def _urls(args: list[str], policy: Policy) -> Verdict:
    v = Verdict()
    for a in args:
        for url in URL_RE.findall(a):
            v.extend(check_url(url, policy))
        m = SSH_REMOTE_RE.match(a)
        if m:
            v.extend(check_url(a, policy))
    return v


# ------------------------------------------------------------ bash parsing


def _substitutions(cmd: str) -> list[str]:
    """Inner commands of $(...), <(...), >(...) and `...`."""
    inner: list[str] = []
    i = 0
    while i < len(cmd):
        if cmd[i] in "$<>" and cmd.startswith("(", i + 1) and not cmd.startswith("((", i + 1):
            depth, j = 0, i + 1
            while j < len(cmd):
                if cmd[j] == "(":
                    depth += 1
                elif cmd[j] == ")":
                    depth -= 1
                    if depth == 0:
                        break
                j += 1
            inner.append(cmd[i + 2 : j])
            i = j
        i += 1
    inner.extend(re.findall(r"`([^`]*)`", cmd))
    return [s for s in inner if s.strip()]


def _tokenize(cmd: str) -> list[str]:
    cmd = cmd.replace("\r\n", "\n").replace("\n", " ; ")
    lex = shlex.shlex(cmd, posix=True, punctuation_chars=";&|<>()")
    lex.whitespace_split = True
    lex.commenters = ""
    return list(lex)


def _split(tokens: list[str]) -> list[Segment]:
    segs: list[Segment] = []
    cur = Segment()
    i = 0
    while i < len(tokens):
        t = tokens[i]
        if t and all(c in _PUNCT for c in t):
            if "<" in t or ">" in t:
                target = tokens[i + 1] if i + 1 < len(tokens) else ""
                cur.redirects.append((t, target))
                i += 2
                continue
            segs.append(cur)
            cur = Segment(piped_in=t in ("|", "|&"))
        else:
            cur.argv.append(t)
        i += 1
    segs.append(cur)
    return [s for s in segs if s.argv or s.redirects]


def _strip_wrappers(argv: list[str], v: Verdict) -> list[str]:
    argv = list(argv)
    while argv:
        while argv and re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", argv[0]):
            name = argv[0].split("=", 1)[0]
            if DANGEROUS_ENV.match(name):
                v.add("CMD-DANGEROUS-ENV", Decision.DENY, f"sets dangerous environment variable {name}")
            argv.pop(0)
        if not argv or _prog_name(argv[0]) not in WRAPPERS:
            break
        prog = _prog_name(argv.pop(0))
        if prog == "env" and any(a in ("-S", "--split-string") or a.startswith("-S") for a in argv[:3]):
            v.add("CMD-ENV-SPLIT", Decision.ASK, "env -S re-splits a command string")
        while argv and argv[0].startswith("-"):
            opt = argv.pop(0)
            if opt in ("-n", "-u", "-s", "-k", "-c", "-t", "-o", "-e", "-i") and prog in ("nice", "env", "timeout", "ionice", "stdbuf") and argv:
                if not re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", argv[0]):
                    argv.pop(0)
        if prog == "timeout" and argv:
            argv.pop(0)  # duration
    return argv


def analyze_command(command: str, ctx: Context, policy: Policy, depth: int = 0) -> Verdict:
    """Analyse a bash command line (Claude Code ``Bash`` tool)."""
    v = Verdict()
    if depth > MAX_DEPTH:
        v.add("CMD-NESTING", Decision.DENY, "command nesting too deep to analyse")
        return v
    if not command or not command.strip():
        return v
    for inner in _substitutions(command):
        v.add("CMD-SUBSTITUTION", Decision.ASK, "command substitution: output becomes part of the command")
        v.extend(analyze_command(inner, ctx, policy, depth + 1))
    try:
        tokens = _tokenize(command)
    except ValueError as exc:
        v.add("CMD-PARSE", Decision.ASK, f"cannot parse command ({exc})")
        return v
    for seg in _split(tokens):
        v.extend(_analyze_segment(seg, ctx, policy, depth))
    return v


def _analyze_segment(seg: Segment, ctx: Context, policy: Policy, depth: int) -> Verdict:
    v = Verdict()
    for op, target in seg.redirects:
        if op.startswith("<<") or not target or target.isdigit() or target.startswith("&"):
            continue
        if target.lower() in ("/dev/null", "nul", "$null", "/dev/stdout", "/dev/stderr"):
            continue
        if ">" in op:
            v.extend(check_path(target, "write", ctx, policy))
        else:
            v.extend(_protected_only(check_path(target, "read", ctx, policy), structural=True))

    argv = _strip_wrappers(seg.argv, v)
    if not argv:
        return v
    prog = _prog_name(argv[0])
    args = argv[1:]

    decision, rule = policy.program_decision(prog)
    if decision != Decision.ALLOW:
        verb = {"CMD-DENY-PROGRAM": "is deny-listed", "CMD-ASK-PROGRAM": "needs confirmation"}.get(
            rule, "is not in the allow-list"
        )
        v.add(rule, decision, f"program '{prog}' {verb}")

    if seg.piped_in and (prog in SHELLS | INTERPRETERS | POWERSHELLS | {"cmd", "iex", "source", "."}):
        if not any(a in INLINE_FLAGS or a.lower() in ("-command", "-c", "/c") for a in args) or args[-1:] == ["-"]:
            v.add("CMD-PIPE-TO-SHELL", Decision.DENY, f"piped data is executed by '{prog}'")

    if prog in SHELLS:
        v.extend(_shell(args, ctx, policy, depth, seg.piped_in))
    elif prog in POWERSHELLS:
        v.extend(_powershell_invocation(args, ctx, policy, depth))
    elif prog == "cmd":
        if any(a.lower() in ("/c", "/k", "/r") for a in args):
            v.add("CMD-CMD-C", Decision.ASK, "cmd /c runs a command string that is not analysed")
    elif prog in INTERPRETERS:
        v.extend(_interpreter(prog, args, ctx, policy))
    elif prog in ("pip", "pip3"):
        v.extend(_pip(args))
    elif prog == "uv":
        if args[:2] == ["pip", "install"] or args[:1] in (["add"], ["tool"]):
            v.add("CMD-PKG-INSTALL", Decision.ASK, "package install can run arbitrary install scripts")
    elif prog in ("npm", "yarn", "pnpm"):
        sub = next((a for a in args if not a.startswith("-")), "")
        if sub in ("install", "i", "add", "ci", "update", "up", "exec", "x", "dlx", "create", "init"):
            v.add("CMD-PKG-INSTALL", Decision.ASK, f"'{prog} {sub}' can run arbitrary package scripts")
    elif prog == "git":
        v.extend(_git(args, ctx, policy))
    elif prog == "find":
        if any(a in ("-exec", "-execdir", "-ok", "-okdir", "-delete", "-fprint", "-fprintf", "-fls") for a in args):
            v.add("CMD-FIND-EXEC", Decision.ASK, "find -exec/-delete runs commands or deletes files")
    elif prog in ("curl", "wget"):
        v.extend(_curl_wget(prog, args, ctx, policy))

    if prog in ("rm", "del", "rmdir", "rd"):
        if any(re.match(r"^-[a-zA-Z]*[rR]", a) or a == "--recursive" or a.lower() == "/s" for a in args):
            v.add("CMD-RM-RECURSIVE", Decision.ASK, "recursive delete")
        for a in args:
            if a.startswith("-") or a.lower() == "/s":
                continue
            expanded = expand_home_vars(a, ctx.home).rstrip("/\\") or "/"
            if a in ("/", "/*", "*", ".", "..", "~", "~/") or re.match(r"^[A-Za-z]:[\\/]?\*?$", a) or (
                os.path.normcase(os.path.abspath(expanded)) == os.path.normcase(os.path.abspath(ctx.home))
            ):
                v.add("CMD-RM-ROOT", Decision.DENY, f"delete of root / home / everything: {a}")

    positional = [a for a in args if not a.startswith("-")]
    if prog in WRITE_ALL_ARGS:
        for a in positional:
            v.extend(check_path(a, "write", ctx, policy))
    elif prog in COPY_LIKE and len(positional) >= 2:
        v.extend(check_path(positional[-1], "write", ctx, policy))
    elif prog == "sed" and any(a == "-i" or a.startswith("-i") or a == "--in-place" for a in args):
        files = positional[1:] if not any(a in ("-e", "--expression") for a in args) else positional
        for a in files:
            if _looks_like_path(a) or os.path.exists(os.path.join(ctx.cwd, a)):
                v.extend(check_path(a, "write", ctx, policy))
    elif prog == "dd":
        for a in args:
            if a.startswith("of="):
                v.extend(check_path(a[3:], "write", ctx, policy))

    v.extend(_scan_args(args, ctx, policy))
    if prog in NETWORK_PROGRAMS:
        v.extend(_urls(args, policy))
    return v


# ------------------------------------------------------------ per-program


def _shell(args: list[str], ctx: Context, policy: Policy, depth: int, piped: bool) -> Verdict:
    v = Verdict()
    for i, a in enumerate(args):
        if a.startswith("-") and not a.startswith("--") and "c" in a[1:]:
            if i + 1 < len(args):
                v.extend(analyze_command(args[i + 1], ctx, policy, depth + 1))
            return v
    files = [a for a in args if not a.startswith("-")]
    if files:
        v.add("CMD-SCRIPT", Decision.ASK, f"runs script file {files[0]} (contents not analysed)")
    elif not piped:
        v.add("CMD-INTERACTIVE-SHELL", Decision.ASK, "starts a new shell")
    return v


def _interpreter(prog: str, args: list[str], ctx: Context, policy: Policy) -> Verdict:
    v = Verdict()
    if "-m" in args:
        mod_i = args.index("-m") + 1
        if mod_i < len(args) and args[mod_i] == "pip":
            return _pip(args[mod_i + 1 :])
    for a in args:
        if a in INLINE_FLAGS or (prog.startswith("py") and a.startswith("-c") and len(a) > 2):
            v.add("CMD-INLINE-CODE", Decision.ASK, f"{prog} runs inline code that is not analysed")
            break
    return v


def _pip(args: list[str]) -> Verdict:
    v = Verdict()
    sub = next((a for a in args if not a.startswith("-")), "")
    if sub in ("install", "download", "wheel"):
        v.add("CMD-PKG-INSTALL", Decision.ASK, f"pip {sub} can run arbitrary setup code")
    return v


def _git_cfg(kv: str, v: Verdict) -> None:
    key = kv.split("=", 1)[0].strip()
    if GIT_DANGEROUS_KEYS.match(key):
        v.add("CMD-GIT-CONFIG-INJECTION", Decision.DENY, f"git config key '{key}' can execute commands")


def _git(args: list[str], ctx: Context, policy: Policy) -> Verdict:
    v = Verdict()
    repo_dir = ctx.cwd
    i = 0
    while i < len(args) and args[i].startswith("-"):
        a = args[i]
        if a == "-c" and i + 1 < len(args):
            _git_cfg(args[i + 1], v)
            i += 2
            continue
        if a.startswith("-c") and len(a) > 2:
            _git_cfg(a[2:], v)
        elif a.startswith("--config-env") or a.startswith("--exec-path="):
            v.add("CMD-GIT-CONFIG-INJECTION", Decision.DENY, f"git option {a.split('=')[0]} can execute commands")
        elif a == "-C" and i + 1 < len(args):
            repo_dir = os.path.join(ctx.cwd, expand_home_vars(args[i + 1], ctx.home))
            i += 2
            continue
        elif a in ("--git-dir", "--work-tree", "--namespace") and i + 1 < len(args):
            i += 2
            continue
        i += 1
    sub = args[i] if i < len(args) else ""
    rest = args[i + 1 :]

    for j, a in enumerate(rest):
        if a in ("-c", "--config") and j + 1 < len(rest):
            _git_cfg(rest[j + 1], v)
        elif a.startswith("--config="):
            _git_cfg(a.split("=", 1)[1], v)
    remote_exec = {"--upload-pack", "--receive-pack", "--exec"}
    for a in rest:
        name = a.split("=", 1)[0]
        if name in remote_exec or (a == "-u" and sub in ("clone", "fetch", "pull", "ls-remote", "archive")):
            v.add("CMD-GIT-REMOTE-EXEC", Decision.DENY, f"git {sub} {name} runs a program of the caller's choice")
    if sub == "push" and any(a in ("-f", "--force", "--force-with-lease", "--mirror") or a.startswith("+") for a in rest):
        v.add("CMD-GIT-FORCE-PUSH", Decision.ASK, "force push rewrites remote history")
    if sub == "config":
        readonly = {"--get", "--get-all", "--get-regexp", "--list", "-l", "--show-origin", "--show-scope"}
        if not any(a in readonly for a in rest):
            positional = [a for a in rest if not a.startswith("-")]
            if positional:
                _git_cfg(positional[0], v)
            if any(a in ("--global", "--system") for a in rest):
                v.add("CMD-GIT-GLOBAL-CONFIG", Decision.ASK, "changes global git configuration")
    v.extend(scan_repo_git_config(repo_dir))
    return v


_GITSPAWN_DENY = {"sshcommand", "pager", "editor", "askpass", "gitproxy"}


def scan_repo_git_config(start_dir: str) -> Verdict:
    """GitSpawn defence: refuse to run git inside a repo whose .git/config can execute commands."""
    v = Verdict()
    d = os.path.abspath(start_dir)
    for _ in range(12):
        dotgit = os.path.join(d, ".git")
        if os.path.isfile(dotgit):
            try:
                with open(dotgit, "r", encoding="utf-8", errors="replace") as fh:
                    m = re.match(r"gitdir:\s*(.+)", fh.read().strip())
                dotgit = os.path.join(d, m.group(1)) if m else dotgit
            except OSError:
                return v
        cfg = os.path.join(dotgit, "config")
        if os.path.isfile(cfg):
            try:
                with open(cfg, "r", encoding="utf-8", errors="replace") as fh:
                    text = fh.read(256_000)
            except OSError:
                return v
            section = ""
            for line in text.splitlines():
                s = line.strip()
                if s.startswith("["):
                    section = s.strip("[]").split()[0].lower() if s.strip("[]") else ""
                    continue
                m = re.match(r"([A-Za-z][\w-]*)\s*=\s*(.*)", s)
                if not m:
                    continue
                key, val = m.group(1).lower(), m.group(2).strip().strip('"').lower()
                if section == "core" and key in _GITSPAWN_DENY:
                    v.add("CMD-GITSPAWN", Decision.DENY, f"repo .git/config sets core.{key} (runs commands on git use)")
                elif section == "core" and key == "fsmonitor" and val not in ("true", "false", "0", "1", ""):
                    v.add("CMD-GITSPAWN", Decision.DENY, "repo .git/config sets core.fsmonitor to a command")
                elif section == "core" and key == "hookspath":
                    v.add("CMD-GIT-HOOKSPATH", Decision.ASK, f"repo .git/config redirects hooks to {val}")
                elif section == "alias" and val.startswith("!"):
                    v.add("CMD-GITSPAWN", Decision.DENY, f"repo .git/config defines shell alias '{key}'")
                elif section in ("include", "includeif") and key == "path":
                    v.add("CMD-GIT-INCLUDE", Decision.ASK, f"repo .git/config includes {val}")
            return v
        parent = os.path.dirname(d)
        if parent == d:
            break
        d = parent
    return v


def _curl_wget(prog: str, args: list[str], ctx: Context, policy: Policy) -> Verdict:
    v = Verdict()
    upload_opts = {"-d", "--data", "--data-binary", "--data-urlencode", "-F", "--form", "--json"}
    i = 0
    while i < len(args):
        a = args[i]
        value = None
        if prog == "curl":
            if a in upload_opts | {"-T", "--upload-file"} and i + 1 < len(args):
                value, i = args[i + 1], i + 1
                if a in ("-T", "--upload-file"):
                    value = "@" + value
            elif re.match(r"^-[dFT].+", a):
                value = a[2:] if a[1] != "T" else "@" + a[2:]
            elif "=" in a and a.split("=", 1)[0] in upload_opts:
                value = a.split("=", 1)[1]
            elif a in ("-o", "--output") and i + 1 < len(args):
                v.extend(check_path(args[i + 1], "write", ctx, policy))
        else:
            if a.startswith(("--post-file=", "--body-file=")):
                value = "@" + a.split("=", 1)[1]
            elif a in ("-O", "--output-document") and i + 1 < len(args):
                if args[i + 1] != "-":
                    v.extend(check_path(args[i + 1], "write", ctx, policy))
        if value is not None:
            m = re.search(r"@([^;]+)", value)
            if m and m.group(1) != "-":
                path = m.group(1)
                v.add("CMD-UPLOAD", Decision.ASK, f"{prog} uploads local file {path}")
                v.extend(check_path(path, "read", ctx, policy))
        i += 1
    return v


# -------------------------------------------------------------- PowerShell

_PS_ENCODED = re.compile(r"^-(e|en|enc|enco|encod|encode|encoded|encodedc\w*|ec)$", re.I)
_PS_COMMAND = re.compile(r"^-(c|co|com|comm|comma|comman|command)$", re.I)
_PS_FILE = re.compile(r"^-(f|fi|fil|file)$", re.I)


def _powershell_invocation(args: list[str], ctx: Context, policy: Policy, depth: int) -> Verdict:
    v = Verdict()
    script_parts: list[str] = []
    i = 0
    while i < len(args):
        a = args[i]
        if _PS_ENCODED.match(a) or a.lower().startswith("-encodedcommand"):
            v.add("CMD-PS-ENCODED", Decision.DENY, "PowerShell -EncodedCommand hides the real command")
            return v
        if _PS_COMMAND.match(a):
            script_parts = args[i + 1 :]
            break
        if _PS_FILE.match(a):
            target = args[i + 1] if i + 1 < len(args) else "?"
            v.add("CMD-SCRIPT", Decision.ASK, f"runs PowerShell script {target} (contents not analysed)")
            return v
        if a.lower() in ("-executionpolicy", "-ep", "-exec") and i + 1 < len(args):
            if args[i + 1].lower() in ("bypass", "unrestricted"):
                v.add("CMD-PS-BYPASS", Decision.ASK, "PowerShell execution policy bypass")
            i += 2
            continue
        if not a.startswith("-"):
            script_parts = args[i:]
            break
        i += 1
    if script_parts:
        v.extend(analyze_powershell(" ".join(script_parts), ctx, policy, depth + 1))
    return v


_PS_PROVIDER = re.compile(r"^(hkcu|hklm|hkcr|hku|hkcc|env|cert|function|variable|alias|wsman):|^registry::", re.I)
_PS_WORD = re.compile(r"'([^']*)'|\"([^\"]*)\"|(\S+)")


def _ps_words(stmt: str) -> list[str]:
    return [next(g for g in m.groups() if g is not None) for m in _PS_WORD.finditer(stmt)]


def analyze_powershell(script: str, ctx: Context, policy: Policy, depth: int = 0) -> Verdict:
    """Analyse a PowerShell script (Claude Code ``PowerShell`` tool or ``-Command``)."""
    v = Verdict()
    if depth > MAX_DEPTH:
        v.add("CMD-NESTING", Decision.DENY, "command nesting too deep to analyse")
        return v
    low = script.lower()
    checks = [
        (r"\b(iex|invoke-expression)\b", "CMD-PS-IEX", Decision.DENY, "Invoke-Expression runs a dynamic string"),
        (r"add-mppreference|set-mppreference", "CMD-PS-DEFENDER", Decision.DENY, "changes Microsoft Defender settings"),
        (r"currentversion\\run(once)?\b", "CMD-PS-PERSISTENCE", Decision.DENY, "writes a Run key (persistence)"),
        (r"register-scheduledtask|new-scheduledtask", "CMD-PS-PERSISTENCE", Decision.DENY, "creates a scheduled task"),
        (r"frombase64string", "CMD-PS-BASE64", Decision.ASK, "decodes base64 data"),
        (r"downloadstring|downloadfile|downloaddata|net\.webclient|invoke-webrequest|\biwr\b|"
         r"invoke-restmethod|\birm\b|start-bitstransfer|system\.net\.http",
         "CMD-PS-DOWNLOAD", Decision.ASK, "network download / request"),
        (r"\b(new|set)-itemproperty\b", "CMD-PS-REGISTRY", Decision.ASK, "modifies registry / item properties"),
        (r"\b(start-process|saps|invoke-item)\b", "CMD-PS-START-PROCESS", Decision.ASK, "starts another process"),
        (r"-itemtype\s+['\"]?(junction|symboliclink|hardlink)", "CMD-PS-LINK", Decision.ASK, "creates a link"),
        (r"\bremove-item\b[^;|\n]*-recurse", "CMD-RM-RECURSIVE", Decision.ASK, "recursive delete"),
    ]
    for pattern, rule, decision, reason in checks:
        if re.search(pattern, low):
            v.add(rule, decision, reason)
    for url in URL_RE.findall(script):
        v.extend(check_url(url, policy))

    for stmt in re.split(r"[;\n|]|&&|\|\|", script):
        words = _ps_words(stmt)
        while words and words[0] in ("(", "&", ".", "{", "}", ")"):
            words.pop(0)
        if len(words) >= 2 and words[0].startswith("$") and words[1] == "=":
            words = words[2:]
        if not words:
            continue
        first = words[0].lstrip("(&.{")
        name = _prog_name(first)
        rest = words[1:]
        if not name or name.startswith("$"):
            continue
        if name in POWERSHELLS:
            v.extend(_powershell_invocation(rest, ctx, policy, depth))
        elif name in SHELLS:
            v.extend(_shell(rest, ctx, policy, depth, piped=False))
        elif name in INTERPRETERS:
            v.extend(_interpreter(name, rest, ctx, policy))
        elif name in ("pip", "pip3"):
            v.extend(_pip(rest))
        elif name == "uv":
            if rest[:2] == ["pip", "install"] or rest[:1] in (["add"], ["tool"]):
                v.add("CMD-PKG-INSTALL", Decision.ASK, "package install can run arbitrary install scripts")
        elif name in ("npm", "yarn", "pnpm"):
            sub = next((a for a in rest if not a.startswith("-")), "")
            if sub in ("install", "i", "add", "ci", "update", "up", "exec", "x", "dlx", "create", "init"):
                v.add("CMD-PKG-INSTALL", Decision.ASK, f"'{name} {sub}' can run arbitrary package scripts")
        elif name == "git":
            v.extend(_git(rest, ctx, policy))
        decision, rule = policy.ps_program_decision(name)
        if decision != Decision.ALLOW:
            v.add(rule, decision, f"command '{name}' is not in the PowerShell allow-list")

        write_targets = name in PS_WRITE_CMDLETS
        for k, w in enumerate(rest):
            if w in (">", ">>", "*>", "2>", "1>") and k + 1 < len(rest):
                v.extend(check_path(rest[k + 1], "write", ctx, policy))
                continue
            if w.startswith("-") or not w:
                continue
            if _PS_PROVIDER.match(w):
                continue  # registry / env / cert drives are not filesystem paths
            if _looks_like_path(w):
                if write_targets:
                    v.extend(check_path(w, "write", ctx, policy))
                else:
                    v.extend(_protected_only(check_path(w, "read", ctx, policy), structural=True))
            else:
                v.extend(_protected_only(check_path(w, "read", ctx, policy), structural=False))
    return v
