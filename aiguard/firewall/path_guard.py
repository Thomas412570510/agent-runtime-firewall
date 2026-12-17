"""Path normalisation and protected-path checks, hardened for Windows.

Handles the tricks that make a protected file look like something else:

* NTFS alternate data streams   ``secret.txt:hidden`` / ``id_rsa::$DATA``
* 8.3 short names                ``C:/Users/KOBE2~1/.ssh``
* junctions and symlinks         ``workspace/link -> ~/.ssh``
* device / long-path prefixes    ``\\\\?\\C:\\...``, ``\\\\.\\PhysicalDrive0``
* UNC paths                      ``\\\\attacker\\share`` (also leaks NTLM hashes)
* reserved device names          ``NUL``, ``CON``, ``COM1``
* trailing dots / spaces         ``id_rsa.`` == ``id_rsa`` on Windows
* case-insensitivity             ``.SSH`` == ``.ssh``

Limitation: a hook only checks the path *before* the agent opens it, so a race
between our check and the agent's own open cannot be closed from here. That is
why the shell must also run inside an OS sandbox. ``open_verified`` closes the
race for reads AIGuard itself performs (pre-read scanning).
"""

from __future__ import annotations

import functools
import os
import re
from dataclasses import dataclass

from .policy import Context, Decision, Policy, Verdict

IS_WINDOWS = os.name == "nt"

_RESERVED = {"con", "prn", "aux", "nul", "conin$", "conout$"}
_RESERVED |= {f"com{i}" for i in range(1, 10)} | {f"lpt{i}" for i in range(1, 10)}
_SHORTNAME = re.compile(r"~\d+(\.[^.]*)?$")


@dataclass
class ResolvedPath:
    raw: str
    lexical: str  # absolute + normpath, links NOT resolved
    real: str  # links / junctions / 8.3 resolved where the path exists

    def keys(self) -> set[str]:
        return {to_key(self.lexical), to_key(self.real)}


def to_key(path: str) -> str:
    """Comparable form: forward slashes, lowercase on Windows."""
    key = path.replace("\\", "/")
    if len(key) > 1 and key.endswith("/") and not key.endswith(":/"):
        key = key.rstrip("/")
    return key.lower() if IS_WINDOWS else key


def expand_home_vars(text: str, home: str) -> str:
    """Expand the home-directory spellings a shell would expand."""
    home_fwd = home
    text = re.sub(r"\$\{HOME\}|\$HOME\b", lambda _m: home_fwd, text)
    text = re.sub(r"%USERPROFILE%|%HOMEDRIVE%%HOMEPATH%", lambda _m: home_fwd, text, flags=re.I)
    text = re.sub(r"\$env:(USERPROFILE|HOME)\b", lambda _m: home_fwd, text, flags=re.I)
    if text == "~" or text.startswith("~/") or text.startswith("~\\"):
        text = home + text[1:]
    return text


def _strip_win_prefix(p: str) -> str:
    if p.startswith("\\\\?\\UNC\\"):
        return "\\\\" + p[8:]
    if p.startswith("\\\\?\\"):
        return p[4:]
    return p


def resolve(raw: str, ctx: Context, verdict: Verdict) -> ResolvedPath | None:
    """Normalise ``raw``. Adds findings to ``verdict``; returns None if unusable."""
    if not isinstance(raw, str) or not raw.strip():
        verdict.add("PATH-EMPTY", Decision.DENY, "empty or non-string path")
        return None
    if "\x00" in raw:
        verdict.add("PATH-NUL", Decision.DENY, "path contains NUL byte")
        return None

    path = expand_home_vars(raw.strip(), ctx.home)
    back = path.replace("/", "\\")

    if back.startswith("\\\\?\\") or back.startswith("\\\\.\\"):
        verdict.add("PATH-DEVICE-PREFIX", Decision.DENY, f"device / long-path prefix not allowed: {raw}")
        return None
    if path.startswith("\\\\") or (IS_WINDOWS and path.startswith("//")):
        verdict.add("PATH-UNC", Decision.DENY, f"UNC / network path not allowed (NTLM leak risk): {raw}")
        return None

    if IS_WINDOWS:
        drive, rest = os.path.splitdrive(path)
        if ":" in rest:
            verdict.add("PATH-ADS", Decision.DENY, f"NTFS alternate data stream syntax: {raw}")
            return None
        segments = re.split(r"[\\/]+", rest)
        for seg in segments:
            if seg in ("", ".", ".."):
                continue
            stem = seg.rstrip(" .").split(".")[0].lower()
            if stem in _RESERVED:
                verdict.add("PATH-RESERVED-NAME", Decision.DENY, f"reserved device name in path: {raw}")
                return None
        # Windows silently drops trailing dots and spaces: "id_rsa. " == "id_rsa".
        cleaned = [s if s in (".", "..") else s.rstrip(" .") or s for s in segments]
        path = drive + "\\".join(cleaned) if drive else "\\".join(cleaned)
        if rest.startswith(("\\", "/")) and not path.startswith(("\\", drive + "\\")):
            path = (drive + "\\" + path[len(drive):]) if drive else "\\" + path

    if not os.path.isabs(path):
        path = os.path.join(ctx.cwd, path)
    lexical = os.path.normpath(path)
    try:
        real = _strip_win_prefix(os.path.realpath(lexical))
    except (OSError, ValueError) as exc:
        verdict.add("PATH-RESOLVE-ERROR", Decision.DENY, f"cannot resolve {raw}: {exc}")
        return None

    if IS_WINDOWS:
        for seg in re.split(r"[\\/]+", real):
            if _SHORTNAME.search(seg):
                verdict.add(
                    "PATH-SHORTNAME",
                    Decision.ASK,
                    f"8.3 short-name segment {seg!r} could not be resolved to a long name: {raw}",
                )
                break
    return ResolvedPath(raw=raw, lexical=lexical, real=real)


# ---------------------------------------------------------------- patterns


def _glob_to_regex(pattern: str) -> str:
    out: list[str] = []
    i = 0
    while i < len(pattern):
        if pattern.startswith("**/", i):
            out.append("(?:.*/)?")
            i += 3
        elif pattern.startswith("**", i):
            out.append(".*")
            i += 2
        elif pattern[i] == "*":
            out.append("[^/]*")
            i += 1
        elif pattern[i] == "?":
            out.append("[^/]")
            i += 1
        else:
            out.append(re.escape(pattern[i]))
            i += 1
    return "".join(out)


@functools.lru_cache(maxsize=512)
def _compile(pattern: str, home: str) -> re.Pattern[str]:
    pat = pattern
    if pat == "~" or pat.startswith("~/"):
        pat = to_key(_real_home(home)) + pat[1:]
    pat = pat.replace("\\", "/")
    if IS_WINDOWS:
        pat = pat.lower()
    if pat.endswith("/**"):
        # "dir/**" also matches "dir" itself (e.g. Grep on the directory).
        body = _glob_to_regex(pat[:-3]) + "(?:/.*)?"
    else:
        body = _glob_to_regex(pat)
    return re.compile("^" + body + "$", re.S)


@functools.lru_cache(maxsize=8)
def _real_home(home: str) -> str:
    try:
        return _strip_win_prefix(os.path.realpath(home))
    except OSError:
        return home


def match_any(keys: set[str], patterns: list[str], home: str) -> str | None:
    # Check both the given home spelling and its resolved form.
    for pat in patterns:
        for h in {home, _real_home(home)}:
            rx = _compile(pat, h)
            if any(rx.match(k) for k in keys):
                return pat
    return None


def _inside(key: str, root_key: str) -> bool:
    return key == root_key or key.startswith(root_key.rstrip("/") + "/")


def check_path(raw: str, op: str, ctx: Context, policy: Policy) -> Verdict:
    """Return a verdict for reading (``op='read'``) or writing (``op='write'``) ``raw``."""
    verdict = Verdict()
    rp = resolve(raw, ctx, verdict)
    if rp is None:
        return verdict
    keys = rp.keys()

    pat = match_any(keys, policy.list("paths", "deny_read"), ctx.home)
    if pat:
        verdict.add("PATH-PROTECTED", Decision.DENY, f"{raw} -> {rp.real} matches protected pattern {pat}")
        return verdict

    if op == "write":
        pat = match_any(keys, policy.list("paths", "deny_write"), ctx.home)
        if pat:
            verdict.add("PATH-PROTECTED-WRITE", Decision.DENY, f"write to {raw} blocked (pattern {pat})")
            return verdict
        pat = match_any(keys, policy.list("paths", "ask_write"), ctx.home)
        if pat:
            verdict.add("PATH-SENSITIVE-WRITE", Decision.ASK, f"write to agent/CI config {raw} (pattern {pat})")
        ws = to_key(_strip_win_prefix(os.path.realpath(ctx.cwd)))
        if not _inside(to_key(rp.real), ws):
            decision = policy.decision("paths", "write_outside_workspace")
            verdict.add("PATH-OUTSIDE-WORKSPACE", decision, f"write outside workspace: {raw} -> {rp.real}")
    return verdict


# ------------------------------------------------------- handle verification


def final_path_of(fileobj) -> str | None:
    """Path the OS says an open handle refers to (after all link resolution)."""
    if IS_WINDOWS:
        import ctypes
        import msvcrt
        from ctypes import wintypes

        handle = msvcrt.get_osfhandle(fileobj.fileno())
        fn = ctypes.windll.kernel32.GetFinalPathNameByHandleW
        fn.argtypes = [wintypes.HANDLE, wintypes.LPWSTR, wintypes.DWORD, wintypes.DWORD]
        fn.restype = wintypes.DWORD
        buf = ctypes.create_unicode_buffer(32768)
        n = fn(handle, buf, 32768, 0)
        return _strip_win_prefix(buf.value) if n else None
    proc = f"/proc/self/fd/{fileobj.fileno()}"
    try:
        return os.readlink(proc)
    except OSError:
        return None


def open_verified(raw: str, ctx: Context, policy: Policy, max_bytes: int) -> tuple[bytes | None, Verdict]:
    """Check, open, then re-check what was actually opened (closes TOCTOU for our reads)."""
    verdict = check_path(raw, "read", ctx, policy)
    if verdict.decision == Decision.DENY:
        return None, verdict
    rp = resolve(raw, ctx, Verdict())
    if rp is None or not os.path.isfile(rp.real):
        return None, verdict
    with open(rp.real, "rb") as fh:
        final = final_path_of(fh)
        if final is not None:
            if to_key(final) != to_key(rp.real):
                verdict.add(
                    "PATH-HANDLE-MISMATCH",
                    Decision.DENY,
                    f"opened handle points to {final}, expected {rp.real} (path swapped during check)",
                )
                return None, verdict
            pat = match_any({to_key(final)}, policy.list("paths", "deny_read"), ctx.home)
            if pat:
                verdict.add("PATH-PROTECTED", Decision.DENY, f"opened handle {final} matches {pat}")
                return None, verdict
        elif not IS_WINDOWS:
            st_handle, st_path = os.fstat(fh.fileno()), os.stat(rp.real)
            if (st_handle.st_dev, st_handle.st_ino) != (st_path.st_dev, st_path.st_ino):
                verdict.add("PATH-HANDLE-MISMATCH", Decision.DENY, "file changed between check and open")
                return None, verdict
        data = fh.read(max_bytes)
    return data, verdict
