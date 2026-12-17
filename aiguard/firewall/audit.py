"""Hash-chained JSONL audit log with external anchors.

Each entry stores ``prev`` (hash of the previous entry) and ``hash`` =
sha256(prev + canonical JSON of the entry). Editing or deleting any entry breaks
the chain. Because the agent runs as the same OS user, an attacker could rewrite
the *whole* chain; anchors (periodic copies of the head hash kept elsewhere) make
that detectable. Anchors detect tampering, they do not prevent it.

Raw tool input is never logged in plaintext on normal operations (it may contain
secrets): only a short summary and its SHA-256 are kept by default, while blocked
or suspicious events can record a redacted, length-capped copy for forensics.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import time
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Any, Iterator, Protocol

GENESIS = "0" * 64


def canonical(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def entry_hash(prev: str, body: dict[str, Any]) -> str:
    return hashlib.sha256((prev + canonical(body)).encode("utf-8")).hexdigest()


class Anchor(Protocol):
    name: str

    def publish(self, seq: int, digest: str) -> None: ...


class FileAnchor:
    """Append-only anchor file. Put it somewhere the agent cannot write for real protection."""

    name = "file"

    def __init__(self, path: str):
        self.path = path

    def publish(self, seq: int, digest: str) -> None:
        os.makedirs(os.path.dirname(self.path) or ".", exist_ok=True)
        with open(self.path, "a", encoding="utf-8") as fh:
            fh.write(canonical({"seq": seq, "hash": digest, "ts": time.time()}) + "\n")

    def read(self) -> dict[int, str]:
        out: dict[int, str] = {}
        if not os.path.exists(self.path):
            return out
        with open(self.path, "r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if line:
                    rec = json.loads(line)
                    out[int(rec["seq"])] = rec["hash"]
        return out


class WindowsEventLogAnchor:
    """Writes the head hash to the Windows Application event log (source 'AIGuard').

    Verify manually with:
        wevtutil qe Application /q:"*[System[Provider[@Name='AIGuard']]]" /f:text /c:5 /rd:true
    """

    name = "windows_eventlog"

    def publish(self, seq: int, digest: str) -> None:
        if os.name != "nt":
            return
        import ctypes
        from ctypes import wintypes

        advapi = ctypes.windll.advapi32
        advapi.RegisterEventSourceW.restype = wintypes.HANDLE
        handle = advapi.RegisterEventSourceW(None, "AIGuard")
        if not handle:
            raise OSError("RegisterEventSourceW failed")
        try:
            msg = ctypes.c_wchar_p(f"AIGuard audit anchor seq={seq} hash={digest}")
            strings = (ctypes.c_wchar_p * 1)(msg)
            ok = advapi.ReportEventW(handle, 0x0004, 0, 1000, None, 1, 0, strings, None)
            if not ok:
                raise OSError("ReportEventW failed")
        finally:
            advapi.DeregisterEventSource(handle)


@contextmanager
def _locked(path: str) -> Iterator[None]:
    lock_path = path + ".lock"
    os.makedirs(os.path.dirname(lock_path) or ".", exist_ok=True)
    fh = open(lock_path, "a+b")
    try:
        if os.name == "nt":
            import msvcrt

            for _ in range(200):
                try:
                    fh.seek(0)
                    msvcrt.locking(fh.fileno(), msvcrt.LK_NBLCK, 1)
                    break
                except OSError:
                    time.sleep(0.01)
            else:
                raise TimeoutError(f"cannot lock {lock_path}")
            try:
                yield
            finally:
                fh.seek(0)
                msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)
        else:
            import fcntl

            fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
    finally:
        fh.close()


def _last_entry(path: str) -> dict[str, Any] | None:
    if not os.path.exists(path) or os.path.getsize(path) == 0:
        return None
    with open(path, "rb") as fh:
        fh.seek(0, os.SEEK_END)
        size = fh.tell()
        block = min(size, 65536)
        fh.seek(size - block)
        lines = fh.read().splitlines()
    for raw in reversed(lines):
        if raw.strip():
            return json.loads(raw.decode("utf-8"))
    return None


class AuditLog:
    def __init__(self, path: str, anchors: list[Anchor] | None = None, anchor_every: int = 50):
        self.path = path
        self.anchors = anchors or []
        self.anchor_every = max(1, anchor_every)

    def append(self, record: dict[str, Any]) -> dict[str, Any]:
        with _locked(self.path):
            last = _last_entry(self.path)
            seq = (last["seq"] + 1) if last else 1
            prev = last["hash"] if last else GENESIS
            body = {"seq": seq, "ts": round(time.time(), 3), "prev": prev, **record}
            body["hash"] = entry_hash(prev, {k: v for k, v in body.items() if k != "hash"})
            with open(self.path, "a", encoding="utf-8") as fh:
                fh.write(canonical(body) + "\n")
                fh.flush()
                os.fsync(fh.fileno())
            if seq % self.anchor_every == 0 or seq == 1:
                for anchor in self.anchors:
                    anchor.publish(seq, body["hash"])
            return body


@dataclass
class VerifyResult:
    ok: bool
    entries: int
    error: str = ""
    line: int = 0


def verify_log(path: str, anchor_file: str | None = None) -> VerifyResult:
    if not os.path.exists(path):
        return VerifyResult(True, 0, "log does not exist yet")
    prev, count = GENESIS, 0
    hashes: dict[int, str] = {}
    with open(path, "r", encoding="utf-8") as fh:
        for lineno, line in enumerate(fh, 1):
            if not line.strip():
                continue
            try:
                entry = json.loads(line)
            except json.JSONDecodeError:
                return VerifyResult(False, count, "unparseable line", lineno)
            count += 1
            if entry.get("seq") != count:
                return VerifyResult(False, count, f"sequence gap: expected {count}, got {entry.get('seq')}", lineno)
            if entry.get("prev") != prev:
                return VerifyResult(False, count, "prev hash does not match previous entry", lineno)
            expected = entry_hash(prev, {k: v for k, v in entry.items() if k != "hash"})
            if entry.get("hash") != expected:
                return VerifyResult(False, count, "entry content was modified (hash mismatch)", lineno)
            prev = entry["hash"]
            hashes[count] = prev
    if anchor_file:
        for seq, digest in sorted(FileAnchor(anchor_file).read().items()):
            if seq > count:
                return VerifyResult(False, count, f"log truncated: anchor seq {seq} beyond last entry {count}")
            if hashes.get(seq) != digest:
                return VerifyResult(False, count, f"chain rewritten: entry {seq} does not match its anchor", seq)
    return VerifyResult(True, count)


def summarize_input(tool_name: str, tool_input: Any) -> tuple[str, str]:
    """Return (short safe summary, sha256 of full input)."""
    digest = hashlib.sha256(canonical(tool_input).encode("utf-8")).hexdigest()
    summary = ""
    if isinstance(tool_input, dict):
        for key in ("file_path", "notebook_path", "path", "url", "pattern"):
            if key in tool_input and isinstance(tool_input[key], str):
                summary = f"{key}={tool_input[key][:200]}"
                break
        else:
            cmd = tool_input.get("command")
            if isinstance(cmd, str):
                summary = "command=" + cmd[:120] + ("…" if len(cmd) > 120 else "")
    return summary, digest


_SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"),
        "[REDACTED_PRIVATE_KEY]",
    ),
    (re.compile(r"\bsk-(?:ant-|proj-)?[A-Za-z0-9_-]{16,}\b"), "[REDACTED_KEY]"),
    (re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b"), "[REDACTED_TOKEN]"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "[REDACTED_AWS_KEY]"),
    (re.compile(r"(?i)\b(Bearer\s+)[A-Za-z0-9._~+/=-]{12,}"), r"\1[REDACTED]"),
    (re.compile(r"(https?://[^/\s:@]+:)([^/\s@]+)(@)"), r"\1[REDACTED]\3"),
    (
        re.compile(
            r"(?i)\b(password|passwd|pwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token|private[_-]?key)"
            r"(\s*[=:]\s*)(['\"]?)([^\s'\",;&|]{6,})\3"
        ),
        r"\1\2\3[REDACTED]\3",
    ),
)
_SENSITIVE_KEY_RE = re.compile(r"(?i)(password|passwd|secret|token|api[_-]?key|authorization|private[_-]?key)")


def redact_text(text: str) -> str:
    """Mask common credentials / tokens inside a string."""
    out = text
    for pat, repl in _SECRET_PATTERNS:
        out = pat.sub(repl, out)
    return out


def redact_input(tool_input: Any, max_chars: int = 4096) -> Any:
    """Return a redacted, length-capped copy of ``tool_input`` safe for audit logging."""
    budget = [max(64, int(max_chars))]

    def _cap_str(s: str) -> str:
        s = redact_text(s)
        rem = budget[0]
        if rem <= 0:
            return "…[truncated]"
        if len(s) > rem:
            budget[0] = 0
            return s[:rem] + "…[truncated]"
        budget[0] -= len(s)
        return s

    def _walk(val: Any) -> Any:
        if isinstance(val, str):
            return _cap_str(val)
        if isinstance(val, dict):
            out: dict[str, Any] = {}
            for k, v in val.items():
                ks = str(k)
                if _SENSITIVE_KEY_RE.search(ks) and isinstance(v, str) and v:
                    out[ks] = "[REDACTED]"
                else:
                    out[ks] = _walk(v)
            return out
        if isinstance(val, list):
            return [_walk(x) for x in val[:50]]
        if isinstance(val, (int, float, bool)) or val is None:
            return val
        return _cap_str(str(val))

    return _walk(tool_input)
