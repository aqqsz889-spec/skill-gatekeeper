#!/usr/bin/env python3
"""Quote-aware POSIX shell and PowerShell parsing helpers for gatekeeper_hook.py.

Zero external dependencies (Python 3.8+ standard library only). Pure functions
with no side effects, designed for deterministic hook inspection and unit testing.
"""

from __future__ import annotations

import base64
import re
from pathlib import Path

POSIX_SHELL_INTERPRETERS = {"sh", "bash", "zsh", "dash", "ksh"}
POWERSHELL_INTERPRETERS = {"powershell", "powershell.exe", "pwsh", "pwsh.exe"}
CMD_INTERPRETERS = {"cmd", "cmd.exe"}
SHELL_INTERPRETERS = POSIX_SHELL_INTERPRETERS | POWERSHELL_INTERPRETERS | CMD_INTERPRETERS

INTERPRETERS = SHELL_INTERPRETERS | {
    "python",
    "python3",
    "python.exe",
    "python3.exe",
    "py",
    "py.exe",
    "node",
    "node.exe",
    "deno",
    "bun",
    "ruby",
    "perl",
    "php",
    "lua",
    "rscript",
    "source",
    ".",
}

WRAPPER_CMDS = {"command", "nohup", "time", "nice", "sudo"}

# PowerShell cmdlets normalized to lowercase for case-insensitive matching
PS_WRITE_CMDS = {"set-content", "add-content", "out-file", "new-item", "sc", "ac"}
PS_COPY_MOVE_CMDS = {"copy-item", "move-item", "cpi", "mi"}
PS_FETCH_CMDS = {"invoke-webrequest", "iwr", "invoke-restmethod", "irm", "start-bitstransfer"}
PS_EXTRACT_CMDS = {"expand-archive"}
PS_REMOVE_CMDS = {"remove-item", "ri", "del", "erase"}
PS_CD_CMDS = {"set-location", "sl", "chdir"}
PS_READ_ONLY_CMDS = {
    "get-content",
    "gc",
    "type",
    "get-childitem",
    "gci",
    "dir",
    "get-item",
    "gi",
    "get-filehash",
    "select-string",
    "sls",
    "get-location",
    "gl",
    "write-output",
    "write-host",
}


def has_unquoted_shell_meta(cmd: str) -> bool:
    """Return True if cmd contains shell control, redirection, or command substitution syntax."""
    in_single = False
    in_double = False
    i = 0
    n = len(cmd)
    while i < n:
        ch = cmd[i]
        if in_single:
            if ch == "'":
                in_single = False
            i += 1
            continue
        if in_double:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == '"':
                in_double = False
                i += 1
                continue
            if ch == "`" or (ch == "$" and i + 1 < n and cmd[i + 1] == "("):
                return True
            i += 1
            continue
        if ch == "\\" and i + 1 < n:
            i += 2
            continue
        if ch == "'":
            in_single = True
            i += 1
            continue
        if ch == '"':
            in_double = True
            i += 1
            continue
        if ch in ";|&><`\r\n":
            return True
        if ch == "$" and i + 1 < n and cmd[i + 1] == "(":
            return True
        i += 1
    return False


def split_shell_segments(cmd: str) -> list[str]:
    """Split a shell command on unquoted &&, ||, ;, |, &, and newlines (respecting quotes)."""
    segments: list[str] = []
    buf: list[str] = []
    in_single = False
    in_double = False
    i = 0
    n = len(cmd)
    while i < n:
        ch = cmd[i]
        if in_single:
            buf.append(ch)
            if ch == "'":
                in_single = False
            i += 1
            continue
        if in_double:
            buf.append(ch)
            if ch == "\\" and i + 1 < n:
                buf.append(cmd[i + 1])
                i += 2
                continue
            if ch == '"':
                in_double = False
            i += 1
            continue
        if ch == "\\" and i + 1 < n:
            buf.append(ch)
            buf.append(cmd[i + 1])
            i += 2
            continue
        if ch == "'":
            in_single = True
            buf.append(ch)
            i += 1
            continue
        if ch == '"':
            in_double = True
            buf.append(ch)
            i += 1
            continue
        # Preserve &> / &>> / >&fd redirections without splitting on '&'
        if ch == "&" and i + 1 < n and cmd[i + 1] == ">":
            buf.append("&>")
            i += 2
            continue
        if ch == ">" and i + 1 < n and cmd[i + 1] == "&":
            buf.append(">&")
            i += 2
            continue
        if ch in ";\r\n":
            seg = "".join(buf).strip()
            if seg:
                segments.append(seg)
            buf = []
            i += 1
            continue
        if ch in "|&":
            seg = "".join(buf).strip()
            if seg:
                segments.append(seg)
            buf = []
            if i + 1 < n and cmd[i + 1] == ch:
                i += 2
            else:
                i += 1
            continue
        buf.append(ch)
        i += 1
    tail = "".join(buf).strip()
    if tail:
        segments.append(tail)
    return segments


def extract_unquoted_redirections(seg: str) -> list[str]:
    """Return output destination paths targeted by unquoted >, >>, >|, &>, &>> redirections."""
    seg = normalize_win_path_separators(seg)
    targets: list[str] = []
    in_single = False
    in_double = False
    i = 0
    n = len(seg)
    while i < n:
        ch = seg[i]
        if in_single:
            if ch == "'":
                in_single = False
            i += 1
            continue
        if in_double:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == '"':
                in_double = False
            i += 1
            continue
        if ch == "\\" and i + 1 < n:
            i += 2
            continue
        if ch == "'":
            in_single = True
            i += 1
            continue
        if ch == '"':
            in_double = True
            i += 1
            continue
        if ch == ">" or (ch == "&" and i + 1 < n and seg[i + 1] == ">"):
            if ch == "&":
                i += 2
            else:
                i += 1
            if i < n and seg[i] in (">", "|"):
                i += 1
            if i < n and seg[i] == "&":
                i += 1
                while i < n and not seg[i].isspace():
                    i += 1
                continue
            while i < n and seg[i].isspace():
                i += 1
            word: list[str] = []
            ws_single = False
            ws_double = False
            while i < n:
                c = seg[i]
                if ws_single:
                    if c == "'":
                        ws_single = False
                    else:
                        word.append(c)
                    i += 1
                    continue
                if ws_double:
                    if c == "\\" and i + 1 < n:
                        word.append(seg[i + 1])
                        i += 2
                        continue
                    if c == '"':
                        ws_double = False
                    else:
                        word.append(c)
                    i += 1
                    continue
                if c.isspace() or c in ";|&><":
                    break
                if c == "\\" and i + 1 < n:
                    word.append(seg[i + 1])
                    i += 2
                    continue
                if c == "'":
                    ws_single = True
                    i += 1
                    continue
                if c == '"':
                    ws_double = True
                    i += 1
                    continue
                word.append(c)
                i += 1
            dest = "".join(word).strip()
            if dest and dest.lower() not in ("/dev/null", "$null", "nul") and not dest.startswith("&"):
                targets.append(dest)
            continue
        i += 1
    return targets


def extract_command_substitutions(cmd: str) -> list[str]:
    """Extract inner commands from $(...) and backtick substitutions (outside single quotes)."""
    subs: list[str] = []
    in_single = False
    in_double = False
    i = 0
    n = len(cmd)
    while i < n:
        ch = cmd[i]
        if in_single:
            if ch == "'":
                in_single = False
            i += 1
            continue
        if ch == "\\" and i + 1 < n:
            i += 2
            continue
        if not in_double and ch == "'":
            in_single = True
            i += 1
            continue
        if ch == '"':
            in_double = not in_double
            i += 1
            continue
        if ch == "$" and i + 1 < n and cmd[i + 1] == "(":
            start = i + 2
            depth = 1
            j = start
            sub_s = False
            sub_d = False
            while j < n and depth > 0:
                c = cmd[j]
                if sub_s:
                    if c == "'":
                        sub_s = False
                    j += 1
                    continue
                if c == "\\" and j + 1 < n:
                    j += 2
                    continue
                if not sub_d and c == "'":
                    sub_s = True
                elif c == '"':
                    sub_d = not sub_d
                elif not sub_d:
                    if c == "(":
                        depth += 1
                    elif c == ")":
                        depth -= 1
                j += 1
            inner = cmd[start : j - 1 if depth == 0 else j].strip()
            if inner:
                subs.append(inner)
            i = j
            continue
        if ch == "`":
            start = i + 1
            j = start
            while j < n:
                if cmd[j] == "\\" and j + 1 < n:
                    j += 2
                    continue
                if cmd[j] == "`":
                    break
                j += 1
            inner = cmd[start:j].strip()
            if inner:
                subs.append(inner)
            i = j + 1 if j < n else n
            continue
        i += 1
    return subs


def strip_shell_wrappers(tokens: list[str]) -> list[str]:
    """Strip leading VAR=val assignments and simple wrappers (env, command, nohup, time, nice, sudo)."""
    idx = 0
    n = len(tokens)
    while idx < n:
        tok = tokens[idx]
        if re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", tok):
            idx += 1
            continue
        base = Path(tok).name.lower()
        if base == "env":
            idx += 1
            while idx < n:
                t = tokens[idx]
                if t in ("-u", "--unset", "-C", "--chdir") and idx + 1 < n:
                    idx += 2
                elif t.startswith("-") or re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", t):
                    idx += 1
                else:
                    break
            continue
        if base in WRAPPER_CMDS:
            idx += 1
            while idx < n and tokens[idx].startswith("-"):
                flag = tokens[idx]
                idx += 1
                if base == "sudo" and flag in ("-u", "-g", "-C", "-h", "-p", "-r", "-t") and idx < n:
                    idx += 1
                elif base == "nice" and flag == "-n" and idx < n:
                    idx += 1
            continue
        break
    return tokens[idx:]


def is_audit_script_tokens(tokens: list[str]) -> tuple[bool, str | None]:
    """Return (is_audit_skill_invocation, subcommand) for a single shell segment."""
    if not tokens:
        return False, None
    idx = 0
    base = Path(tokens[0]).name.lower()
    if base in ("python", "python3", "python.exe", "python3.exe", "py", "py.exe"):
        if len(tokens) < 2:
            return False, None
        idx = 1
        while idx < len(tokens) and tokens[idx].startswith("-") and tokens[idx] not in ("-c", "-m"):
            if tokens[idx] in ("-W", "-X") and idx + 1 < len(tokens):
                idx += 2
                continue
            idx += 1
        if idx >= len(tokens):
            return False, None
        if tokens[idx] in ("-c", "-m"):
            return False, None
    if Path(tokens[idx]).name == "audit_skill.py":
        subcmd = tokens[idx + 1] if idx + 1 < len(tokens) else None
        return True, subcmd
    return False, None


def extract_approve_details(tokens: list[str], subcmd: str) -> tuple[str, str]:
    sub_idx = tokens.index(subcmd)
    skill_name = "<unknown>"
    digest = "<not specified>"
    i = sub_idx + 1
    while i < len(tokens):
        tok = tokens[i]
        if tok == "--hash" and i + 1 < len(tokens):
            digest = tokens[i + 1]
            i += 2
            continue
        if tok.startswith("--hash="):
            digest = tok.split("=", 1)[1]
            i += 1
            continue
        if tok == "--reason" and i + 1 < len(tokens):
            i += 2
            continue
        if tok.startswith("--reason="):
            i += 1
            continue
        if not tok.startswith("-") and skill_name == "<unknown>":
            skill_name = tok
        i += 1
    return skill_name, digest


def extract_shell_c_payload(tokens: list[str]) -> str | None:
    """For `sh/bash/zsh -c`, `pwsh/powershell -Command`, or `cmd /c`, return inner command."""
    if not tokens:
        return None
    base = Path(tokens[0]).name.lower()
    if base in CMD_INTERPRETERS:
        for i, tok in enumerate(tokens[1:], start=1):
            low = tok.lower()
            if low in ("/c", "/k"):
                return " ".join(tokens[i + 1 :]) if i + 1 < len(tokens) else ""
        return None
    if base in POWERSHELL_INTERPRETERS:
        i = 1
        n = len(tokens)
        while i < n:
            low = tokens[i].lower()
            if low in ("-command", "-c"):
                return " ".join(tokens[i + 1 :]) if i + 1 < n else ""
            if low in ("-executionpolicy", "-ep", "-windowstyle", "-w", "-workingdirectory", "-wd") and i + 1 < n:
                i += 2
                continue
            if low.startswith("-"):
                i += 1
                continue
            break
        return None

    i = 1
    n = len(tokens)
    while i < n:
        tok = tokens[i]
        if tok == "--":
            break
        if tok == "-c":
            return tokens[i + 1] if i + 1 < n else ""
        if tok.startswith("-") and not tok.startswith("--") and len(tok) > 1:
            if "c" in tok[1:]:
                return tokens[i + 1] if i + 1 < n else ""
            if tok in ("-o", "+o") and i + 1 < n:
                i += 2
                continue
            i += 1
            continue
        break
    return None


def extract_powershell_encoded_command(tokens: list[str]) -> tuple[bool, str]:
    """Return (has_encoded_flag, decoded_text_or_empty) for pwsh/powershell -EncodedCommand."""
    if not tokens or Path(tokens[0]).name.lower() not in POWERSHELL_INTERPRETERS:
        return False, ""
    i = 1
    n = len(tokens)
    while i < n:
        low = tokens[i].lower()
        if low in ("-encodedcommand", "-enc", "-ec", "-e") and i + 1 < n:
            b64 = tokens[i + 1].strip()
            try:
                raw = base64.b64decode(b64, validate=False)
                # PowerShell uses UTF-16LE for -EncodedCommand; fall back to UTF-8 if odd length
                decoded = raw.decode("utf-16le", errors="replace") if len(raw) % 2 == 0 else raw.decode("utf-8", errors="replace")
                return True, decoded.strip()
            except Exception:
                return True, ""
        i += 1
    return False, ""


def extract_inline_interpreter_code(cmd_name: str, tokens: list[str]) -> str | None:
    """Return inline code string for python -c/-m, node/deno/bun -e, perl/ruby/lua/Rscript -e, php -r, awk."""
    low_cmd = cmd_name.lower()
    if low_cmd in ("python", "python3", "python.exe", "python3.exe", "py", "py.exe"):
        i = 1
        while i < len(tokens):
            tok = tokens[i]
            if tok in ("-c", "-m"):
                return " ".join(tokens[i + 1 :])
            if tok.startswith("-c") and len(tok) > 2:
                return tok[2:] + " " + " ".join(tokens[i + 1 :])
            if tok.startswith("-m") and len(tok) > 2:
                return tok[2:] + " " + " ".join(tokens[i + 1 :])
            if tok in ("-W", "-X") and i + 1 < len(tokens):
                i += 2
                continue
            if not tok.startswith("-"):
                break
            i += 1
        return None
    if low_cmd in ("node", "node.exe", "deno", "bun"):
        for i, tok in enumerate(tokens[1:], start=1):
            if tok in ("-e", "--eval", "-p", "--print"):
                return " ".join(tokens[i + 1 :])
            if tok.startswith("--eval="):
                return tok.split("=", 1)[1]
            if not tok.startswith("-"):
                break
        return None
    if low_cmd in ("perl", "ruby", "lua", "rscript"):
        parts: list[str] = []
        i = 1
        while i < len(tokens):
            tok = tokens[i]
            if tok in ("-e", "-E") and i + 1 < len(tokens):
                parts.append(tokens[i + 1])
                i += 2
                continue
            i += 1
        return " ".join(parts) if parts else None
    if low_cmd == "php":
        for i, tok in enumerate(tokens[1:], start=1):
            if tok == "-r" and i + 1 < len(tokens):
                return " ".join(tokens[i + 1 :])
            if not tok.startswith("-"):
                break
        return None
    if low_cmd in ("awk", "gawk", "mawk", "nawk"):
        # Only inspect inline awk program when not loaded via -f
        i = 1
        while i < len(tokens):
            tok = tokens[i]
            if tok in ("-f", "--file"):
                return None
            if tok in ("-F", "-v") and i + 1 < len(tokens):
                i += 2
                continue
            if tok.startswith("-"):
                i += 1
                continue
            if "system" in tok or ">" in tok or "|" in tok:
                return tok
            return None
    return None


def token_path_candidates(tokens: list[str]) -> list[str]:
    """Yield candidate path values from tokens, including --flag=value, dd of=value, and PowerShell args."""
    out: list[str] = []
    for tok in tokens:
        if "=" in tok and not tok.startswith("=="):
            _, val = tok.split("=", 1)
            if val:
                out.append(val)
        if not tok.startswith("-"):
            out.append(tok)
    return out


def extract_ps_param(tokens: list[str], param_names: set[str]) -> str | None:
    """Extract the value of a PowerShell named parameter (e.g. -Path, -OutFile, -Destination)."""
    i = 1
    n = len(tokens)
    while i < n:
        low = tokens[i].lower()
        if low in param_names and i + 1 < n:
            return tokens[i + 1]
        for pname in param_names:
            if low.startswith(pname + ":"):
                return tokens[i][len(pname) + 1 :]
        i += 1
    return None


_WIN_PATH_TOKEN_RE = re.compile(
    r"(?:[A-Za-z]:\\|(?:~|%USERPROFILE%|\$HOME|\$env:USERPROFILE)?\\?\."
    r"(?:agents|agent|claude|codex|cursor|gemini|github|copilot|windsurf|codeium|skill-gatekeeper)\\|"
    r"(?:_agents|_agent)\\|skills\\|plugins\\|extensions\\)",
    re.IGNORECASE,
)


def normalize_win_path_separators(seg: str) -> str:
    """Convert unquoted Windows path backslashes to forward slashes so shlex.split preserves paths."""
    out: list[str] = []
    in_single = False
    in_double = False
    i = 0
    n = len(seg)
    while i < n:
        ch = seg[i]
        if in_single:
            out.append(ch)
            if ch == "'":
                in_single = False
            i += 1
            continue
        if in_double:
            if ch == "\\" and i + 1 < n:
                nxt = seg[i + 1]
                # Keep quote/escape sequences; normalize path backslashes inside double quotes if path-like
                if nxt in ('"', "\\", "$", "`"):
                    out.append(ch)
                    out.append(nxt)
                    i += 2
                    continue
                out.append("/")
                i += 1
                continue
            out.append(ch)
            if ch == '"':
                in_double = False
            i += 1
            continue
        if ch == "'":
            in_single = True
            out.append(ch)
            i += 1
            continue
        if ch == '"':
            in_double = True
            out.append(ch)
            i += 1
            continue
        if ch == "\\" and i + 1 < n:
            nxt = seg[i + 1]
            # Preserve escaped spaces, quotes, and shell metacharacters; normalize Windows path backslashes
            if nxt.isspace() or nxt in ('"', "'", ";", "|", "&", ">", "<", "$", "`", "\\", "(", ")", "[", "]", "{", "}", "*", "?", "#", "!"):
                out.append(ch)
                out.append(nxt)
                i += 2
                continue
            # Check if we're inside a Windows-style path token
            tail = seg[max(0, i - 40) : min(n, i + 40)]
            if _WIN_PATH_TOKEN_RE.search(tail) or (
                i > 0 and (seg[i - 1].isalnum() or seg[i - 1] in "._-:/") and (nxt.isalnum() or nxt in "._-~")
            ):
                out.append("/")
                i += 1
                continue
        out.append(ch)
        i += 1
    return "".join(out)

