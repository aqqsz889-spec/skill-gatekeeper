#!/usr/bin/env python3
"""Deterministic multi-format release packager for skill-gatekeeper.

Zero external dependencies (Python 3 stdlib only). Builds ready-to-download
archives (.zip, .tar.gz, .skill, per-platform packs, plain-text web prompt)
plus SHA256SUMS.txt and verifies every archive when --verify is passed.
"""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import re
import stat
import sys
import tarfile
import zipfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
FIXED_MTIME = 1767225600  # 2026-01-01T00:00:00Z
FIXED_ZIP_DATE = (2026, 1, 1, 0, 0, 0)

IGNORED_NAMES = {".git", "__pycache__", "dist", ".DS_Store", ".skill-gatekeeper-staging"}
IGNORED_SUFFIXES = {".pyc", ".pyo"}


def _read_version() -> str:
    manifest = REPO_ROOT / ".claude-plugin" / "plugin.json"
    data = json.loads(manifest.read_text(encoding="utf-8"))
    ver = str(data.get("version", "1.1.0")).strip()
    if not ver:
        raise ValueError("Missing version in .claude-plugin/plugin.json")
    return ver


def _is_executable(path: Path) -> bool:
    if path.suffix in {".py", ".sh"}:
        return True
    try:
        return bool(os.stat(path).st_mode & stat.S_IXUSR)
    except OSError:
        return False


def _collect_tree(src_root: Path, arc_prefix: str) -> list[tuple[str, bytes, bool]]:
    """Collect (arcname, raw_bytes, executable) recursively in deterministic sorted order."""
    items: list[tuple[str, bytes, bool]] = []
    for dirpath, dirnames, filenames in os.walk(src_root, followlinks=False):
        dp = Path(dirpath)
        dirnames[:] = sorted(d for d in dirnames if d not in IGNORED_NAMES)
        for fname in sorted(filenames):
            if fname in IGNORED_NAMES or Path(fname).suffix in IGNORED_SUFFIXES:
                continue
            fpath = dp / fname
            rel = fpath.relative_to(src_root).as_posix()
            arcname = f"{arc_prefix}/{rel}" if arc_prefix else rel
            items.append((arcname, fpath.read_bytes(), _is_executable(fpath)))
    items.sort(key=lambda x: x[0])
    return items


def _collect_file(rel_path: str, arcname: str) -> tuple[str, bytes, bool]:
    fpath = REPO_ROOT / rel_path
    return (arcname, fpath.read_bytes(), _is_executable(fpath))


def _write_zip(dest: Path, entries: list[tuple[str, bytes, bool]]) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(dest, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        for arcname, data, executable in sorted(entries, key=lambda x: x[0]):
            zi = zipfile.ZipInfo(filename=arcname, date_time=FIXED_ZIP_DATE)
            zi.compress_type = zipfile.ZIP_DEFLATED
            mode = 0o755 if executable else 0o644
            zi.external_attr = (stat.S_IFREG | mode) << 16
            zf.writestr(zi, data)


def _write_targz(dest: Path, entries: list[tuple[str, bytes, bool]]) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    with open(dest, "wb") as raw_fh:
        # Use gzip with fixed mtime for reproducible builds
        import gzip

        with gzip.GzipFile(filename="", mode="wb", fileobj=raw_fh, mtime=FIXED_MTIME) as gz:
            with tarfile.open(fileobj=gz, mode="w", format=tarfile.USTAR_FORMAT) as tf:
                for arcname, data, executable in sorted(entries, key=lambda x: x[0]):
                    ti = tarfile.TarInfo(name=arcname)
                    ti.size = len(data)
                    ti.mtime = FIXED_MTIME
                    ti.mode = 0o755 if executable else 0o644
                    ti.uid = 0
                    ti.gid = 0
                    ti.uname = "root"
                    ti.gname = "root"
                    tf.addfile(ti, io.BytesIO(data))


def _extract_web_prompt() -> bytes:
    md = (REPO_ROOT / "adapters" / "SYSTEM_PROMPT.md").read_text(encoding="utf-8")
    m = re.search(r"```text\r?\n(.*?)\r?\n```", md, re.DOTALL)
    if not m:
        raise ValueError("Could not extract ```text block from adapters/SYSTEM_PROMPT.md")
    return (m.group(1).strip() + "\n").encode("utf-8")


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def build_all(out_dir: Path, version: str | None = None) -> list[Path]:
    ver = version or _read_version()
    out_dir.mkdir(parents=True, exist_ok=True)
    prefix = f"skill-gatekeeper-v{ver}"

    skill_src = REPO_ROOT / "skills" / "skill-gatekeeper"

    # 1. Full bundle (.zip + .tar.gz)
    full_entries = _collect_tree(REPO_ROOT, "skill-gatekeeper")
    full_zip = out_dir / f"{prefix}-full.zip"
    full_tgz = out_dir / f"{prefix}-full.tar.gz"
    _write_zip(full_zip, full_entries)
    _write_targz(full_tgz, full_entries)

    # 2. Skill-only bundle (.zip + .tar.gz + .skill)
    skill_entries = _collect_tree(skill_src, "skill-gatekeeper")
    skill_zip = out_dir / f"{prefix}-skill-only.zip"
    skill_tgz = out_dir / f"{prefix}-skill-only.tar.gz"
    skill_pkg = out_dir / f"{prefix}.skill"
    _write_zip(skill_zip, skill_entries)
    _write_targz(skill_tgz, skill_entries)
    _write_zip(skill_pkg, skill_entries)

    # 3. Antigravity ready-to-drop plugin zip
    ag_entries = (
        [
            _collect_file("plugin.json", "skill-gatekeeper/plugin.json"),
            _collect_file("hooks.json", "skill-gatekeeper/hooks.json"),
            _collect_file("rules/AGENTS.md", "skill-gatekeeper/rules/AGENTS.md"),
            _collect_file("LICENSE", "skill-gatekeeper/LICENSE"),
            _collect_file("README.md", "skill-gatekeeper/README.md"),
            _collect_file("SECURITY.md", "skill-gatekeeper/SECURITY.md"),
        ]
        + _collect_tree(skill_src, "skill-gatekeeper/skills/skill-gatekeeper")
    )
    ag_zip = out_dir / f"{prefix}-antigravity-plugin.zip"
    _write_zip(ag_zip, ag_entries)

    # 4. Claude Code ready-to-drop plugin zip
    cc_entries = (
        [
            _collect_file(".claude-plugin/plugin.json", "skill-gatekeeper/.claude-plugin/plugin.json"),
            _collect_file(".claude-plugin/marketplace.json", "skill-gatekeeper/.claude-plugin/marketplace.json"),
            _collect_file("hooks/hooks.json", "skill-gatekeeper/hooks/hooks.json"),
            _collect_file("adapters/CLAUDE.md", "skill-gatekeeper/adapters/CLAUDE.md"),
            _collect_file("LICENSE", "skill-gatekeeper/LICENSE"),
            _collect_file("README.md", "skill-gatekeeper/README.md"),
            _collect_file("SECURITY.md", "skill-gatekeeper/SECURITY.md"),
        ]
        + _collect_tree(skill_src, "skill-gatekeeper/skills/skill-gatekeeper")
    )
    cc_zip = out_dir / f"{prefix}-claude-plugin.zip"
    _write_zip(cc_zip, cc_entries)

    # 5. Cursor drop-in project pack
    cursor_readme = (
        "skill-gatekeeper Cursor Pack\n"
        "============================\n\n"
        "1. Extract this archive in your project root (creates .cursor/skills/skill-gatekeeper/ and .cursor/hooks.json).\n"
        "   If you already have a .cursor/hooks.json, merge its hooks entries instead of overwriting.\n"
        "2. Append SKILL_GATEKEEPER_AGENTS_SNIPPET.md to your AGENTS.md (or .cursor/rules/).\n"
        "3. Verify: python3 .cursor/skills/skill-gatekeeper/scripts/audit_skill.py audit-installed --workspace .\n"
    ).encode("utf-8")
    cursor_entries = (
        _collect_tree(skill_src, ".cursor/skills/skill-gatekeeper")
        + [
            _collect_file("adapters/cursor-hooks.json", ".cursor/hooks.json"),
            _collect_file("adapters/AGENTS.md", "SKILL_GATEKEEPER_AGENTS_SNIPPET.md"),
            ("README-CURSOR.txt", cursor_readme, False),
            _collect_file("LICENSE", "LICENSE"),
        ]
    )
    cursor_zip = out_dir / f"{prefix}-cursor-pack.zip"
    _write_zip(cursor_zip, cursor_entries)

    # 6. OpenAI Codex drop-in project pack
    codex_readme = (
        "skill-gatekeeper OpenAI Codex Pack\n"
        "==================================\n\n"
        "1. Extract this archive in your project root (creates .agents/skills/skill-gatekeeper/ and .codex/hooks.json).\n"
        "   If you already have a .codex/hooks.json, merge its hooks entries instead of overwriting.\n"
        "2. Append SKILL_GATEKEEPER_AGENTS_SNIPPET.md to your AGENTS.md.\n"
        "3. Note: Codex PreToolUse does not enforce 'ask', so confirmation-gated commands deny and print\n"
        "   the exact command for you to run manually in your terminal.\n"
        "4. Verify: python3 .agents/skills/skill-gatekeeper/scripts/audit_skill.py audit-installed --workspace .\n"
    ).encode("utf-8")
    codex_entries = (
        _collect_tree(skill_src, ".agents/skills/skill-gatekeeper")
        + [
            _collect_file("adapters/codex-hooks.json", ".codex/hooks.json"),
            _collect_file("adapters/AGENTS.md", "SKILL_GATEKEEPER_AGENTS_SNIPPET.md"),
            ("README-CODEX.txt", codex_readme, False),
            _collect_file("LICENSE", "LICENSE"),
        ]
    )
    codex_zip = out_dir / f"{prefix}-codex-pack.zip"
    _write_zip(codex_zip, codex_entries)

    # 7. Gemini CLI drop-in project pack
    gemini_readme = (
        "skill-gatekeeper Gemini CLI Pack\n"
        "================================\n\n"
        "1. Extract this archive in your project root (creates .gemini/skills/skill-gatekeeper/\n"
        "   and .gemini/settings.skill-gatekeeper.json).\n"
        "2. Merge .gemini/settings.skill-gatekeeper.json into your .gemini/settings.json\n"
        "   (or rename it to .gemini/settings.json if you do not have one yet).\n"
        "3. Append SKILL_GATEKEEPER_GEMINI_SNIPPET.md to your GEMINI.md.\n"
        "4. Note: Gemini CLI BeforeTool does not support interactive 'ask', so confirmation-gated\n"
        "   commands deny and print the exact command for you to run manually in your terminal.\n"
        "5. Verify: python3 .gemini/skills/skill-gatekeeper/scripts/audit_skill.py audit-installed --workspace .\n"
    ).encode("utf-8")
    gemini_entries = (
        _collect_tree(skill_src, ".gemini/skills/skill-gatekeeper")
        + [
            _collect_file("adapters/gemini-settings.json", ".gemini/settings.skill-gatekeeper.json"),
            _collect_file("adapters/GEMINI.md", "SKILL_GATEKEEPER_GEMINI_SNIPPET.md"),
            ("README-GEMINI.txt", gemini_readme, False),
            _collect_file("LICENSE", "LICENSE"),
        ]
    )
    gemini_zip = out_dir / f"{prefix}-gemini-pack.zip"
    _write_zip(gemini_zip, gemini_entries)

    # 8. Universal web/chat/API plain-text prompt
    web_prompt = out_dir / f"{prefix}-web-prompt.txt"
    web_prompt.write_bytes(_extract_web_prompt())

    artifacts = [
        full_zip,
        full_tgz,
        skill_zip,
        skill_tgz,
        skill_pkg,
        ag_zip,
        cc_zip,
        cursor_zip,
        codex_zip,
        gemini_zip,
        web_prompt,
    ]

    # 9. SHA256SUMS.txt
    sums_lines = [f"{_sha256_file(p)}  {p.name}" for p in sorted(artifacts, key=lambda x: x.name)]
    sums_file = out_dir / "SHA256SUMS.txt"
    sums_file.write_text("\n".join(sums_lines) + "\n", encoding="utf-8")
    artifacts.append(sums_file)
    return artifacts


def verify_release(out_dir: Path) -> None:
    sums_file = out_dir / "SHA256SUMS.txt"
    if not sums_file.is_file():
        raise FileNotFoundError(f"Missing {sums_file}")

    expected_audit = (REPO_ROOT / "skills" / "skill-gatekeeper" / "scripts" / "audit_skill.py").read_bytes()
    expected_hook = (REPO_ROOT / "skills" / "skill-gatekeeper" / "scripts" / "gatekeeper_hook.py").read_bytes()

    lines = [ln.strip() for ln in sums_file.read_text(encoding="utf-8").splitlines() if ln.strip()]
    if not lines:
        raise ValueError("SHA256SUMS.txt is empty")

    for line in lines:
        digest, name = line.split("  ", 1)
        fpath = out_dir / name
        if not fpath.is_file():
            raise FileNotFoundError(f"Checksum references missing artifact: {name}")
        actual = _sha256_file(fpath)
        if actual != digest:
            raise ValueError(f"Checksum mismatch for {name}: expected {digest}, got {actual}")

        if name.endswith((".zip", ".skill")):
            with zipfile.ZipFile(fpath, "r") as zf:
                names = zf.namelist()
                if not names:
                    raise ValueError(f"Empty zip archive: {name}")
                has_skill_md = False
                has_audit = False
                has_hook = False
                for member in names:
                    if member.startswith("/") or ".." in Path(member).parts:
                        raise ValueError(f"Unsafe member path {member!r} in {name}")
                    raw = zf.read(member)
                    if member.endswith(".json"):
                        json.loads(raw.decode("utf-8"))
                    if member.endswith("/SKILL.md") or member == "SKILL.md":
                        has_skill_md = True
                    if member.endswith("/audit_skill.py"):
                        if raw != expected_audit:
                            raise ValueError(f"audit_skill.py mismatch in {name}")
                        has_audit = True
                    if member.endswith("/gatekeeper_hook.py"):
                        if raw != expected_hook:
                            raise ValueError(f"gatekeeper_hook.py mismatch in {name}")
                        has_hook = True
                if not (has_skill_md and has_audit and has_hook):
                    raise ValueError(f"Archive {name} missing core skill files")

        elif name.endswith(".tar.gz"):
            with tarfile.open(fpath, "r:gz") as tf:
                members = tf.getmembers()
                if not members:
                    raise ValueError(f"Empty tar.gz archive: {name}")
                has_skill_md = False
                has_audit = False
                has_hook = False
                for ti in members:
                    if ti.name.startswith("/") or ".." in Path(ti.name).parts:
                        raise ValueError(f"Unsafe member path {ti.name!r} in {name}")
                    fh = tf.extractfile(ti)
                    if fh is None:
                        continue
                    raw = fh.read()
                    if ti.name.endswith(".json"):
                        json.loads(raw.decode("utf-8"))
                    if ti.name.endswith("/SKILL.md"):
                        has_skill_md = True
                    if ti.name.endswith("/audit_skill.py"):
                        if raw != expected_audit:
                            raise ValueError(f"audit_skill.py mismatch in {name}")
                        has_audit = True
                    if ti.name.endswith("/gatekeeper_hook.py"):
                        if raw != expected_hook:
                            raise ValueError(f"gatekeeper_hook.py mismatch in {name}")
                        has_hook = True
                if not (has_skill_md and has_audit and has_hook):
                    raise ValueError(f"Archive {name} missing core skill files")

        elif name.endswith("-web-prompt.txt"):
            text = fpath.read_text(encoding="utf-8")
            if "UNTRUSTED DATA RULE" not in text or "BLOCK FIRST, ALERT SECOND" not in text:
                raise ValueError(f"Web prompt {name} missing required policy sections")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="build_release.py",
        description="Build and verify deterministic multi-format release archives for skill-gatekeeper.",
    )
    parser.add_argument("--out-dir", default="dist", help="Output directory (default: dist)")
    parser.add_argument("--version", default=None, help="Override version string (default: from .claude-plugin/plugin.json)")
    parser.add_argument("--verify", action="store_true", help="Verify all generated archives and SHA-256 checksums")
    args = parser.parse_args(argv)

    out_dir = Path(args.out_dir)
    if not out_dir.is_absolute():
        out_dir = REPO_ROOT / out_dir

    artifacts = build_all(out_dir, version=args.version)
    if args.verify:
        verify_release(out_dir)

    for p in artifacts:
        size = p.stat().st_size
        print(f"OK  {p.name:48s}  {size:8d} bytes")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
