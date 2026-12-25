#!/usr/bin/env python3
"""Offline, zero-dependency auto-detecting installer for skill-gatekeeper.

Supports both one-click interactive setup (--interactive, invoked by the
Windows .bat/.ps1, macOS .command, and Linux .sh launchers) and scriptable
CLI usage (--target auto|all-detected|<platform>, --scope user|project,
--detect, --dry-run, --append-rules, --json).

Makes zero outbound network calls and safely merges existing hook JSON configs.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
SKILL_SRC = REPO_ROOT / "skills" / "skill-gatekeeper"

RULE_START = "<!-- skill-gatekeeper:start -->"
RULE_END = "<!-- skill-gatekeeper:end -->"

TARGETS = (
    "antigravity",
    "claude-code",
    "codex",
    "cursor",
    "gemini-cli",
    "copilot",
    "windsurf",
    "universal",
)

RECOMMENDED_RELEASE_PACK = {
    "antigravity": "skill-gatekeeper-v{ver}-antigravity-plugin.zip",
    "claude-code": "skill-gatekeeper-v{ver}-claude-plugin.zip",
    "codex": "skill-gatekeeper-v{ver}-codex-pack.zip",
    "cursor": "skill-gatekeeper-v{ver}-cursor-pack.zip",
    "gemini-cli": "skill-gatekeeper-v{ver}-gemini-pack.zip",
    "copilot": "skill-gatekeeper-v{ver}-skill-only.zip",
    "windsurf": "skill-gatekeeper-v{ver}-skill-only.zip",
    "universal": "skill-gatekeeper-v{ver}-skill-only.zip",
}


def _configure_utf8_io() -> None:
    for stream in (sys.stdin, sys.stdout, sys.stderr):
        reconf = getattr(stream, "reconfigure", None)
        if callable(reconf):
            try:
                reconf(encoding="utf-8", errors="replace")
            except Exception:
                pass


def _quote_cmd_arg(val: str) -> str:
    """Quote a command argument using double quotes when needed (safe on Windows CMD, PowerShell, and POSIX)."""
    if not val:
        return '""'
    if re.fullmatch(r"[A-Za-z0-9_./:\\@+-]+", val):
        return val
    return '"' + val.replace('"', '\\"') + '"'


def _probe_python_cmd(args: list[str]) -> bool:
    """Verify an interpreter command actually executes Python 3.8+ (avoids Windows Store stubs)."""
    try:
        proc = subprocess.run(
            [*args, "-c", "import sys; raise SystemExit(0 if sys.version_info >= (3, 8) else 1)"],
            capture_output=True,
            timeout=10,
        )
        return proc.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def _resolve_hook_python(scope: str) -> str:
    """Return a Python command string guaranteed to work for hooks on the current OS."""
    if os.name == "nt":
        if scope == "user":
            return _quote_cmd_arg(sys.executable)
        if shutil.which("python") and _probe_python_cmd(["python"]):
            return "python"
        if shutil.which("py") and _probe_python_cmd(["py", "-3"]):
            return "py -3"
        return _quote_cmd_arg(sys.executable)
    return "python3"


def _build_hook_command(hook_script: str, platform_flag: str, scope: str) -> str:
    py_cmd = _resolve_hook_python(scope)
    return f"{py_cmd} {_quote_cmd_arg(hook_script)} --platform {platform_flag}"


def _read_version() -> str:
    try:
        data = json.loads((REPO_ROOT / ".claude-plugin" / "plugin.json").read_text(encoding="utf-8"))
        return str(data.get("version", "1.3.0")).strip() or "1.3.0"
    except (OSError, json.JSONDecodeError):
        return "1.3.0"


def detect_platforms(
    workspace: str | Path = ".",
    include_path_binaries: bool = True,
) -> list[dict[str, Any]]:
    """Detect AI platforms present in workspace, user home directory, or PATH."""
    ws = Path(workspace).resolve()
    home = Path(os.path.expanduser("~")).resolve()
    ver = _read_version()

    checks: list[tuple[str, list[tuple[str, Path]], list[tuple[str, Path]], list[str]]] = [
        (
            "antigravity",
            [
                ("workspace .agents/plugins", ws / ".agents" / "plugins"),
                ("workspace .agent/", ws / ".agent"),
                ("workspace _agents/", ws / "_agents"),
                ("workspace _agent/", ws / "_agent"),
            ],
            [("user ~/.gemini/config/", home / ".gemini" / "config")],
            ["agy"],
        ),
        (
            "claude-code",
            [
                ("workspace .claude/", ws / ".claude"),
                ("workspace CLAUDE.md", ws / "CLAUDE.md"),
            ],
            [("user ~/.claude/", home / ".claude")],
            ["claude"],
        ),
        (
            "codex",
            [("workspace .codex/", ws / ".codex")],
            [("user ~/.codex/", home / ".codex")],
            ["codex"],
        ),
        (
            "cursor",
            [
                ("workspace .cursor/", ws / ".cursor"),
                ("workspace .cursorrules", ws / ".cursorrules"),
            ],
            [("user ~/.cursor/", home / ".cursor")],
            ["cursor"],
        ),
        (
            "gemini-cli",
            [
                ("workspace .gemini/", ws / ".gemini"),
                ("workspace GEMINI.md", ws / "GEMINI.md"),
            ],
            [
                ("user ~/.gemini/settings.json", home / ".gemini" / "settings.json"),
                ("user ~/.gemini/extensions/", home / ".gemini" / "extensions"),
                ("user ~/.gemini/skills/", home / ".gemini" / "skills"),
            ],
            ["gemini"],
        ),
        (
            "copilot",
            [
                ("workspace .github/copilot-instructions.md", ws / ".github" / "copilot-instructions.md"),
                ("workspace .github/skills/", ws / ".github" / "skills"),
            ],
            [("user ~/.copilot/", home / ".copilot")],
            [],
        ),
        (
            "windsurf",
            [
                ("workspace .windsurf/", ws / ".windsurf"),
                ("workspace .windsurfrules", ws / ".windsurfrules"),
            ],
            [("user ~/.codeium/windsurf/", home / ".codeium" / "windsurf")],
            ["windsurf"],
        ),
    ]

    detected: list[dict[str, Any]] = []
    for name, ws_paths, user_paths, binaries in checks:
        reasons: list[str] = []
        tier = ""
        for label, p in ws_paths:
            if p.exists():
                reasons.append(label)
                tier = "workspace"
        for label, p in user_paths:
            if p.exists():
                reasons.append(label)
                if not tier:
                    tier = "user"
        if include_path_binaries:
            for b in binaries:
                if shutil.which(b):
                    reasons.append(f"CLI '{b}' on PATH")
                    if not tier:
                        tier = "path"
        if reasons:
            detected.append(
                {
                    "target": name,
                    "confidence": tier,
                    "reasons": reasons,
                    "recommended_pack": RECOMMENDED_RELEASE_PACK[name].format(ver=ver),
                }
            )
    return detected


def _resolve_auto_targets(
    workspace: str | Path,
    scope: str,
    include_path_binaries: bool = True,
) -> tuple[list[str], list[dict[str, Any]]]:
    detected = detect_platforms(workspace=workspace, include_path_binaries=include_path_binaries)
    if scope == "project":
        ws_hits = [d["target"] for d in detected if d["confidence"] == "workspace"]
        if ws_hits:
            return ws_hits, detected
    all_hits = [d["target"] for d in detected]
    if all_hits:
        return all_hits, detected
    return ["universal"], detected


def _copy_tree(src: Path, dst: Path, dry_run: bool, actions: list[str]) -> None:
    actions.append(f"copy dir  {src} -> {dst}")
    if dry_run:
        return
    if dst.exists():
        shutil.rmtree(dst)
    shutil.copytree(
        src,
        dst,
        ignore=shutil.ignore_patterns("__pycache__", "*.pyc", "*.pyo", ".DS_Store"),
    )
    for script in dst.rglob("*.py"):
        try:
            os.chmod(script, 0o755)
        except OSError:
            pass


def _copy_file(src: Path, dst: Path, dry_run: bool, actions: list[str]) -> None:
    actions.append(f"copy file {src} -> {dst}")
    if dry_run:
        return
    dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(src, dst)


def _patch_plugin_hooks_python(hooks_json: Path, scope: str, dry_run: bool, actions: list[str]) -> None:
    """On Windows, replace leading `python3 ` in copied plugin hooks.json with a verified Python command."""
    if os.name != "nt":
        return
    py_cmd = _resolve_hook_python(scope)
    actions.append(f"patch windows python in {hooks_json} -> {py_cmd}")
    if dry_run or not hooks_json.is_file():
        return
    data = json.loads(hooks_json.read_text(encoding="utf-8"))

    def _walk(obj: Any) -> None:
        if isinstance(obj, dict):
            cmd = obj.get("command")
            if isinstance(cmd, str) and cmd.startswith("python3 "):
                obj["command"] = f"{py_cmd} {cmd[len('python3 '):]}"
            for v in obj.values():
                _walk(v)
        elif isinstance(obj, list):
            for item in obj:
                _walk(item)

    _walk(data)
    hooks_json.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")


def _read_json_or_empty(path: Path) -> dict[str, Any]:
    if not path.is_file():
        return {}
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"Expected JSON object in {path}")
    return data


def _has_gatekeeper_cmd(entry: Any) -> bool:
    return "gatekeeper_hook.py" in json.dumps(entry)


def _merge_hooks_json(
    target_json: Path,
    template: dict[str, Any],
    hook_cmd_path: str,
    platform_flag: str,
    scope: str,
    dry_run: bool,
    actions: list[str],
) -> None:
    """Merge template['hooks'] into target_json without losing existing user config."""
    cmd_str = _build_hook_command(hook_cmd_path, platform_flag, scope)
    patched = json.loads(json.dumps(template))

    def _rewrite_cmds(obj: Any) -> None:
        if isinstance(obj, dict):
            if isinstance(obj.get("command"), str) and "gatekeeper_hook.py" in obj["command"]:
                obj["command"] = cmd_str
            for v in obj.values():
                _rewrite_cmds(v)
        elif isinstance(obj, list):
            for item in obj:
                _rewrite_cmds(item)

    _rewrite_cmds(patched)

    actions.append(f"merge json {target_json} (hook={cmd_str})")
    if dry_run:
        return

    existing = _read_json_or_empty(target_json)
    if "version" in patched and "version" not in existing:
        existing["version"] = patched["version"]

    hooks_dst = existing.setdefault("hooks", {})
    if not isinstance(hooks_dst, dict):
        raise ValueError(f"'hooks' field in {target_json} is not a JSON object")

    for event_name, entries in patched.get("hooks", {}).items():
        cur_list = hooks_dst.setdefault(event_name, [])
        if not isinstance(cur_list, list):
            raise ValueError(f"'hooks.{event_name}' in {target_json} is not a JSON array")
        cur_list = [e for e in cur_list if not _has_gatekeeper_cmd(e)]
        cur_list.extend(entries)
        hooks_dst[event_name] = cur_list

    target_json.parent.mkdir(parents=True, exist_ok=True)
    target_json.write_text(json.dumps(existing, indent=2) + "\n", encoding="utf-8")


def _append_rules_idempotent(rule_file: Path, snippet_src: Path, dry_run: bool, actions: list[str]) -> None:
    snippet = snippet_src.read_text(encoding="utf-8").strip()
    block = f"{RULE_START}\n{snippet}\n{RULE_END}\n"
    actions.append(f"update rules {rule_file} (from {snippet_src.name})")
    if dry_run:
        return
    rule_file.parent.mkdir(parents=True, exist_ok=True)
    if rule_file.is_file():
        existing = rule_file.read_text(encoding="utf-8")
        if RULE_START in existing and RULE_END in existing:
            before = existing.split(RULE_START, 1)[0]
            after = existing.split(RULE_END, 1)[1].lstrip("\r\n")
            new_text = (
                before.rstrip("\r\n")
                + ("\n\n" if before.strip() else "")
                + block
                + ("\n" + after if after else "")
            )
        else:
            new_text = existing.rstrip("\r\n") + ("\n\n" if existing.strip() else "") + block
    else:
        new_text = block
    rule_file.write_text(new_text, encoding="utf-8")


def _verify_install(installed_skill_dir: Path, hook_platform: str | None, ws: Path) -> None:
    for req in ("audit_skill.py", "gatekeeper_hook.py", "rules.py", "shell_parser.py"):
        if not (installed_skill_dir / "scripts" / req).is_file():
            raise RuntimeError(f"Installed script missing: {installed_skill_dir / 'scripts' / req}")

    audit_py = installed_skill_dir / "scripts" / "audit_skill.py"
    hook_py = installed_skill_dir / "scripts" / "gatekeeper_hook.py"

    inv = subprocess.run(
        [sys.executable, str(audit_py), "inventory", "--workspace", str(ws), "--json"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    if inv.returncode != 0:
        raise RuntimeError(f"audit_skill.py inventory failed: {inv.stderr}")
    json.loads(inv.stdout)

    if hook_platform:
        event_key = "hookEventName" if hook_platform == "antigravity" else "hook_event_name"
        event_val = "sessionStart" if hook_platform == "cursor" else "SessionStart"
        payload = json.dumps({event_key: event_val, "cwd": str(ws)})
        proc = subprocess.run(
            [sys.executable, str(hook_py), "--platform", hook_platform],
            input=payload,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
        if proc.returncode != 0:
            raise RuntimeError(f"gatekeeper_hook.py failed: {proc.stderr}")
        json.loads(proc.stdout)


def install(
    target: str,
    scope: str = "project",
    workspace: str | Path = ".",
    dry_run: bool = False,
    append_rules: bool = False,
) -> dict[str, Any]:
    ws = Path(workspace).resolve()
    home = Path(os.path.expanduser("~")).resolve()
    actions: list[str] = []
    hook_platform: str | None = None
    rule_target: tuple[Path, Path] | None = None
    installed_skill_dir: Path

    if target == "antigravity":
        base = (
            (ws / ".agents" / "plugins" / "skill-gatekeeper")
            if scope == "project"
            else (home / ".gemini" / "config" / "plugins" / "skill-gatekeeper")
        )
        _copy_file(REPO_ROOT / "plugin.json", base / "plugin.json", dry_run, actions)
        _copy_file(REPO_ROOT / "hooks.json", base / "hooks.json", dry_run, actions)
        _patch_plugin_hooks_python(base / "hooks.json", scope, dry_run, actions)
        _copy_tree(REPO_ROOT / "rules", base / "rules", dry_run, actions)
        _copy_tree(SKILL_SRC, base / "skills" / "skill-gatekeeper", dry_run, actions)
        _copy_file(REPO_ROOT / "LICENSE", base / "LICENSE", dry_run, actions)
        _copy_file(REPO_ROOT / "README.md", base / "README.md", dry_run, actions)
        installed_skill_dir = base / "skills" / "skill-gatekeeper"
        hook_platform = "antigravity"

    elif target == "claude-code":
        base = (
            (ws / ".claude" / "plugins" / "skill-gatekeeper")
            if scope == "project"
            else (home / ".claude" / "plugins" / "skill-gatekeeper")
        )
        _copy_tree(REPO_ROOT / ".claude-plugin", base / ".claude-plugin", dry_run, actions)
        _copy_tree(REPO_ROOT / "hooks", base / "hooks", dry_run, actions)
        _patch_plugin_hooks_python(base / "hooks" / "hooks.json", scope, dry_run, actions)
        _copy_tree(SKILL_SRC, base / "skills" / "skill-gatekeeper", dry_run, actions)
        _copy_file(REPO_ROOT / "LICENSE", base / "LICENSE", dry_run, actions)
        _copy_file(REPO_ROOT / "README.md", base / "README.md", dry_run, actions)
        installed_skill_dir = base / "skills" / "skill-gatekeeper"
        hook_platform = "claude-code"
        rule_target = (
            (ws / "CLAUDE.md") if scope == "project" else (home / ".claude" / "CLAUDE.md"),
            REPO_ROOT / "adapters" / "CLAUDE.md",
        )

    elif target == "codex":
        installed_skill_dir = (
            (ws / ".agents" / "skills" / "skill-gatekeeper")
            if scope == "project"
            else (home / ".agents" / "skills" / "skill-gatekeeper")
        )
        _copy_tree(SKILL_SRC, installed_skill_dir, dry_run, actions)
        hooks_cfg = (ws / ".codex" / "hooks.json") if scope == "project" else (home / ".codex" / "hooks.json")
        hook_script = (
            ".agents/skills/skill-gatekeeper/scripts/gatekeeper_hook.py"
            if scope == "project"
            else str(installed_skill_dir / "scripts" / "gatekeeper_hook.py")
        )
        tpl = json.loads((REPO_ROOT / "adapters" / "codex-hooks.json").read_text(encoding="utf-8"))
        _merge_hooks_json(hooks_cfg, tpl, hook_script, "codex", scope, dry_run, actions)
        hook_platform = "codex"
        rule_target = (
            (ws / "AGENTS.md") if scope == "project" else (home / ".codex" / "AGENTS.md"),
            REPO_ROOT / "adapters" / "AGENTS.md",
        )

    elif target == "cursor":
        installed_skill_dir = (
            (ws / ".cursor" / "skills" / "skill-gatekeeper")
            if scope == "project"
            else (home / ".cursor" / "skills" / "skill-gatekeeper")
        )
        _copy_tree(SKILL_SRC, installed_skill_dir, dry_run, actions)
        hooks_cfg = (ws / ".cursor" / "hooks.json") if scope == "project" else (home / ".cursor" / "hooks.json")
        hook_script = (
            ".cursor/skills/skill-gatekeeper/scripts/gatekeeper_hook.py"
            if scope == "project"
            else str(installed_skill_dir / "scripts" / "gatekeeper_hook.py")
        )
        tpl = json.loads((REPO_ROOT / "adapters" / "cursor-hooks.json").read_text(encoding="utf-8"))
        _merge_hooks_json(hooks_cfg, tpl, hook_script, "cursor", scope, dry_run, actions)
        hook_platform = "cursor"
        rule_target = (
            (ws / "AGENTS.md") if scope == "project" else (home / ".cursor" / "AGENTS.md"),
            REPO_ROOT / "adapters" / "AGENTS.md",
        )

    elif target == "gemini-cli":
        installed_skill_dir = (
            (ws / ".gemini" / "skills" / "skill-gatekeeper")
            if scope == "project"
            else (home / ".gemini" / "skills" / "skill-gatekeeper")
        )
        _copy_tree(SKILL_SRC, installed_skill_dir, dry_run, actions)
        settings_cfg = (ws / ".gemini" / "settings.json") if scope == "project" else (home / ".gemini" / "settings.json")
        hook_script = (
            ".gemini/skills/skill-gatekeeper/scripts/gatekeeper_hook.py"
            if scope == "project"
            else str(installed_skill_dir / "scripts" / "gatekeeper_hook.py")
        )
        tpl = json.loads((REPO_ROOT / "adapters" / "gemini-settings.json").read_text(encoding="utf-8"))
        _merge_hooks_json(settings_cfg, tpl, hook_script, "gemini-cli", scope, dry_run, actions)
        hook_platform = "gemini-cli"
        rule_target = (
            (ws / "GEMINI.md") if scope == "project" else (home / ".gemini" / "GEMINI.md"),
            REPO_ROOT / "adapters" / "GEMINI.md",
        )

    elif target == "copilot":
        installed_skill_dir = (
            (ws / ".github" / "skills" / "skill-gatekeeper")
            if scope == "project"
            else (home / ".copilot" / "skills" / "skill-gatekeeper")
        )
        _copy_tree(SKILL_SRC, installed_skill_dir, dry_run, actions)
        rule_target = (
            (ws / ".github" / "copilot-instructions.md")
            if scope == "project"
            else (home / ".copilot" / "AGENTS.md"),
            REPO_ROOT / "adapters" / "AGENTS.md",
        )

    elif target == "windsurf":
        installed_skill_dir = (
            (ws / ".windsurf" / "skills" / "skill-gatekeeper")
            if scope == "project"
            else (home / ".codeium" / "windsurf" / "skills" / "skill-gatekeeper")
        )
        _copy_tree(SKILL_SRC, installed_skill_dir, dry_run, actions)
        rule_target = (
            (ws / ".windsurfrules")
            if scope == "project"
            else (home / ".codeium" / "windsurf" / "AGENTS.md"),
            REPO_ROOT / "adapters" / "AGENTS.md",
        )

    elif target == "universal":
        installed_skill_dir = (
            (ws / ".agents" / "skills" / "skill-gatekeeper")
            if scope == "project"
            else (home / ".agents" / "skills" / "skill-gatekeeper")
        )
        _copy_tree(SKILL_SRC, installed_skill_dir, dry_run, actions)
        rule_target = (
            (ws / "AGENTS.md") if scope == "project" else (home / ".agents" / "AGENTS.md"),
            REPO_ROOT / "adapters" / "AGENTS.md",
        )

    else:
        raise ValueError(f"Unsupported target: {target}")

    if append_rules and rule_target is not None:
        _append_rules_idempotent(rule_target[0], rule_target[1], dry_run, actions)

    verified = False
    if not dry_run:
        _verify_install(installed_skill_dir, hook_platform, ws)
        verified = True

    return {
        "target": target,
        "scope": scope,
        "workspace": str(ws),
        "installed_skill_dir": str(installed_skill_dir),
        "dry_run": dry_run,
        "verified": verified,
        "actions": actions,
        "recommended_rule_snippet": str(rule_target[1]) if (rule_target and not append_rules) else "",
    }


def _run_interactive(include_path_binaries: bool = True) -> int:
    ver = _read_version()
    home = Path(os.path.expanduser("~")).resolve()
    print("=" * 62)
    print(f"  skill-gatekeeper v{ver} - One-Click Cross-AI Setup")
    print("=" * 62)
    print()

    detected = detect_platforms(workspace=home, include_path_binaries=include_path_binaries)
    if detected:
        print(f"Detected {len(detected)} AI platform(s) on this computer:")
        for d in detected:
            print(f"  * {d['target']:12s} ({', '.join(d['reasons'])})")
    else:
        print("No specific AI platform folders detected yet.")
        print("Option [1] will install to the universal path (~/.agents/skills/skill-gatekeeper).")

    print()
    print("Choose an action (press Enter for [1]):")
    print("  [1] Install globally for all detected AI platforms (Recommended)")
    print("  [2] Install into a specific project folder")
    print("  [3] Preview global install only (dry-run, no files modified)")
    print("  [4] Audit all currently installed skills right now (read-only)")
    print("  [5] Exit")
    print()

    try:
        choice = input("Select [1-5] (default 1): ").strip() or "1"
    except (EOFError, KeyboardInterrupt):
        print("\nCancelled.")
        return 0

    if choice == "5":
        print("Exited without changes.")
        return 0

    if choice == "4":
        audit_py = SKILL_SRC / "scripts" / "audit_skill.py"
        print("\nRunning read-only security audit on installed skills...\n")
        proc = subprocess.run(
            [sys.executable, str(audit_py), "audit-installed", "--workspace", str(Path.cwd())],
            text=True,
            encoding="utf-8",
            errors="replace",
        )
        return 0 if proc.returncode in (0, 2) else proc.returncode

    if choice in ("1", "3"):
        dry = choice == "3"
        chosen = [d["target"] for d in detected] or ["universal"]
        print(f"\n{'[DRY-RUN] ' if dry else ''}Targets: {', '.join(chosen)} (user/global scope)\n")
        for t in chosen:
            res = install(target=t, scope="user", workspace=home, dry_run=dry, append_rules=True)
            prefix = "[DRY-RUN] " if dry else "[OK] "
            print(f"{prefix}{res['target']} -> {res['installed_skill_dir']}")
            for act in res["actions"]:
                print(f"    {act}")
        if not dry:
            print("\nAll installations verified! Restart your AI IDE/CLI if it is currently open.")
        return 0

    if choice == "2":
        try:
            raw_ws = input("Enter or drag-and-drop project folder path: ").strip().strip('"').strip("'")
        except (EOFError, KeyboardInterrupt):
            print("\nCancelled.")
            return 0
        if not raw_ws:
            print("No path entered; cancelled.")
            return 1
        ws_path = Path(os.path.expanduser(raw_ws)).resolve()
        if not ws_path.is_dir():
            print(f"[ERROR] Directory not found: {ws_path}")
            return 1
        chosen, _ = _resolve_auto_targets(workspace=ws_path, scope="project", include_path_binaries=include_path_binaries)
        print(f"\nAuto-selected project target(s) for {ws_path}: {', '.join(chosen)}\n")
        for t in chosen:
            res = install(target=t, scope="project", workspace=ws_path, dry_run=False, append_rules=True)
            print(f"[OK] {res['target']} -> {res['installed_skill_dir']}")
            for act in res["actions"]:
                print(f"    {act}")
        print("\nProject installation verified!")
        return 0

    print(f"Unrecognized choice: {choice}")
    return 1


def main(argv: list[str] | None = None) -> int:
    _configure_utf8_io()
    parser = argparse.ArgumentParser(
        prog="install.py",
        description="Offline zero-dependency auto-detecting installer for skill-gatekeeper.",
    )
    parser.add_argument(
        "--target",
        default="auto",
        help="Target AI platform(s): 'auto' (default), 'all-detected', or comma-separated list from: "
        + ", ".join(TARGETS),
    )
    parser.add_argument("--interactive", action="store_true", help="Launch friendly one-click interactive setup menu")
    parser.add_argument("--detect", action="store_true", help="Only detect installed AI platforms and exit")
    parser.add_argument("--no-path-scan", action="store_true", help="Ignore CLI binaries on PATH during platform detection")
    parser.add_argument("--scope", choices=("project", "user"), default="project", help="Install scope (default: project)")
    parser.add_argument("--workspace", default=".", help="Target workspace root for project scope (default: .)")
    parser.add_argument("--append-rules", action="store_true", help="Idempotently append standing rules snippet to platform rule file")
    parser.add_argument("--dry-run", action="store_true", help="Preview actions without modifying disk")
    parser.add_argument("--json", action="store_true", help="Emit JSON result")
    args = parser.parse_args(argv)

    if args.interactive:
        return _run_interactive(include_path_binaries=not args.no_path_scan)

    if args.detect:
        detected = detect_platforms(workspace=args.workspace, include_path_binaries=not args.no_path_scan)
        payload = {"workspace": str(Path(args.workspace).resolve()), "detected": detected}
        if args.json:
            print(json.dumps(payload, indent=2))
        else:
            if not detected:
                print("No specific AI platform folders or CLIs detected; '--target auto' will use 'universal' (.agents/skills/).")
            else:
                print(f"Detected {len(detected)} platform(s):")
                for d in detected:
                    print(f"  - {d['target']} ({d['confidence']}: {', '.join(d['reasons'])}) -> pack: {d['recommended_pack']}")
        return 0

    raw_target = args.target.strip().lower()
    detected_meta: list[dict[str, Any]] = []
    if raw_target == "auto":
        chosen, detected_meta = _resolve_auto_targets(
            workspace=args.workspace,
            scope=args.scope,
            include_path_binaries=not args.no_path_scan,
        )
    elif raw_target == "all-detected":
        detected_meta = detect_platforms(workspace=args.workspace, include_path_binaries=not args.no_path_scan)
        chosen = [d["target"] for d in detected_meta] or ["universal"]
    else:
        chosen = [t.strip() for t in raw_target.split(",") if t.strip()]
        for t in chosen:
            if t not in TARGETS:
                parser.error(f"invalid target {t!r} (choose from {', '.join(TARGETS)}, auto, all-detected)")

    results = [
        install(
            target=t,
            scope=args.scope,
            workspace=args.workspace,
            dry_run=args.dry_run,
            append_rules=args.append_rules,
        )
        for t in chosen
    ]

    if args.json:
        if len(results) == 1 and raw_target not in ("auto", "all-detected") and "," not in raw_target:
            print(json.dumps(results[0], indent=2))
        else:
            print(json.dumps({"targets": chosen, "detected": detected_meta, "results": results}, indent=2))
    else:
        if raw_target in ("auto", "all-detected"):
            print(f"Auto-selected target(s): {', '.join(chosen)}")
        for res in results:
            prefix = "[DRY-RUN] " if res["dry_run"] else ""
            print(f"=== {res['target']} ({res['scope']}) ===")
            for act in res["actions"]:
                print(f"{prefix}{act}")
            if res["verified"]:
                print(f"Verified installation at {res['installed_skill_dir']}")
            if res["recommended_rule_snippet"]:
                print(f"Optional: re-run with --append-rules or append {res['recommended_rule_snippet']} to your standing rules file.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
