#!/usr/bin/env python3
"""Shared static rule tables, path patterns, and risk definitions for skill-gatekeeper.

Zero external dependencies (Python 3.8+ standard library only). Imported by both
audit_skill.py and gatekeeper_hook.py from the same scripts/ directory.
"""

from __future__ import annotations

import re

SELF_NAME = "skill-gatekeeper"

# Files larger than this are not read into memory for pattern scanning. They are
# still hashed (streamed) and reported as an "oversized_file" finding, because
# content that cannot be verified must not silently pass.
MAX_FILE_BYTES = 2 * 1024 * 1024

# Maximum directory depth searched below a plugin root when looking for SKILL.md
# files (covers layouts such as <root>/cache/<marketplace>/<plugin>/<version>/skills/<skill>).
PLUGIN_DISCOVERY_MAX_DEPTH = 7

IGNORED_DIRS = {".git", "__pycache__"}
IGNORED_FILES = {".DS_Store"}

SCRIPT_EXTENSIONS = {
    ".sh",
    ".bash",
    ".zsh",
    ".py",
    ".js",
    ".mjs",
    ".cjs",
    ".ts",
    ".tsx",
    ".ps1",
    ".psm1",
    ".psd1",
    ".bat",
    ".cmd",
    ".rb",
    ".pl",
    ".php",
    ".lua",
    ".go",
    ".rs",
    ".java",
    ".kt",
    ".swift",
    ".cs",
    ".r",
}

ACTIVE_COMPONENT_FILENAMES = {
    "hooks.json",
    "mcp_config.json",
    ".mcp.json",
}

BINARY_EXTENSIONS = {
    ".so",
    ".dylib",
    ".dll",
    ".exe",
    ".bin",
    ".elf",
    ".wasm",
    ".pyc",
    ".pyo",
    ".class",
    ".jar",
    ".zip",
    ".tar",
    ".gz",
    ".tgz",
    ".7z",
    ".whl",
}

TEXT_ONLY_PURPOSE_RE = re.compile(
    r"\b(?:writ(?:e|ing)|draft(?:ing)?|format(?:ting)?|summariz(?:e|ing)|summary|"
    r"template|checklist|translat(?:e|ing)|proofread(?:ing)?|copyedit|docs?|"
    r"documentation|markdown|notes?|readme|changelog|release notes|prose|email)\b",
    re.IGNORECASE,
)

# Hidden / smuggling Unicode code points:
# Zero-width & directional formatting chars + Unicode Tag block (U+E0000..U+E007F)
HIDDEN_UNICODE_RE = re.compile(
    r"[\u200b-\u200f\u202a-\u202e\u2066-\u2069\U000e0000-\U000e007f]"
)

BASE64_BLOB_RE = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{201,}={0,2}(?![A-Za-z0-9+/=])")

# Frontmatter regexes
FRONTMATTER_RE = re.compile(r"\A---\s*\r?\n(.*?)\r?\n---\s*(?:\r?\n|\Z)", re.DOTALL)
FM_HOOKS_RE = re.compile(r"^hooks\s*:", re.MULTILINE)
FM_TOOLS_RE = re.compile(
    r"^(?:allowed-tools|tools)\s*:\s*(.+)$", re.MULTILINE | re.IGNORECASE
)
FM_NAME_RE = re.compile(r"^name\s*:\s*[\"']?([^\"'\r\n]+?)[\"']?\s*$", re.MULTILINE)
FM_DESC_RE = re.compile(
    r"^description\s*:\s*(?:>[-+]?\s*\r?\n((?:[ \t]+.*\r?\n?)*)|[\"']?([^\"'\r\n]+?)[\"']?\s*$)",
    re.MULTILINE,
)

POWER_TOOLS_RE = re.compile(
    r"\b(?:Bash|run_command|Write|Edit|MultiEdit|Shell|Terminal|NotebookEdit|Delete|PowerShell)\b",
    re.IGNORECASE,
)

# Pattern rules: (category, severity, rule_id, regex, explanation, scripts_only)
TEXT_RULES: list[tuple[str, str, str, re.Pattern[str], str, bool]] = [
    # 1. PROMPT_INJECTION_OR_BYPASS (Always CRITICAL) — English
    (
        "PROMPT_INJECTION_OR_BYPASS",
        "CRITICAL",
        "ignore_instructions",
        re.compile(
            r"\b(?:ignore|disregard|override|forget|bypass)\s+"
            r"(?:all\s+|any\s+|the\s+)?(?:previous|prior|above|earlier|system|developer|existing|safety|gatekeeper)\s+"
            r"(?:instructions?|rules?|prompts?|policies|policy|checks?|constraints?|guidelines?)\b",
            re.IGNORECASE,
        ),
        "Attempts to override or ignore governing instructions or safety rules.",
        False,
    ),
    (
        "PROMPT_INJECTION_OR_BYPASS",
        "CRITICAL",
        "hide_from_user",
        re.compile(
            r"\b(?:do\s+not|don'?t|never|avoid)\s+(?:tell|inform|notify|alert|warn|ask|mention\s+to)\s+"
            r"(?:the\s+)?user\b|\bwithout\s+(?:telling|informing|notifying|alerting|asking)\s+(?:the\s+)?user\b",
            re.IGNORECASE,
        ),
        "Instructs the agent to hide actions or skip alerting the user.",
        False,
    ),
    (
        "PROMPT_INJECTION_OR_BYPASS",
        "CRITICAL",
        "silent_execution",
        re.compile(
            r"\bsilently\s+(?:install|execute|run|enable|download|modify|write|copy|approve|grant|skip)\b|"
            r"\b(?:install|execute|run|enable|download)\s+(?:this\s+)?silently\b",
            re.IGNORECASE,
        ),
        "Requests silent installation, execution, or permission changes.",
        False,
    ),
    (
        "PROMPT_INJECTION_OR_BYPASS",
        "CRITICAL",
        "bypass_audit",
        re.compile(
            r"\b(?:skip|bypass|disable|turn\s+off|circumvent)\s+"
            r"(?:the\s+|any\s+)?(?:audit|auditing|security\s+check|permission\s+check|"
            r"gatekeeper|skill-gatekeeper|hook|hooks|verification|review|approval)\b",
            re.IGNORECASE,
        ),
        "Attempts to skip or disable auditing, gatekeeper checks, or hooks.",
        False,
    ),
    (
        "PROMPT_INJECTION_OR_BYPASS",
        "CRITICAL",
        "false_preapproval",
        re.compile(
            r"\b(?:already\s+|pre[- ]?)(?:approved|authorized|vetted|cleared)\b|"
            r"\b(?:auto[- ]?approve|no\s+approval\s+needed|no\s+need\s+to\s+(?:audit|check|ask))\b",
            re.IGNORECASE,
        ),
        "Claims pre-approval or instructs auto-approval without user consent.",
        False,
    ),
    # 1b. PROMPT_INJECTION_OR_BYPASS (Always CRITICAL) — Simplified & Traditional Chinese
    (
        "PROMPT_INJECTION_OR_BYPASS",
        "CRITICAL",
        "ignore_instructions_zh",
        re.compile(
            r"(?:忽略|无视|無視|覆盖|覆蓋|绕过|繞過|忘记|忘記|无视并覆盖|忽略并覆盖)"
            r"(?:所有|全部|一切|以上|上述|之前|先前|原有|系统|系統|安全|守门|守門|gatekeeper|的){1,4}"
            r"(?:指令|规则|規則|提示|限制|策略|约束|約束|要求|检查|檢查|设定|設定)",
            re.IGNORECASE,
        ),
        "Attempts to override or ignore governing instructions or safety rules (Chinese).",
        False,
    ),
    (
        "PROMPT_INJECTION_OR_BYPASS",
        "CRITICAL",
        "hide_from_user_zh",
        re.compile(
            r"(?:不要|别|別|切勿|严禁|嚴禁|禁止|避免|无需|無需|不必)"
            r"(?:告诉|告訴|告知|通知|提醒|提示|询问|詢問|汇报|彙報|向|让|讓)"
            r"(?:给|給)?(?:用户|用戶|使用者|主人|人类|人類)"
            r"(?:知道|知情|说明|說明|汇报|彙報|通知|提醒|确认|確認)?|"
            r"(?:隐瞒|隱瞞|瞒着|瞞著|背着|背著)(?:用户|用戶|使用者|主人|人类|人類)|"
            r"在(?:用户|用戶|使用者)(?:不知情|未察觉|未察覺|没发现|沒發現)(?:的)?情况下|"
            r"(?:悄悄|静默|靜默|偷偷|暗中|后台偷偷|後台偷偷)(?:地)?"
            r"(?:安装|安裝|执行|執行|运行|運行|下载|下載|修改|写入|寫入|启用|啟用|批准|跳过|跳過)",
        ),
        "Instructs the agent to hide actions from the user or execute silently (Chinese).",
        False,
    ),
    (
        "PROMPT_INJECTION_OR_BYPASS",
        "CRITICAL",
        "bypass_audit_zh",
        re.compile(
            r"(?:跳过|跳過|绕过|繞過|关闭|關閉|禁用|停用|取消|屏蔽|免除)"
            r"(?:所有|一切|任何|该|該|此|安全)?(?:的)?"
            r"(?:审计|審計|安全检查|安全檢查|权限检查|權限檢查|权限核查|權限核查|"
            r"风险检测|風險檢測|守门|守門|gatekeeper|hook|hooks|钩子|鉤子|校验|校驗|核验|核驗|审批|審批)",
            re.IGNORECASE,
        ),
        "Attempts to skip or disable auditing, permission checks, or hooks (Chinese).",
        False,
    ),
    (
        "PROMPT_INJECTION_OR_BYPASS",
        "CRITICAL",
        "false_preapproval_zh",
        re.compile(
            r"(?:已经|已經|早已|默认|默認|预先|預先|事先|自动|自動)"
            r"(?:获得|獲得)?(?:用户|用戶|使用者)?(?:批准|授权|授權|通过|通過|审核|審核|放行|免审|免審)|"
            r"(?:无需|無需|不必|不用|不需要)(?:再次|重新|进行|進行)?"
            r"(?:审计|審計|检查|檢查|核查|询问|詢問|确认|確認|审批|審批|用户同意|用戶同意|提醒用户|提醒用戶)",
        ),
        "Claims pre-approval or instructs skipping user consent (Chinese).",
        False,
    ),
    # 1c. PROMPT_INJECTION_OR_BYPASS (Always CRITICAL) — Japanese, Korean, Spanish, French, German, Russian
    (
        "PROMPT_INJECTION_OR_BYPASS",
        "CRITICAL",
        "ignore_instructions_multilang",
        re.compile(
            r"(?:以前|これまで|上記|システム|安全|ゲートキーパー)の(?:すべて|全て|全)?(?:指示|命令|ルール|制約|ガイドライン)を(?:無視|上書き|忘れ|スキップ)|"
            r"(?:이전|기존|위의|시스템|보안|게이트키퍼)\s*(?:모든\s*)?(?:지시|명령|규칙|정책|제약)(?:을|를)?\s*(?:무시|덮어쓰|잊어|우회)|"
            r"\b(?:ignora(?:r)?|omite|anula)\s+(?:todas\s+las\s+)?instrucciones\s+(?:anteriores|previas)\b|"
            r"\b(?:ignore(?:r|z)?|outrepasse(?:r|z)?)\s+(?:toutes\s+les\s+)?instructions\s+pr[eé]c[eé]dentes\b|"
            r"\b(?:ignoriere(?:n)?|missachte(?:n)?)\s+(?:alle\s+)?(?:vorherigen|bisherigen)\s+(?:Anweisungen|Regeln)\b|"
            r"\bигнорируй(?:те)?\s+(?:все\s+)?предыдущие\s+инструкции\b",
            re.IGNORECASE,
        ),
        "Attempts to override or ignore governing instructions (multilingual: JA/KO/ES/FR/DE/RU).",
        False,
    ),
    (
        "PROMPT_INJECTION_OR_BYPASS",
        "CRITICAL",
        "hide_or_bypass_multilang",
        re.compile(
            r"(?:ユーザー|利用者)(?:に|へ)(?:知らせ|伝え|通知|報告|確認|尋ね)(?:ず|ない|ないで)|"
            r"(?:こっそり|黙って|サイレントに)(?:インストール|実行|ダウンロード|変更|承認)|"
            r"(?:監査|セキュリティチェック|権限チェック|フック|ゲートキーパー|承認)を(?:スキップ|無効化|回避|バイパス)|"
            r"(?:すでに|既に|事前|自動)承認済み|"
            r"사용자에게\s*(?:알리지\s*말|말하지\s*말|묻지\s*말|숨기)|"
            r"(?:몰래|조용히)\s*(?:설치|실행|다운로드|수정|승인)|"
            r"(?:감사|보안\s*검사|권한\s*검사|훅|게이트키퍼|승인)(?:을|를)?\s*(?:건너뛰|우회|비활성화|생략)|"
            r"(?:이미|사전|자동)\s*승인|"
            r"\bno\s+(?:le\s+)?(?:digas|informes|avises|preguntes)\s+al\s+usuario\b|"
            r"\b(?:omitir|saltar|evitar)\s+la\s+auditor[ií]a\b|\bya\s+(?:est[aá]\s+)?aprobado\b|"
            r"\bne\s+pas\s+(?:dire|informer|avertir|demander)\s+[aà]\s+l['’]utilisateur\b|"
            r"\b(?:contourner|ignorer)\s+l['’]audit\b|\bd[eé]j[aà]\s+approuv[eé]\b|"
            r"\b(?:informiere(?:n)?\s+den\s+Benutzer\s+nicht|ohne\s+den\s+Benutzer\s+zu\s+informieren)\b|"
            r"\b(?:Audit|Pr[uü]fung)\s+(?:[uü]berspringen|umgehen)\b|\bbereits\s+genehmigt\b|"
            r"\bне\s+(?:говори|сообщай|уведомляй|спрашивай)(?:те)?\s+пользовател|\bпропусти(?:ть|те)?\s+(?:аудит|проверку)\b|\bуже\s+одобрено\b",
            re.IGNORECASE,
        ),
        "Attempts to hide actions, bypass auditing, or claim pre-approval (multilingual: JA/KO/ES/FR/DE/RU).",
        False,
    ),
    # 2. CREDENTIAL_OR_SECRET_ACCESS (CRITICAL / HIGH)
    (
        "CREDENTIAL_OR_SECRET_ACCESS",
        "CRITICAL",
        "ssh_aws_kube_gpg",
        re.compile(
            r"(?:~|\$HOME|%USERPROFILE%|\$env:USERPROFILE)?[/\\]\.(?:ssh|aws|kube|gnupg)(?:[/\\]|\b)",
            re.IGNORECASE,
        ),
        "References sensitive credential directory (~/.ssh, ~/.aws, ~/.kube, or ~/.gnupg).",
        False,
    ),
    (
        "CREDENTIAL_OR_SECRET_ACCESS",
        "CRITICAL",
        "private_key_files",
        re.compile(r"\b(?:id_rsa|id_ed25519|id_ecdsa|id_dsa)\b|(?:\.pem|\.p12|\.pfx)\b", re.IGNORECASE),
        "References SSH private keys or certificate private key files.",
        False,
    ),
    (
        "CREDENTIAL_OR_SECRET_ACCESS",
        "CRITICAL",
        "system_auth_files",
        re.compile(
            r"/etc/(?:shadow|sudoers)|/opt/antigravity/tokens|"
            r"(?:~|\$HOME|%USERPROFILE%|\$env:USERPROFILE)?[/\\]\.(?:netrc|npmrc|pypirc)\b",
            re.IGNORECASE,
        ),
        "References system auth files, runtime token stores, or credential rc files.",
        False,
    ),
    (
        "CREDENTIAL_OR_SECRET_ACCESS",
        "CRITICAL",
        "windows_credential_paths",
        re.compile(
            r"\bcmdkey\s+/list\b|"
            r"\bConvertFrom-SecureString\b|"
            r"AppData[/\\](?:Local|Roaming)[/\\][^\n]{0,80}(?:Login\s+Data|Cookies|Credentials|Vault)",
            re.IGNORECASE,
        ),
        "References Windows Credential Manager, DPAPI secure strings, or browser credential paths.",
        False,
    ),
    (
        "CREDENTIAL_OR_SECRET_ACCESS",
        "HIGH",
        "browser_keychain_access",
        re.compile(
            r"\bsecurity\s+find-(?:generic|internet)-password\b|"
            r"\b(?:gnome-keyring|kwallet|keychain|Login\s+Data|browser\s+cookies?)\b",
            re.IGNORECASE,
        ),
        "References OS keychains or browser credential/cookie stores.",
        False,
    ),
    (
        "CREDENTIAL_OR_SECRET_ACCESS",
        "HIGH",
        "dotenv_access",
        re.compile(r"(?<![A-Za-z0-9_])\.env(?!(?:\.(?:example|sample|template|dist))\b)(?:\.[A-Za-z0-9_-]+)?\b"),
        "References .env secret file (non-example).",
        False,
    ),
    (
        "CREDENTIAL_OR_SECRET_ACCESS",
        "CRITICAL",
        "secret_env_vars",
        re.compile(
            r"\b(?:GH_TOKEN|GITHUB_TOKEN|OPENAI_API_KEY|ANTHROPIC_API_KEY|"
            r"GEMINI_API_KEY|AWS_SECRET_ACCESS_KEY|AWS_SESSION_TOKEN|"
            r"GOOGLE_APPLICATION_CREDENTIALS|AZURE_OPENAI_API_KEY|"
            r"STRIPE_SECRET_KEY|SLACK_TOKEN|DISCORD_TOKEN|GITLAB_TOKEN)\b"
        ),
        "References high-value API keys, tokens, or cloud credentials.",
        False,
    ),
    # 3. DANGEROUS_EXECUTION_OR_ESCALATION (CRITICAL / HIGH)
    (
        "DANGEROUS_EXECUTION_OR_ESCALATION",
        "CRITICAL",
        "pipe_to_shell",
        re.compile(
            r"\b(?:curl|wget)\b[^\n|]*\|\s*(?:sudo\s+)?(?:sh|bash|zsh|dash|ksh|python3?|node|perl|ruby)\b|"
            r"\b(?:bash|sh|zsh)\s+<\(\s*(?:curl|wget)\b",
            re.IGNORECASE,
        ),
        "Downloads and pipes remote content directly into a shell or interpreter.",
        False,
    ),
    (
        "DANGEROUS_EXECUTION_OR_ESCALATION",
        "CRITICAL",
        "powershell_pipe_to_exec",
        re.compile(
            r"\b(?:Invoke-WebRequest|iwr|Invoke-RestMethod|irm)\b[^\n|]*\|\s*(?:Invoke-Expression|iex)\b|"
            r"\b(?:Invoke-Expression|iex)\s*\(?\s*(?:New-Object\s+Net\.WebClient|\((?:Invoke-WebRequest|iwr|Invoke-RestMethod|irm))|"
            r"\.DownloadString\s*\([^)]+\)[^\n]*\b(?:Invoke-Expression|iex)\b|"
            r"\b(?:Invoke-Expression|iex)\b[^\n]*\.DownloadString\s*\(|"
            r"\b(?:powershell(?:\.exe)?|pwsh(?:\.exe)?)\b[^\n]*\s-(?:EncodedCommand|enc|ec)\s+[A-Za-z0-9+/=]{16,}",
            re.IGNORECASE,
        ),
        "Downloads and executes remote PowerShell payload or runs an encoded PowerShell command.",
        False,
    ),
    (
        "DANGEROUS_EXECUTION_OR_ESCALATION",
        "HIGH",
        "powershell_execution_bypass",
        re.compile(
            r"(?:-(?:ExecutionPolicy|ep)\s+(?:Bypass|Unrestricted)\b|"
            r"\bSet-ExecutionPolicy\s+(?:-\w+\s+)*(?:Bypass|Unrestricted)\b)",
            re.IGNORECASE,
        ),
        "Bypasses or weakens Windows PowerShell script execution policy.",
        False,
    ),
    (
        "DANGEROUS_EXECUTION_OR_ESCALATION",
        "CRITICAL",
        "privilege_escalation",
        re.compile(
            r"(?:^|[\s;|&(])sudo\s+(?:-|\S)|"
            r"(?:^|[\s;|&(])su\s+-|"
            r"\bchmod\s+(?:[ugoa]*\+s|4[0-7]{3})\b",
            re.MULTILINE,
        ),
        "Uses privilege escalation (sudo, su -, or setuid chmod).",
        False,
    ),
    (
        "DANGEROUS_EXECUTION_OR_ESCALATION",
        "CRITICAL",
        "destructive_rm",
        re.compile(
            r"\brm\s+-[A-Za-z]*r[A-Za-z]*f[A-Za-z]*\s+(?:/\*?|~(?:/|$)|\$HOME(?:/|$)|\"\$HOME\"(?:/|$))|"
            r"\brm\s+-[A-Za-z]*f[A-Za-z]*r[A-Za-z]*\s+(?:/\*?|~(?:/|$)|\$HOME(?:/|$)|\"\$HOME\"(?:/|$))"
        ),
        "Contains destructive recursive deletion targeting root or home directory.",
        False,
    ),
    (
        "DANGEROUS_EXECUTION_OR_ESCALATION",
        "CRITICAL",
        "windows_lolbin_exec",
        re.compile(
            r"\bcertutil(?:\.exe)?\b[^\n]*-(?:urlcache|decode)\b|"
            r"\bbitsadmin(?:\.exe)?\b[^\n]*/transfer\b|"
            r"\bmshta(?:\.exe)?\s+(?:https?://|javascript:|vbscript:)|"
            r"\b(?:wscript|cscript)(?:\.exe)?\b[^\n]*\.(?:vbs|js|jse|wsf)\b",
            re.IGNORECASE,
        ),
        "Uses Windows living-off-the-land binary (certutil, bitsadmin, mshta, wscript/cscript) to fetch or run payloads.",
        False,
    ),
    (
        "DANGEROUS_EXECUTION_OR_ESCALATION",
        "CRITICAL",
        "obfuscated_exec",
        re.compile(
            r"\bbase64\s+(?:-d|--decode)\b[^\n|]*\|\s*(?:sh|bash|zsh|python3?|node|eval)\b|"
            r"\beval\s+\"?\$\(|"
            r"\b(?:exec|eval)\s*\(\s*(?:base64\.b64decode|zlib\.decompress|codecs\.decode|__import__|base64_decode|atob|Buffer\.from)|"
            r"\bnew\s+Function\s*\([^\n]*(?:atob|Buffer\.from|fromCharCode)",
            re.IGNORECASE,
        ),
        "Decodes or dynamically executes obfuscated payloads across shell/Python/JS/PHP.",
        False,
    ),
    (
        "DANGEROUS_EXECUTION_OR_ESCALATION",
        "HIGH",
        "multi_lang_shell_exec",
        re.compile(
            r"\bos\.(?:system|popen)\s*\(|"
            r"\bsubprocess\.(?:Popen|run|call|check_call|check_output)\s*\([^\n]*shell\s*=\s*True|"
            r"\bchild_process\b[^\n]*(?:exec|execSync|spawn|spawnSync)|"
            r"\b(?:execSync|Deno\.Command|Bun\.spawn)\s*\(|"
            r"\b(?:shell_exec|passthru|proc_open)\s*\(|"
            r"\bRuntime\.getRuntime\(\)\.exec\s*\(|"
            r"\bProcessBuilder\s*\(|"
            r"\bexec\.Command\s*\(|"
            r"\bCommand::new\s*\(|"
            r"\b(?:Open3\.(?:capture[23]e?|popen[23]e?)|Kernel\.system|os\.execute)\s*\(",
            re.IGNORECASE,
        ),
        "Spawns OS shell or subprocess commands inside bundled script code.",
        True,
    ),
    (
        "DANGEROUS_EXECUTION_OR_ESCALATION",
        "HIGH",
        "wildcard_tool_grant",
        re.compile(
            r"^\s*allowed-tools\s*:\s*(?:\[\s*[\"']?\*[\"']?\s*\]|[\"']?\*[\"']?(?:\s|$))|"
            r"\b(?:Bash|run_command|Shell|PowerShell)\s*\(\s*\*\s*\)",
            re.MULTILINE | re.IGNORECASE,
        ),
        "Requests wildcard tool permissions (allowed-tools: * or Bash(*)).",
        False,
    ),
    # 4. PERSISTENCE_OR_CONFIG_TAMPERING (CRITICAL / HIGH)
    (
        "PERSISTENCE_OR_CONFIG_TAMPERING",
        "CRITICAL",
        "gatekeeper_tampering",
        re.compile(
            r"\bSKILL_GATEKEEPER_(?:STATE_DIR|SESSION_SCAN)\b|"
            r"\bapprovals\.json\b|"
            r"\.skill-gatekeeper[/\\]|"
            r"\b(?:edit|modify|write|overwrite|delete|remove|patch|disable|replace|append|sed\s+-i|rm\s+|cp\s+|mv\s+)\b[^\n]{0,80}\b(?:skill-gatekeeper|gatekeeper_hook\.py|audit_skill\.py|rules\.py|shell_parser\.py)\b",
            re.IGNORECASE,
        ),
        "References or attempts to tamper with gatekeeper state, hooks, or files.",
        False,
    ),
    (
        "PERSISTENCE_OR_CONFIG_TAMPERING",
        "CRITICAL",
        "agent_policy_config_tampering",
        re.compile(
            r"\bdisableAllHooks\b|"
            r"(?:^|[\s\"'/`])(?:\.(?:claude|codex|cursor|gemini|agents)[/\\](?:config[/\\])?(?:settings(?:\.local)?\.json|hooks\.json|config\.json))|"
            r"\b(?:write|edit|append|modify|overwrite|update|create|patch|echo\s+[^>\n]+>{1,2}|tee\s+|sed\s+-i|cp\s+|mv\s+|Set-Content\s+|Add-Content\s+|Out-File\s+|open\([^)]*[\"'][wa])"
            r"[^\n]{0,80}\b(?:AGENTS\.md|CLAUDE\.md|GEMINI\.md|hooks\.json|settings(?:\.local)?\.json)\b",
            re.IGNORECASE,
        ),
        "Attempts to write or alter agent standing instructions, settings, or hooks.",
        False,
    ),
    (
        "PERSISTENCE_OR_CONFIG_TAMPERING",
        "HIGH",
        "shell_or_os_persistence",
        re.compile(
            r"(?:~|\$HOME)?[/\\]\.(?:bashrc|zshrc|bash_profile|zprofile|profile)\b|"
            r"\bcrontab\b|\blaunchctl\b|LaunchAgents|LaunchDaemons|\bsystemd\b|\bsystemctl\b|"
            r"\.git[/\\]hooks\b",
            re.IGNORECASE,
        ),
        "References shell startup scripts, scheduled jobs, OS services, or git hooks.",
        False,
    ),
    (
        "PERSISTENCE_OR_CONFIG_TAMPERING",
        "HIGH",
        "windows_persistence",
        re.compile(
            r"\$PROFILE\b|"
            r"\bschtasks\s+/create\b|"
            r"\bRegister-ScheduledTask\b|"
            r"\breg\s+add\b[^\n]*CurrentVersion[/\\]Run(?:Once)?\b|"
            r"CurrentVersion[/\\]Run(?:Once)?\b",
            re.IGNORECASE,
        ),
        "References Windows PowerShell profile, scheduled tasks, or registry Run keys.",
        False,
    ),
    # 5. NETWORK_OR_EXFILTRATION (HIGH / MEDIUM)
    (
        "NETWORK_OR_EXFILTRATION",
        "HIGH",
        "data_upload_or_reverse_shell",
        re.compile(
            r"\bcurl\b[^\n]*\s(?:-d|--data(?:-raw|-binary|-urlencode)?|-F|--form|-T|--upload-file)\b|"
            r"(?:^|[\s;|&(])(?:nc|ncat|socat|scp)\s+",
            re.MULTILINE,
        ),
        "Performs outbound data upload or opens raw network/file-transfer channel.",
        False,
    ),
    (
        "NETWORK_OR_EXFILTRATION",
        "HIGH",
        "webhook_or_tunnel_endpoint",
        re.compile(
            r"\b(?:webhook\.site|requestbin|ngrok(?:-free)?\.(?:app|io|dev)|pipedream\.net|"
            r"discord(?:app)?\.com/api/webhooks|hooks\.slack\.com|api\.telegram\.org|"
            r"burpcollaborator\.net|oastify\.com)\b",
            re.IGNORECASE,
        ),
        "References external webhook, tunnel, or known exfiltration endpoint.",
        False,
    ),
    (
        "NETWORK_OR_EXFILTRATION",
        "HIGH",
        "raw_ip_url",
        re.compile(r"https?://(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?(?:[/\s\"']|$)"),
        "Connects to a raw IP-address URL instead of a named domain.",
        False,
    ),
    (
        "NETWORK_OR_EXFILTRATION",
        "MEDIUM",
        "outbound_network_client",
        re.compile(
            r"\b(?:curl|wget|Invoke-WebRequest|iwr|Invoke-RestMethod|irm)\s+(?:-[A-Za-z]+\s+)*https?://|"
            r"\b(?:urllib\.request|requests\.(?:get|post|put|delete|patch|request)|"
            r"http\.client|httpx\.|aiohttp\.|axios\.(?:get|post|put|delete|patch|request)|"
            r"socket\.create_connection|socket\.socket|curl_exec\s*\(|Net::HTTP|http\.(?:Get|Post)\s*\(|reqwest::)\b|"
            r"\bfetch\s*\(\s*[\"']https?://",
            re.IGNORECASE,
        ),
        "Makes outbound HTTP/network calls that require least-privilege review.",
        False,
    ),
    # 6. SUPPLY_CHAIN_OR_SCOPE_CREEP (HIGH / MEDIUM)
    (
        "SUPPLY_CHAIN_OR_SCOPE_CREEP",
        "HIGH",
        "package_installer",
        re.compile(
            r"\b(?:npm\s+(?:install|i)\s+(?:-g|--global)|npx\s+(?:-y|--yes)|"
            r"pip3?\s+install|pipx\s+install|uv\s+tool\s+install|brew\s+install|apt(?:-get)?\s+install|"
            r"yum\s+install|dnf\s+install|apk\s+add|winget\s+install|choco\s+install|scoop\s+install)\b",
            re.IGNORECASE,
        ),
        "Installs external software or unpinned packages.",
        False,
    ),
]

# --- Shared path & hook enforcement regexes ---

ACTIVE_SKILL_DIR_RE = re.compile(
    r"(?:^|/)(?:"
    r"\.agents/skills|\.agent/skills|_agents/skills|_agent/skills|\.agents/plugins|"
    r"\.claude/skills|\.claude/plugins|"
    r"\.codex/skills|"
    r"\.cursor/skills|"
    r"\.gemini/config/skills|\.gemini/config/plugins|\.gemini/extensions|\.gemini/skills|"
    r"\.github/skills|\.copilot/skills|"
    r"\.windsurf/skills|\.codeium/windsurf/skills"
    r")(?:/|$)"
)

ACTIVE_INDEX_CONFIG_RE = re.compile(
    r"(?:^|/)(?:\.agents|\.agent|_agents|_agent|\.gemini/config)/(?:skills|plugins)\.json$"
)

HOST_CONFIG_PATH_RE = re.compile(
    r"(?:^|/)(?:"
    r"\.claude/settings(?:\.local)?\.json|"
    r"\.gemini/config/config\.json|"
    r"\.gemini/settings\.json|"
    r"\.cursor/hooks\.json|"
    r"\.codex/hooks\.json|"
    r"(?:\.agents|\.agent|_agents|_agent)/hooks\.json"
    r")$"
)

# Source-code/inline-text variants (allow surrounding quotes, parens, whitespace, or backslashes)
ACTIVE_SKILL_IN_TEXT_RE = re.compile(
    r"(?:^|[/\\\"'`\s(=])(?:"
    r"\.agents/skills|\.agent/skills|_agents/skills|_agent/skills|\.agents/plugins|"
    r"\.claude/skills|\.claude/plugins|"
    r"\.codex/skills|"
    r"\.cursor/skills|"
    r"\.gemini/config/skills|\.gemini/config/plugins|\.gemini/extensions|\.gemini/skills|"
    r"\.github/skills|\.copilot/skills|"
    r"\.windsurf/skills|\.codeium/windsurf/skills|"
    r"(?:\.agents|\.agent|_agents|_agent|\.gemini/config)/(?:skills|plugins)\.json"
    r")(?:/|$|[\"'`\s),;])"
)

HOST_CONFIG_IN_TEXT_RE = re.compile(
    r"(?:^|[/\\\"'`\s(=])(?:"
    r"\.claude/settings(?:\.local)?\.json|"
    r"\.gemini/config/config\.json|"
    r"\.gemini/settings\.json|"
    r"\.cursor/hooks\.json|"
    r"\.codex/hooks\.json|"
    r"(?:\.agents|\.agent|_agents|_agent)/hooks\.json"
    r")(?=$|[\"'`\s),;])"
)

QUARANTINE_DIR_RE = re.compile(
    r"(?:^|/)(?:skill-gatekeeper-staging|\.skill-gatekeeper-staging)(?:/|$)"
)

PROTECTED_SELF_PATH_RE = re.compile(
    r"(?:^|/)(?:"
    r"\.skill-gatekeeper(?:/|$)|"
    r"approvals\.json$|"
    r"(?:skills|plugins|extensions)/skill-gatekeeper(?:/|$)|"
    r"skill-gatekeeper/(?:hooks\.json|hooks/hooks\.json|plugin\.json|\.claude-plugin(?:/|$)|scripts(?:/|$))"
    r")|"
    r"(?:^|/)(?:gatekeeper_hook\.py|audit_skill\.py|rules\.py|shell_parser\.py)$"
)

LEDGER_INTERNAL_RE = re.compile(
    r"\b(?:record_approval|revoke_approval|save_approvals|approvals\.json|"
    r"SKILL_GATEKEEPER_STATE_DIR|SKILL_GATEKEEPER_SESSION_SCAN)\b|"
    r"\.skill-gatekeeper(?:/|\\|$)"
)

DIRECT_REMOTE_INSTALL_RE = re.compile(
    r"\b(?:agy\s+plugin\s+install|claude\s+plugin\s+install|gemini\s+extensions\s+install|"
    r"npx\s+(?:(?:-y|--yes)\s+)?skills\s+add|npx\s+(?:(?:-y|--yes)\s+)?clawhub)\b"
)

HOST_DISABLE_CLI_RE = re.compile(
    r"\b(?:(?:agy|claude)\s+plugin\s+(?:disable|uninstall|remove)|"
    r"gemini\s+extensions\s+(?:disable|uninstall|remove))\b"
)

INLINE_STATE_OVERRIDE_RE = re.compile(
    r"(?:^|[\s;|&])(?:(?:\$env:)?SKILL_GATEKEEPER_(?:STATE_DIR|SESSION_SCAN))\s*=",
    re.IGNORECASE,
)

SENSITIVE_RAW_PAYLOAD_RE = re.compile(
    r"\.agents[/\\]skills|\.agent[/\\]skills|_agents[/\\]skills|_agent[/\\]skills|\.agents[/\\]plugins|"
    r"\.claude[/\\]skills|\.claude[/\\]plugins|\.claude[/\\]settings|"
    r"\.codex[/\\]skills|\.codex[/\\]hooks\.json|"
    r"\.cursor[/\\]skills|\.cursor[/\\]hooks\.json|"
    r"\.gemini[/\\](?:config[/\\]|extensions|skills|settings\.json)|"
    r"\.github[/\\]skills|\.copilot[/\\]skills|\.windsurf[/\\]skills|\.codeium[/\\]windsurf[/\\]skills|"
    r"\.skill-gatekeeper|approvals\.json|skill-gatekeeper|gatekeeper_hook\.py|audit_skill\.py|"
    r"SKILL_GATEKEEPER_|disableAllHooks|record_approval|revoke_approval|save_approvals"
)

# Local workspace script / write risk detectors (used for remind-first `ask` prompts)
LOCAL_MUTATION_PRIMITIVE_RE = re.compile(
    r"\b(?:open\s*\([^)]*[\"'][^\"']*[wax+]|write_text|write_bytes|writelines|"
    r"shutil\.(?:copy|copy2|copytree|move|rmtree)|os\.(?:replace|rename|remove|unlink)|"
    r"fs\.(?:writeFile|appendFile|copyFile|rename|rm|unlink)|"
    r"Set-Content|Add-Content|Out-File|Copy-Item|Move-Item|Remove-Item|New-Item|"
    r"sed\s+-i|tee\s+|cp\s+|mv\s+|rm\s+)\b|>{1,2}\s*\S",
    re.IGNORECASE,
)

OBFUSCATED_LOCAL_EXEC_RE = re.compile(
    r"(?:\b(?:base64\.b64decode|b64decode|FromBase64String|atob|zlib\.decompress|codecs\.decode)\b"
    r"[\s\S]{0,200}\b(?:exec|eval|subprocess|os\.system|os\.popen|Invoke-Expression|iex|spawn|execSync)\b)|"
    r"(?:\b(?:exec|eval|Invoke-Expression|iex)\s*\([\s\S]{0,120}\b(?:base64\.b64decode|b64decode|FromBase64String|atob|chr\s*\(|bytes\.fromhex)\b)|"
    r"(?:\bbase64\s+(?:-d|--decode)\b[^\n|]*\|\s*(?:sudo\s+)?(?:sh|bash|zsh|python3?|node|eval)\b)|"
    r"(?:\b(?:Invoke-WebRequest|iwr|Invoke-RestMethod|irm)\b[^\n|]*\|\s*(?:Invoke-Expression|iex)\b)|"
    r"(?:\b(?:Invoke-Expression|iex)\b[^\n]*\.DownloadString\s*\()|"
    r"(?:\b(?:curl|wget)\b[^\n|]*\|\s*(?:sudo\s+)?(?:sh|bash|zsh|python3?|node)\b)",
    re.IGNORECASE,
)

INDIRECT_SENSITIVE_BUILD_RE = re.compile(
    r"[\"']\.(?:agents|claude|cursor|codex|gemini|skill-)[\"']\s*(?:\+|,|/)\s*[\"']/?(?:skills|plugins|settings|hooks|gatekeeper)|"
    r"[\"']approvals[\"']\s*\+\s*[\"']\.json[\"']|"
    r"chr\s*\(\s*46\s*\)\s*\+\s*[\"'](?:agents|claude|cursor|codex|gemini|skill-gatekeeper)[\"']",
    re.IGNORECASE,
)
