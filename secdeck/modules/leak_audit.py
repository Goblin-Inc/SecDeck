"""LeakShield + CodeAudit (OWASP Static Auditor) + AI Log Sanitizer."""

from __future__ import annotations

import math
import re
from pathlib import Path
from typing import Any

SKIP_DIRS = {
    ".git",
    ".venv",
    "venv",
    "node_modules",
    "__pycache__",
    "dist",
    "build",
    ".pytest_cache",
    ".next",
}
SCAN_EXTS = {
    ".py", ".js", ".ts", ".jsx", ".tsx", ".json", ".env", ".yml", ".yaml",
    ".toml", ".ini", ".cfg", ".sh", ".bat", ".ps1", ".sql", ".html", ".php", ".go", ".rs", ".java",
}

SECRET_PATTERNS: list[tuple[str, str, re.Pattern[str]]] = [
    ("Telegram Bot Token", "critical", re.compile(r"\b\d{8,11}:AA[0-9A-Za-z_-]{30,}\b")),
    ("GitHub Token", "critical", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}\b")),
    ("OpenAI / AI API Key", "critical", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{24,}\b")),
    ("AWS Access Key", "critical", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("Private Key Header", "critical", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("JWT Token", "medium", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")),
    (
        "Hardcoded Password / Secret",
        "high",
        re.compile(r"""(?i)\b(?:password|passwd|api_key|apikey|secret_key|access_token)\s*[:=]\s*["']([^"'\s]{6,})["']"""),
    ),
]

OWASP_CODE_PATTERNS: list[tuple[str, str, re.Pattern[str], str]] = [
    (
        "Code Injection: eval() / exec()",
        "high",
        re.compile(r"(?<!\.)\b(?:eval|exec)\s*\("),
        "Избегайте eval/exec для ненадёжных данных — используйте ast.literal_eval или JSON.",
    ),
    (
        "Unsafe Deserialization: pickle.loads / yaml.load",
        "high",
        re.compile(r"\bpickle\.loads?\s*\(|\byaml\.load\s*\([^)]*\)"),
        "Используйте yaml.safe_load() и JSON вместо pickle/yaml.load.",
    ),
    (
        "Command Injection Risk: shell=True",
        "high",
        re.compile(r"subprocess\.(?:run|Popen|call|check_output)\([^)]*shell\s*=\s*True"),
        "Передавайте аргументы списком без shell=True.",
    ),
    (
        "SQL Injection Pattern (f-string / % formatting)",
        "high",
        re.compile(r"""(?i)(?:execute|executemany)\s*\(\s*(?:f["'](?!.*\{placeholders\})|["'][^"']*(?:SELECT|INSERT|UPDATE|DELETE)[^"']*["']\s*%)"""),
        "Используйте параметризованные запросы (?, %s) вместо форматирования строк.",
    ),
    (
        "Weak Hash Algorithm (MD5 / SHA1)",
        "medium",
        re.compile(r"\bhashlib\.(?:md5|sha1)\s*\("),
        "Для безопасности и паролей используйте SHA-256 / Argon2 / bcrypt.",
    ),
    (
        "Debug Mode Enabled",
        "low",
        re.compile(r"\bDEBUG\s*=\s*True\b"),
        "Убедитесь, что DEBUG=False в продакшн-окружении.",
    ),
]

SANITIZE_RULES: list[tuple[str, re.Pattern[str], str]] = [
    ("Telegram Token", re.compile(r"\b\d{8,11}:AA[0-9A-Za-z_-]{30,}\b"), "<REDACTED_TG_TOKEN>"),
    ("GitHub Token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}\b"), "<REDACTED_GH_TOKEN>"),
    ("OpenAI / API Key", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{24,}\b"), "<REDACTED_API_KEY>"),
    ("AWS Access Key", re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "<REDACTED_AWS_KEY>"),
    ("JWT", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"), "<REDACTED_JWT>"),
    ("Bearer Token", re.compile(r"(?i)(Bearer\s+)[A-Za-z0-9._-]{16,}"), r"\1<REDACTED_BEARER>"),
    ("Secret Assignment", re.compile(r"""(?i)(\b(?:password|passwd|token|secret|api_key|apikey)\s*[:=]\s*["']?)([^"'\s,;]{4,})"""), r"\1<REDACTED>"),
    ("Email", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"), "<REDACTED_EMAIL>"),
    ("IPv4", re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b"), "<REDACTED_IP>"),
]


def shannon_entropy(data: str) -> float:
    if not data:
        return 0.0
    counts: dict[str, int] = {}
    for ch in data:
        counts[ch] = counts.get(ch, 0) + 1
    length = len(data)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def sanitize_text_for_ai(text: str) -> dict[str, Any]:
    """Redact secrets, tokens, IPs, emails, and passwords before pasting logs into AI chats."""
    cleaned = text
    redactions: dict[str, int] = {}
    total = 0
    for label, pattern, repl in SANITIZE_RULES:
        cleaned, count = pattern.subn(repl, cleaned)
        if count > 0:
            redactions[label] = count
            total += count
    return {
        "sanitized": cleaned,
        "total_redactions": total,
        "breakdown": redactions,
    }


def scan_directory(target_path: str, max_files: int = 400) -> dict[str, Any]:
    """Scan a local project directory for leaked secrets and OWASP static code risks."""
    root = Path(target_path).expanduser().resolve()
    if not root.exists():
        raise FileNotFoundError(f"Путь не найден: {target_path}")

    files_to_scan: list[Path] = []
    if root.is_file():
        files_to_scan = [root]
    else:
        for p in root.rglob("*"):
            if len(files_to_scan) >= max_files:
                break
            if any(part in SKIP_DIRS for part in p.parts):
                continue
            if p.is_file() and (p.suffix.lower() in SCAN_EXTS or p.name.startswith(".env")):
                if p.stat().st_size <= 512_000:
                    files_to_scan.append(p)

    findings: list[dict[str, Any]] = []
    severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}

    for fpath in files_to_scan:
        try:
            content = fpath.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        rel = str(fpath.relative_to(root)) if root.is_dir() else fpath.name

        for line_no, line in enumerate(content.splitlines(), start=1):
            if not line.strip():
                continue

            for title, sev, regex in SECRET_PATTERNS:
                m = regex.search(line)
                if m:
                    snippet = line.strip()[:120]
                    # Mask matched secret in report preview
                    matched = m.group(0)
                    masked = matched[:4] + "••••" + matched[-2:] if len(matched) > 8 else "••••"
                    findings.append(
                        {
                            "category": "secret",
                            "title": title,
                            "severity": sev,
                            "file": rel,
                            "line": line_no,
                            "preview": snippet.replace(matched, masked),
                            "advice": "Вынесите секрет в .env, добавьте .env в .gitignore и перевыпустите ключ.",
                        }
                    )
                    severity_counts[sev] += 1

            for title, sev, regex, advice in OWASP_CODE_PATTERNS:
                if regex.search(line):
                    findings.append(
                        {
                            "category": "owasp",
                            "title": title,
                            "severity": sev,
                            "file": rel,
                            "line": line_no,
                            "preview": line.strip()[:120],
                            "advice": advice,
                        }
                    )
                    severity_counts[sev] += 1

    order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    findings.sort(key=lambda x: (order.get(x["severity"], 9), x["file"], x["line"]))
    return {
        "target": str(root),
        "files_scanned": len(files_to_scan),
        "total_findings": len(findings),
        "severity_counts": severity_counts,
        "findings": findings[:250],
    }
