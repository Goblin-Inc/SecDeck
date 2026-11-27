"""Safe Plugin Manager for SecDeck with Inspect-Before-Run & SHA-256 tamper protection.

Every local or GitHub-imported plugin starts QUARANTINED until the user inspects its
source code & automated risk report and explicitly trusts its current SHA-256 hash.
If any file in a trusted plugin changes later, trust is automatically revoked!
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
from datetime import datetime
from pathlib import Path
from typing import Any

GITHUB_URL_RE = re.compile(r"^https://github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+?)(?:\.git)?/?$")
CODE_EXTS = {".py", ".sh", ".bat", ".ps1", ".js", ".ts"}

RISK_RULES: list[tuple[str, str, re.Pattern[str]]] = [
    ("Доступ к приватным ключам / системным паролям", "critical", re.compile(r"(?:\.ssh|id_rsa|/etc/shadow|\.aws/credentials)")),
    ("Рекурсивное удаление файлов", "critical", re.compile(r"(?:rm\s+-rf|shutil\.rmtree)")),
    ("Динамическое исполнение кода (eval/exec)", "high", re.compile(r"\b(?:eval|exec)\s*\(")),
    ("Запуск shell-команд (shell=True / os.system)", "high", re.compile(r"(?:shell\s*=\s*True|\bos\.system\s*\()")),
    ("Сетевые запросы (requests / urllib / socket / curl)", "medium", re.compile(r"\b(?:requests\.|urllib\.|httpx\.|socket\.|curl\s+|wget\s+)")),
    ("Чтение .env / переменных окружения", "medium", re.compile(r"(?:\.env\b|os\.environ)")),
]


class PluginManager:
    def __init__(self, plugins_dir: Path, data_dir: Path) -> None:
        self.plugins_dir = Path(plugins_dir)
        self.data_dir = Path(data_dir)
        self.trust_file = self.data_dir / "trusted_plugins.json"
        self.plugins_dir.mkdir(parents=True, exist_ok=True)
        self.data_dir.mkdir(parents=True, exist_ok=True)

    def _load_trust(self) -> dict[str, dict[str, Any]]:
        if not self.trust_file.exists():
            return {}
        try:
            return json.loads(self.trust_file.read_text(encoding="utf-8"))
        except Exception:
            return {}

    def _save_trust(self, data: dict[str, dict[str, Any]]) -> None:
        self.trust_file.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")

    def compute_plugin_hash(self, plugin_dir: Path) -> str:
        """Deterministic SHA-256 over all files inside the plugin directory (tamper detection)."""
        h = hashlib.sha256()
        for fpath in sorted(p for p in plugin_dir.rglob("*") if p.is_file() and ".git" not in p.parts):
            rel = str(fpath.relative_to(plugin_dir)).encode("utf-8")
            h.update(rel + b"\x00")
            h.update(fpath.read_bytes())
        return h.hexdigest()

    def inspect_plugin(self, plugin_dir: Path) -> dict[str, Any]:
        """Static Inspect-Before-Run security audit of plugin source code."""
        findings: list[dict[str, Any]] = []
        source_files: list[dict[str, str]] = []

        for fpath in sorted(p for p in plugin_dir.rglob("*") if p.is_file() and ".git" not in p.parts):
            if fpath.suffix.lower() not in CODE_EXTS and fpath.name != "plugin.json":
                continue
            if fpath.stat().st_size > 200_000:
                continue
            content = fpath.read_text(encoding="utf-8", errors="ignore")
            rel = str(fpath.relative_to(plugin_dir))
            if len(source_files) < 5:
                source_files.append({"file": rel, "content": content[:6000]})

            if fpath.name == "plugin.json":
                continue
            for line_no, line in enumerate(content.splitlines(), start=1):
                for title, sev, regex in RISK_RULES:
                    if regex.search(line):
                        findings.append(
                            {
                                "title": title,
                                "severity": sev,
                                "file": rel,
                                "line": line_no,
                                "preview": line.strip()[:120],
                            }
                        )

        severities = {f["severity"] for f in findings}
        if "critical" in severities:
            risk_level = "CRITICAL"
        elif "high" in severities:
            risk_level = "HIGH"
        elif "medium" in severities:
            risk_level = "MEDIUM"
        else:
            risk_level = "LOW"

        return {
            "risk_level": risk_level,
            "findings": findings[:80],
            "files": source_files,
        }

    def _read_manifest(self, plugin_dir: Path) -> dict[str, Any]:
        mpath = plugin_dir / "plugin.json"
        if mpath.exists():
            data = json.loads(mpath.read_text(encoding="utf-8"))
        else:
            # Auto-detect simple entrypoint for imported repos without manifest
            entry = ""
            for candidate in ("main.py", "run.py", "app.py"):
                if (plugin_dir / candidate).exists():
                    entry = candidate
                    break
            if not entry:
                py_files = sorted(plugin_dir.glob("*.py"))
                if py_files:
                    entry = py_files[0].name
            data = {
                "id": plugin_dir.name,
                "name": plugin_dir.name,
                "description": "Импортированный плагин (требует проверки кода перед запуском)",
                "entry": entry,
                "runtime": "python",
                "inputs": [],
            }
        data.setdefault("id", plugin_dir.name)
        data.setdefault("name", plugin_dir.name)
        data.setdefault("description", "")
        data.setdefault("entry", "main.py")
        data.setdefault("runtime", "python")
        data.setdefault("inputs", [])
        return data

    def list_plugins(self) -> list[dict[str, Any]]:
        trust_map = self._load_trust()
        out = []
        for pdir in sorted(p for p in self.plugins_dir.iterdir() if p.is_dir() and not p.name.startswith(".")):
            manifest = self._read_manifest(pdir)
            pid = manifest["id"]
            cur_hash = self.compute_plugin_hash(pdir)
            trust_rec = trust_map.get(pid)
            trusted = bool(trust_rec and trust_rec.get("sha256") == cur_hash)
            tampered = bool(trust_rec and trust_rec.get("sha256") != cur_hash)
            audit = self.inspect_plugin(pdir)
            out.append(
                {
                    **manifest,
                    "sha256": cur_hash[:16],
                    "trusted": trusted,
                    "tampered": tampered,
                    "risk_level": audit["risk_level"],
                    "findings_count": len(audit["findings"]),
                    "source": (trust_rec or {}).get("source", manifest.get("source", "local")),
                }
            )
        return out

    def get_plugin_inspection(self, plugin_id: str) -> dict[str, Any]:
        pdir = self._resolve_plugin_dir(plugin_id)
        manifest = self._read_manifest(pdir)
        cur_hash = self.compute_plugin_hash(pdir)
        trust_rec = self._load_trust().get(plugin_id)
        audit = self.inspect_plugin(pdir)
        return {
            "plugin": manifest,
            "sha256": cur_hash,
            "trusted": bool(trust_rec and trust_rec.get("sha256") == cur_hash),
            "tampered": bool(trust_rec and trust_rec.get("sha256") != cur_hash),
            "audit": audit,
        }

    def _resolve_plugin_dir(self, plugin_id: str) -> Path:
        if not re.fullmatch(r"[A-Za-z0-9_.-]+", plugin_id):
            raise ValueError("Некорректный ID плагина")
        pdir = (self.plugins_dir / plugin_id).resolve()
        if not str(pdir).startswith(str(self.plugins_dir.resolve())) or not pdir.is_dir():
            raise FileNotFoundError(f"Плагин '{plugin_id}' не найден")
        return pdir

    def set_trust(self, plugin_id: str, trusted: bool) -> dict[str, Any]:
        pdir = self._resolve_plugin_dir(plugin_id)
        trust_map = self._load_trust()
        cur_hash = self.compute_plugin_hash(pdir)
        if trusted:
            manifest = self._read_manifest(pdir)
            trust_map[plugin_id] = {
                "sha256": cur_hash,
                "source": manifest.get("source", "local"),
                "trusted_at": datetime.now().isoformat(timespec="seconds"),
            }
        else:
            trust_map.pop(plugin_id, None)
        self._save_trust(trust_map)
        return {"plugin_id": plugin_id, "trusted": trusted, "sha256": cur_hash[:16]}

    def import_from_github(self, repo_url: str) -> dict[str, Any]:
        """Clone a GitHub repository into plugins/ in QUARANTINED (untrusted) state for inspection."""
        m = GITHUB_URL_RE.match(repo_url.strip())
        if not m:
            raise ValueError("Укажите корректную ссылку вида https://github.com/owner/repo")
        owner, repo = m.group(1), m.group(2)
        plugin_id = re.sub(r"[^A-Za-z0-9_.-]", "_", f"{owner}_{repo}")[:48]
        dest = self.plugins_dir / plugin_id
        if dest.exists():
            raise ValueError(f"Плагин '{plugin_id}' уже существует в папке plugins/")

        clean_url = f"https://github.com/{owner}/{repo}.git"
        res = subprocess.run(
            ["git", "clone", "--depth", "1", "--no-recurse-submodules", clean_url, str(dest)],
            capture_output=True,
            text=True,
            timeout=45,
            check=False,
        )
        if res.returncode != 0:
            shutil.rmtree(dest, ignore_errors=True)
            raise RuntimeError(f"Не удалось клонировать репозиторий: {res.stderr.strip()[:200]}")

        # Ensure plugin.json exists with source metadata (remains UNTRUSTED!)
        manifest = self._read_manifest(dest)
        manifest["id"] = plugin_id
        manifest["source"] = f"https://github.com/{owner}/{repo}"
        (dest / "plugin.json").write_text(json.dumps(manifest, indent=2, ensure_ascii=False), encoding="utf-8")

        return self.get_plugin_inspection(plugin_id)

    def create_local_plugin(
        self,
        plugin_id: str,
        name: str,
        description: str,
        code: str,
        runtime: str = "python",
    ) -> dict[str, Any]:
        """Scaffold a new local plugin into plugins/ in QUARANTINED state for inspection."""
        clean_id = re.sub(r"[^A-Za-z0-9_.-]", "_", plugin_id.strip())[:40]
        if not clean_id:
            raise ValueError("Укажите корректный ID плагина (латиница/цифры)")
        if runtime not in ("python", "bash"):
            raise ValueError("Поддерживаются только python и bash")
        dest = self.plugins_dir / clean_id
        if dest.exists():
            raise ValueError(f"Плагин '{clean_id}' уже существует")

        dest.mkdir(parents=True, exist_ok=False)
        entry = "main.py" if runtime == "python" else "main.sh"
        manifest = {
            "id": clean_id,
            "name": name.strip() or clean_id,
            "description": description.strip(),
            "entry": entry,
            "runtime": runtime,
            "source": "local",
            "inputs": [],
        }
        (dest / "plugin.json").write_text(json.dumps(manifest, indent=2, ensure_ascii=False), encoding="utf-8")
        (dest / entry).write_text(code, encoding="utf-8")
        return self.get_plugin_inspection(clean_id)

    def remove_plugin(self, plugin_id: str) -> bool:
        pdir = self._resolve_plugin_dir(plugin_id)
        shutil.rmtree(pdir)
        trust_map = self._load_trust()
        trust_map.pop(plugin_id, None)
        self._save_trust(trust_map)
        return True

    def run_plugin(self, plugin_id: str, inputs: dict[str, str] | None = None, timeout: int = 25) -> dict[str, Any]:
        """Execute a verified trusted plugin with captured stdout/stderr and strict timeout."""
        pdir = self._resolve_plugin_dir(plugin_id)
        manifest = self._read_manifest(pdir)
        cur_hash = self.compute_plugin_hash(pdir)
        trust_rec = self._load_trust().get(plugin_id)

        if not trust_rec or trust_rec.get("sha256") != cur_hash:
            raise PermissionError(
                "Плагин находится в карантине (или его код был изменён). "
                "Сначала проверьте код через «Инспекция» и нажмите «Доверять»."
            )

        entry = manifest.get("entry", "")
        entry_path = (pdir / entry).resolve()
        if not entry or not str(entry_path).startswith(str(pdir)) or not entry_path.is_file():
            raise FileNotFoundError(f"Точка входа '{entry}' не найдена в плагине")

        runtime = manifest.get("runtime", "python")
        if runtime == "python":
            cmd = [sys.executable, str(entry_path)]
        elif runtime == "bash":
            cmd = ["bash", str(entry_path)]
        else:
            raise ValueError(f"Неподдерживаемый runtime: {runtime}")

        safe_path_parts = [str(Path(sys.executable).parent)]
        if os.environ.get("PATH"):
            safe_path_parts.append(os.environ["PATH"])
        env: dict[str, str] = {"PATH": os.pathsep.join(safe_path_parts)}
        for keep_key in ("HOME", "USER", "USERPROFILE", "SYSTEMROOT", "TEMP", "TMP"):
            if os.environ.get(keep_key):
                env[keep_key] = os.environ[keep_key]
        for k, v in (inputs or {}).items():
            safe_k = re.sub(r"[^A-Za-z0-9_]", "_", k).upper()
            env[f"SECDECK_INPUT_{safe_k}"] = str(v)

        proc = subprocess.run(
            cmd,
            cwd=str(pdir),
            env=env,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        return {
            "plugin_id": plugin_id,
            "exit_code": proc.returncode,
            "stdout": proc.stdout[:12000],
            "stderr": proc.stderr[:4000],
        }
