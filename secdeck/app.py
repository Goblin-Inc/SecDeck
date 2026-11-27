"""SecDeck FastAPI local hub server (v1.0.0)."""

from __future__ import annotations

import re
from datetime import datetime
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from secdeck.modules.crypto_deck import (
    compute_hashes,
    decrypt_aes_gcm,
    encrypt_aes_gcm,
    generate_password,
    inspect_jwt,
    transform_codec,
)
from secdeck.modules.host_audit import run_host_audit
from secdeck.modules.leak_audit import sanitize_text_for_ai, scan_directory
from secdeck.modules.net_radar import snapshot_network, terminate_process_safe
from secdeck.modules.web_probe import probe_website
from secdeck.plugins_manager import PluginManager

BASE_DIR = Path(__file__).resolve().parent.parent
WEB_DIR = BASE_DIR / "web"
PLUGINS_DIR = BASE_DIR / "plugins"
DATA_DIR = BASE_DIR / "data"


class ScanPathRequest(BaseModel):
    path: str = Field(..., min_length=1, max_length=512)


class SanitizeRequest(BaseModel):
    text: str = Field(..., max_length=200_000)


class JwtRequest(BaseModel):
    token: str = Field(..., min_length=5, max_length=16_000)


class HashRequest(BaseModel):
    text: str = Field(..., max_length=100_000)
    hmac_key: str = Field("", max_length=2048)


class CodecRequest(BaseModel):
    text: str = Field(..., max_length=100_000)
    mode: str


class PasswordGenRequest(BaseModel):
    length: int = Field(20, ge=8, le=128)
    use_symbols: bool = True


class AesRequest(BaseModel):
    text: str = Field(..., max_length=200_000)
    passphrase: str = Field(..., min_length=1, max_length=512)


class ImportGithubRequest(BaseModel):
    repo_url: str = Field(..., min_length=15, max_length=300)


class TrustRequest(BaseModel):
    trusted: bool = True


class RunPluginRequest(BaseModel):
    inputs: dict[str, str] = Field(default_factory=dict)


class WebProbeRequest(BaseModel):
    url: str = Field(..., min_length=3, max_length=512)


class SaveReportRequest(BaseModel):
    filename: str = Field(..., min_length=1, max_length=80)
    content: str = Field(..., max_length=500_000)


class CreatePluginRequest(BaseModel):
    plugin_id: str = Field(..., min_length=2, max_length=40)
    name: str = Field(..., min_length=2, max_length=80)
    description: str = Field("", max_length=240)
    runtime: str = Field("python", pattern="^(python|bash)$")
    code: str = Field(..., min_length=1, max_length=100_000)


def create_app(plugins_dir: Path | None = None, data_dir: Path | None = None) -> FastAPI:
    pm = PluginManager(plugins_dir or PLUGINS_DIR, data_dir or DATA_DIR)

    app = FastAPI(title="SecDeck Cybersecurity Hub", version="1.0.0")

    @app.middleware("http")
    async def no_cache_static(request: Request, call_next):
        resp = await call_next(request)
        if request.url.path == "/" or request.url.path.startswith("/static/"):
            resp.headers["Cache-Control"] = "no-store, must-revalidate"
        return resp

    @app.get("/api/health")
    def health() -> dict[str, Any]:
        return {"status": "ok", "version": "1.0.0", "plugins_count": len(pm.list_plugins())}

    # ---------- Module 4 & 5: HostAudit & WebProbe (Beta) ----------

    @app.get("/api/host/audit")
    def host_audit() -> dict[str, Any]:
        return run_host_audit()

    @app.post("/api/web/probe")
    def web_probe(body: WebProbeRequest) -> dict[str, Any]:
        try:
            return probe_website(body.url)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
        except Exception as exc:
            raise HTTPException(status_code=502, detail=f"Не удалось проверить URL: {exc}")

    @app.get("/api/reports")
    def list_reports() -> dict[str, Any]:
        reports_dir = (data_dir or DATA_DIR).parent / "reports"
        if not reports_dir.exists():
            return {"reports": []}
        items = []
        for p in sorted(reports_dir.glob("*.md"), key=lambda x: x.stat().st_mtime, reverse=True)[:30]:
            items.append({"filename": p.name, "size": p.stat().st_size, "path": str(p)})
        return {"reports": items}

    @app.post("/api/reports/save")
    def save_report(body: SaveReportRequest) -> dict[str, Any]:
        safe_name = re.sub(r"[^A-Za-z0-9_.-]", "_", Path(body.filename).name)
        if not safe_name.endswith(".md"):
            safe_name += ".md"
        stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        reports_dir = (data_dir or DATA_DIR).parent / "reports"
        reports_dir.mkdir(parents=True, exist_ok=True)
        out_path = reports_dir / f"{stamp}_{safe_name}"
        out_path.write_text(body.content, encoding="utf-8")
        return {"saved": True, "path": str(out_path), "filename": out_path.name}

    # ---------- Module 1: NetRadar ----------

    @app.get("/api/net/snapshot")
    def net_snapshot() -> dict[str, Any]:
        return snapshot_network()

    @app.post("/api/net/kill/{pid}")
    def net_kill(pid: int) -> dict[str, Any]:
        try:
            return terminate_process_safe(pid)
        except Exception as exc:
            raise HTTPException(status_code=400, detail=str(exc))

    # ---------- Module 2: LeakShield + CodeAudit + AI Sanitizer ----------

    @app.post("/api/audit/scan-path")
    def audit_scan_path(body: ScanPathRequest) -> dict[str, Any]:
        try:
            return scan_directory(body.path)
        except FileNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc))
        except Exception as exc:
            raise HTTPException(status_code=400, detail=str(exc))

    @app.post("/api/audit/sanitize")
    def audit_sanitize(body: SanitizeRequest) -> dict[str, Any]:
        return sanitize_text_for_ai(body.text)

    # ---------- Module 3: CryptoDeck ----------

    @app.post("/api/crypto/jwt")
    def crypto_jwt(body: JwtRequest) -> dict[str, Any]:
        try:
            return inspect_jwt(body.token)
        except Exception as exc:
            raise HTTPException(status_code=400, detail=str(exc))

    @app.post("/api/crypto/hash")
    def crypto_hash(body: HashRequest) -> dict[str, Any]:
        return compute_hashes(body.text, body.hmac_key)

    @app.post("/api/crypto/codec")
    def crypto_codec(body: CodecRequest) -> dict[str, Any]:
        try:
            return transform_codec(body.text, body.mode)
        except Exception as exc:
            raise HTTPException(status_code=400, detail=str(exc))

    @app.post("/api/crypto/password")
    def crypto_password(body: PasswordGenRequest) -> dict[str, Any]:
        return generate_password(body.length, body.use_symbols)

    @app.post("/api/crypto/aes-encrypt")
    def crypto_aes_enc(body: AesRequest) -> dict[str, Any]:
        try:
            return encrypt_aes_gcm(body.text, body.passphrase)
        except Exception as exc:
            raise HTTPException(status_code=400, detail=str(exc))

    @app.post("/api/crypto/aes-decrypt")
    def crypto_aes_dec(body: AesRequest) -> dict[str, Any]:
        try:
            return decrypt_aes_gcm(body.text, body.passphrase)
        except Exception as exc:
            raise HTTPException(status_code=400, detail=f"Не удалось расшифровать (неверный пароль или данные): {exc}")

    # ---------- Safe Plugin Manager (Inspect-Before-Run) ----------

    @app.get("/api/plugins")
    def plugins_list() -> dict[str, Any]:
        return {"plugins": pm.list_plugins()}

    @app.get("/api/plugins/{plugin_id}/inspect")
    def plugin_inspect(plugin_id: str) -> dict[str, Any]:
        try:
            return pm.get_plugin_inspection(plugin_id)
        except FileNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc))
        except Exception as exc:
            raise HTTPException(status_code=400, detail=str(exc))

    @app.post("/api/plugins/{plugin_id}/trust")
    def plugin_trust(plugin_id: str, body: TrustRequest) -> dict[str, Any]:
        try:
            return pm.set_trust(plugin_id, body.trusted)
        except Exception as exc:
            raise HTTPException(status_code=400, detail=str(exc))

    @app.post("/api/plugins/{plugin_id}/run")
    def plugin_run(plugin_id: str, body: RunPluginRequest) -> dict[str, Any]:
        try:
            return pm.run_plugin(plugin_id, body.inputs)
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc))
        except Exception as exc:
            raise HTTPException(status_code=400, detail=str(exc))

    @app.post("/api/plugins/create")
    def plugin_create(body: CreatePluginRequest) -> dict[str, Any]:
        try:
            return pm.create_local_plugin(
                plugin_id=body.plugin_id,
                name=body.name,
                description=body.description,
                code=body.code,
                runtime=body.runtime,
            )
        except Exception as exc:
            raise HTTPException(status_code=400, detail=str(exc))

    @app.post("/api/plugins/import-github")
    def plugin_import_github(body: ImportGithubRequest) -> dict[str, Any]:
        try:
            return pm.import_from_github(body.repo_url)
        except Exception as exc:
            raise HTTPException(status_code=400, detail=str(exc))

    @app.delete("/api/plugins/{plugin_id}")
    def plugin_delete(plugin_id: str) -> dict[str, Any]:
        try:
            pm.remove_plugin(plugin_id)
            return {"deleted": True, "plugin_id": plugin_id}
        except Exception as exc:
            raise HTTPException(status_code=400, detail=str(exc))

    if WEB_DIR.exists():
        app.mount("/static", StaticFiles(directory=str(WEB_DIR)), name="static")

        @app.get("/")
        def index() -> FileResponse:
            return FileResponse(str(WEB_DIR / "index.html"))

    return app


app = create_app()
