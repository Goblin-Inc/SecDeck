"""Comprehensive verification tests for SecDeck v0.1.0-alpha."""

from __future__ import annotations

import base64
import json
from pathlib import Path

from fastapi.testclient import TestClient

from secdeck.app import create_app


def _make_client(tmp_path: Path) -> tuple[TestClient, Path]:
    pdir = tmp_path / "plugins"
    ddir = tmp_path / "data"
    pdir.mkdir()
    ddir.mkdir()
    app = create_app(plugins_dir=pdir, data_dir=ddir)
    return TestClient(app), pdir


def test_net_radar_and_kill_guard(tmp_path: Path):
    client, _ = _make_client(tmp_path)
    r = client.get("/api/net/snapshot")
    assert r.status_code == 200
    data = r.json()
    assert "hostname" in data and "summary" in data and "graph" in data

    # Must refuse PID <= 1
    bad = client.post("/api/net/kill/1")
    assert bad.status_code == 400


def test_leak_shield_code_audit_and_ai_sanitizer(tmp_path: Path):
    client, _ = _make_client(tmp_path)
    proj = tmp_path / "sample_repo"
    proj.mkdir()
    (proj / "bad.py").write_text(
        'TOKEN = "111111111:AAFakeDemoTokenForUnitTestOnly1234567890"\n'
        'res = eval(user_input)\n'
        'DEBUG = True\n',
        encoding="utf-8",
    )

    scan = client.post("/api/audit/scan-path", json={"path": str(proj)})
    assert scan.status_code == 200
    body = scan.json()
    assert body["severity_counts"]["critical"] >= 1
    assert body["severity_counts"]["high"] >= 1
    assert body["severity_counts"]["low"] >= 1

    # AI Log Sanitizer
    log_text = "Error connecting to 192.168.1.45 with Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abc1234567890 and user@example.com"
    san = client.post("/api/audit/sanitize", json={"text": log_text})
    assert san.status_code == 200
    cleaned = san.json()["sanitized"]
    assert "192.168.1.45" not in cleaned
    assert "user@example.com" not in cleaned
    assert "<REDACTED_IP>" in cleaned
    assert "<REDACTED_EMAIL>" in cleaned


def test_crypto_deck_jwt_hashes_codec_and_aes(tmp_path: Path):
    client, _ = _make_client(tmp_path)

    # JWT with alg: none should trigger critical warning
    hdr = base64.urlsafe_b64encode(json.dumps({"alg": "none", "typ": "JWT"}).encode()).decode().rstrip("=")
    pld = base64.urlsafe_b64encode(json.dumps({"sub": "admin", "exp": 1000}).encode()).decode().rstrip("=")
    jwt_resp = client.post("/api/crypto/jwt", json={"token": f"{hdr}.{pld}."})
    assert jwt_resp.status_code == 200
    warns = " ".join(jwt_resp.json()["warnings"])
    assert "none" in warns and "истёк" in warns

    # Hashes & Codec
    h = client.post("/api/crypto/hash", json={"text": "secdeck", "hmac_key": "k"}).json()
    assert len(h["sha256"]) == 64 and len(h["hmac_sha256"]) == 64
    enc = client.post("/api/crypto/codec", json={"text": "hello", "mode": "b64_encode"}).json()["result"]
    dec = client.post("/api/crypto/codec", json={"text": enc, "mode": "b64_decode"}).json()["result"]
    assert dec == "hello"

    # Password generator
    pw = client.post("/api/crypto/password", json={"length": 24, "use_symbols": True}).json()
    assert len(pw["password"]) == 24 and pw["entropy_bits"] > 100

    # AES-256-GCM round-trip
    aes_enc = client.post("/api/crypto/aes-encrypt", json={"text": "top secret data", "passphrase": "strong-pass"}).json()
    aes_dec = client.post("/api/crypto/aes-decrypt", json={"text": aes_enc["ciphertext_b64"], "passphrase": "strong-pass"}).json()
    assert aes_dec["plaintext"] == "top secret data"


def test_safe_plugin_quarantine_inspect_run_and_tamper_revoke(tmp_path: Path):
    client, pdir = _make_client(tmp_path)

    # Create a custom plugin in quarantine
    my_plug = pdir / "demo_plug"
    my_plug.mkdir()
    (my_plug / "plugin.json").write_text(
        json.dumps({"id": "demo_plug", "name": "Demo Plugin", "entry": "main.py", "runtime": "python", "inputs": []}),
        encoding="utf-8",
    )
    (my_plug / "main.py").write_text('print("HELLO_FROM_SECDECK")\n', encoding="utf-8")

    # 1) Untrusted plugin MUST be blocked (403)
    blocked = client.post("/api/plugins/demo_plug/run", json={"inputs": {}})
    assert blocked.status_code == 403

    # 2) Inspect returns LOW risk
    insp = client.get("/api/plugins/demo_plug/inspect")
    assert insp.status_code == 200
    assert insp.json()["audit"]["risk_level"] == "LOW"

    # 3) Trust & run succeeds
    tr = client.post("/api/plugins/demo_plug/trust", json={"trusted": True})
    assert tr.status_code == 200 and tr.json()["trusted"] is True
    ran = client.post("/api/plugins/demo_plug/run", json={"inputs": {}})
    assert ran.status_code == 200
    assert "HELLO_FROM_SECDECK" in ran.json()["stdout"]

    # 4) Tampering with plugin source MUST auto-revoke trust & flag HIGH risk!
    (my_plug / "main.py").write_text('eval("1+1")\n', encoding="utf-8")
    blocked_again = client.post("/api/plugins/demo_plug/run", json={"inputs": {}})
    assert blocked_again.status_code == 403
    insp2 = client.get("/api/plugins/demo_plug/inspect").json()
    assert insp2["tampered"] is True
    assert insp2["audit"]["risk_level"] == "HIGH"


def test_beta_host_audit_and_web_probe_analysis(tmp_path: Path):
    from secdeck.modules.web_probe import analyze_headers_dict

    client, _ = _make_client(tmp_path)

    # HostAudit endpoint
    ha = client.get("/api/host/audit")
    assert ha.status_code == 200
    body = ha.json()
    assert 0 <= body["score"] <= 100
    assert body["grade"] in ("A", "B", "C", "D")
    assert isinstance(body["checks"], list) and len(body["checks"]) >= 3

    # WebProbe pure header/cookie/CORS evaluation (no network needed)
    strong = analyze_headers_dict(
        {
            "Strict-Transport-Security": "max-age=31536000",
            "Content-Security-Policy": "default-src 'self'",
            "X-Content-Type-Options": "nosniff",
            "X-Frame-Options": "DENY",
            "Referrer-Policy": "strict-origin-when-cross-origin",
            "Permissions-Policy": "camera=()",
        },
        is_https=True,
        set_cookies=["session=abc; HttpOnly; Secure; SameSite=Strict"],
    )
    assert strong["grade"] == "A+" and strong["score"] == 100

    weak = analyze_headers_dict(
        {
            "Server": "Apache/2.4.49",
            "Access-Control-Allow-Origin": "*",
            "Access-Control-Allow-Credentials": "true",
        },
        is_https=False,
        set_cookies=["sid=123"],
    )
    assert weak["score"] < 30 and weak["grade"] == "D"


def test_release_v1_plugin_creator_and_reports(tmp_path: Path):
    client, _ = _make_client(tmp_path)

    # Health check v1.0.0
    h = client.get("/api/health")
    assert h.status_code == 200 and h.json()["version"] == "1.0.0"

    # Create local plugin via UI endpoint -> starts quarantined!
    created = client.post(
        "/api/plugins/create",
        json={
            "plugin_id": "hello_v1",
            "name": "Hello V1",
            "description": "Test release plugin",
            "runtime": "python",
            "code": 'print("RELEASE_V1_OK")\n',
        },
    )
    assert created.status_code == 200
    assert created.json()["trusted"] is False
    assert client.post("/api/plugins/hello_v1/run", json={"inputs": {}}).status_code == 403

    # Approve and run
    client.post("/api/plugins/hello_v1/trust", json={"trusted": True})
    ran = client.post("/api/plugins/hello_v1/run", json={"inputs": {}})
    assert ran.status_code == 200 and "RELEASE_V1_OK" in ran.json()["stdout"]

    # Save & list Markdown reports
    sv = client.post("/api/reports/save", json={"filename": "audit.md", "content": "# SecDeck v1.0"})
    assert sv.status_code == 200
    lst = client.get("/api/reports")
    assert lst.status_code == 200 and len(lst.json()["reports"]) == 1


