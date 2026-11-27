"""WebProbe — Passive defensive TLS, OWASP HTTP Headers, Cookie & CORS auditor."""

from __future__ import annotations

import socket
import ssl
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlparse

import httpx

SECURITY_HEADERS: list[tuple[str, str, int, str]] = [
    (
        "strict-transport-security",
        "Strict-Transport-Security (HSTS)",
        18,
        "Добавьте заголовок: Strict-Transport-Security: max-age=31536000; includeSubDomains",
    ),
    (
        "content-security-policy",
        "Content-Security-Policy (CSP)",
        22,
        "Настройте CSP для защиты от XSS и внедрения сторонних скриптов.",
    ),
    (
        "x-content-type-options",
        "X-Content-Type-Options",
        12,
        "Добавьте: X-Content-Type-Options: nosniff",
    ),
    (
        "x-frame-options",
        "X-Frame-Options (Clickjacking)",
        12,
        "Добавьте: X-Frame-Options: DENY (или SAMEORIGIN) / frame-ancestors в CSP.",
    ),
    (
        "referrer-policy",
        "Referrer-Policy",
        10,
        "Добавьте: Referrer-Policy: strict-origin-when-cross-origin",
    ),
    (
        "permissions-policy",
        "Permissions-Policy",
        8,
        "Ограничьте доступ к камере/микрофону/геолокации через Permissions-Policy.",
    ),
]


def _normalize_url(raw: str) -> str:
    url = raw.strip()
    if not url:
        raise ValueError("Укажите URL сайта (например: https://example.com)")
    if not url.startswith(("http://", "https://")):
        url = "https://" + url
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("Некорректный URL")
    return url


def _inspect_tls(hostname: str, port: int = 443) -> dict[str, Any]:
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((hostname, port), timeout=6) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
                proto = ssock.version() or ""
                cipher = ssock.cipher()
                not_after_str = cert.get("notAfter", "")
                days_left = None
                if not_after_str:
                    exp_dt = datetime.strptime(not_after_str, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                    days_left = (exp_dt - datetime.now(timezone.utc)).days
                issuer = dict(x[0] for x in cert.get("issuer", ())) if cert else {}
                subject = dict(x[0] for x in cert.get("subject", ())) if cert else {}
                return {
                    "ok": True,
                    "protocol": proto,
                    "cipher": cipher[0] if cipher else "",
                    "issuer": issuer.get("organizationName") or issuer.get("commonName") or "",
                    "subject": subject.get("commonName") or hostname,
                    "expires": not_after_str,
                    "days_left": days_left,
                }
    except Exception as exc:
        return {"ok": False, "error": str(exc)}


def analyze_headers_dict(headers: dict[str, str], is_https: bool = True, set_cookies: list[str] | None = None) -> dict[str, Any]:
    """Pure header/cookie evaluator (easy to unit-test without network)."""
    lower = {k.lower(): v for k, v in headers.items()}
    score = 100
    checks: list[dict[str, Any]] = []

    if not is_https:
        score -= 25
        checks.append(
            {
                "name": "HTTPS транспорт",
                "status": "fail",
                "detail": "Сайт отвечает по незашифрованному HTTP.",
                "fix": "Включите TLS/HTTPS и перенаправление 301 с HTTP на HTTPS.",
            }
        )
    else:
        checks.append({"name": "HTTPS транспорт", "status": "pass", "detail": "Используется HTTPS.", "fix": ""})

    for key, label, penalty, fix in SECURITY_HEADERS:
        val = lower.get(key)
        if val:
            checks.append({"name": label, "status": "pass", "detail": val[:120], "fix": ""})
        else:
            score -= penalty
            checks.append({"name": label, "status": "fail", "detail": "Заголовок отсутствует", "fix": fix})

    # Info disclosure headers
    leaks = [f"{h}: {lower[h]}" for h in ("server", "x-powered-by", "x-aspnet-version") if h in lower]
    if leaks:
        score -= 5
        checks.append(
            {
                "name": "Раскрытие версий сервера",
                "status": "warn",
                "detail": " | ".join(leaks),
                "fix": "Скройте точные версии ПО в заголовках Server / X-Powered-By.",
            }
        )

    # Permissive CORS
    aco = lower.get("access-control-allow-origin", "")
    acc = lower.get("access-control-allow-credentials", "").lower()
    if aco == "*" and acc == "true":
        score -= 15
        checks.append(
            {
                "name": "Опасная политика CORS",
                "status": "fail",
                "detail": "Access-Control-Allow-Origin: * вместе с Allow-Credentials: true",
                "fix": "Укажите белый список доверенных доменов вместо '*'.",
            }
        )

    # Set-Cookie flags check
    cookie_issues = []
    for raw_c in set_cookies or []:
        lc = raw_c.lower()
        cname = raw_c.split("=", 1)[0].strip()
        missing = [f for f in ("httponly", "secure", "samesite") if f not in lc]
        if missing:
            cookie_issues.append(f"{cname} (нет {', '.join(missing)})")
    if cookie_issues:
        score -= 8
        checks.append(
            {
                "name": "Флаги безопасности Cookies",
                "status": "warn",
                "detail": "; ".join(cookie_issues[:5]),
                "fix": "Установите HttpOnly, Secure и SameSite=Lax/Strict для сессионных cookies.",
            }
        )

    score = max(0, min(100, score))
    if score >= 92:
        grade = "A+"
    elif score >= 80:
        grade = "A"
    elif score >= 65:
        grade = "B"
    elif score >= 45:
        grade = "C"
    else:
        grade = "D"

    return {"score": score, "grade": grade, "checks": checks}


def probe_website(raw_url: str) -> dict[str, Any]:
    """Perform a single passive GET request + TLS check against a user-specified URL."""
    url = _normalize_url(raw_url)
    parsed = urlparse(url)
    hostname = parsed.hostname or ""
    port = parsed.port or (443 if parsed.scheme == "https" else 80)

    tls_info = _inspect_tls(hostname, port) if parsed.scheme == "https" else {"ok": False, "error": "HTTP (без TLS)"}

    with httpx.Client(follow_redirects=True, timeout=10.0) as client:
        resp = client.get(url, headers={"User-Agent": "SecDeck-WebProbe/0.2"})

    final_is_https = resp.url.scheme == "https"
    set_cookies = resp.headers.get_list("set-cookie")
    eval_res = analyze_headers_dict(dict(resp.headers), is_https=final_is_https, set_cookies=set_cookies)

    # Adjust score if TLS certificate is expiring soon or invalid
    score = eval_res["score"]
    if parsed.scheme == "https" and not tls_info.get("ok"):
        score = max(0, score - 20)
    elif isinstance(tls_info.get("days_left"), int) and tls_info["days_left"] < 21:
        score = max(0, score - 10)

    return {
        "requested_url": url,
        "final_url": str(resp.url),
        "status_code": resp.status_code,
        "tls": tls_info,
        "score": score,
        "grade": eval_res["grade"],
        "checks": eval_res["checks"],
    }
