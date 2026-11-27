"""CryptoDeck — Local mini-CyberChef (JWT inspector, hashes, encodings, password generator, AES-256-GCM)."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import math
import os
import secrets
import string
import time
import urllib.parse
from typing import Any

import bcrypt
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes


def _b64url_decode(segment: str) -> bytes:
    pad = "=" * (-len(segment) % 4)
    return base64.urlsafe_b64decode(segment + pad)


def inspect_jwt(token: str) -> dict[str, Any]:
    """Decode JWT header & payload locally (no external site) and highlight security warnings."""
    parts = token.strip().split(".")
    if len(parts) < 2:
        raise ValueError("Некорректный формат JWT (ожидается header.payload[.signature])")

    header = json.loads(_b64url_decode(parts[0]).decode("utf-8"))
    payload = json.loads(_b64url_decode(parts[1]).decode("utf-8"))
    warnings: list[str] = []

    alg = str(header.get("alg", "")).lower()
    if alg in ("none", ""):
        warnings.append("КРИТИЧНО: алгоритм подписи alg='none' (токен не защищён подписью!).")
    elif alg.startswith("hs"):
        warnings.append(f"Симметричный алгоритм ({header.get('alg')}): убедитесь, что секретный ключ длинный (>=256 бит).")

    now = int(time.time())
    if "exp" in payload:
        exp = int(payload["exp"])
        if exp < now:
            warnings.append("Срок действия токена (exp) уже истёк.")
    else:
        warnings.append("В токене отсутствует поле exp (бессрочный токен — риск при утечке).")

    if len(parts) < 3 or not parts[2]:
        warnings.append("Отсутствует секция подписи.")

    return {
        "header": header,
        "payload": payload,
        "has_signature": len(parts) >= 3 and bool(parts[2]),
        "warnings": warnings,
    }


def compute_hashes(text: str, hmac_key: str = "") -> dict[str, Any]:
    raw = text.encode("utf-8")
    out: dict[str, Any] = {
        "sha256": hashlib.sha256(raw).hexdigest(),
        "sha512": hashlib.sha512(raw).hexdigest(),
        "sha1_legacy": hashlib.sha1(raw).hexdigest(),
        "md5_legacy": hashlib.md5(raw).hexdigest(),
        "bcrypt": bcrypt.hashpw(raw[:72], bcrypt.gensalt(rounds=10)).decode("utf-8"),
    }
    if hmac_key:
        out["hmac_sha256"] = hmac.new(hmac_key.encode("utf-8"), raw, hashlib.sha256).hexdigest()
    return out


def transform_codec(text: str, mode: str) -> dict[str, str]:
    if mode == "b64_encode":
        res = base64.b64encode(text.encode("utf-8")).decode("ascii")
    elif mode == "b64_decode":
        res = base64.b64decode(text.encode("ascii")).decode("utf-8", errors="replace")
    elif mode == "hex_encode":
        res = text.encode("utf-8").hex()
    elif mode == "hex_decode":
        res = bytes.fromhex(text.strip()).decode("utf-8", errors="replace")
    elif mode == "url_encode":
        res = urllib.parse.quote(text, safe="")
    elif mode == "url_decode":
        res = urllib.parse.unquote(text)
    else:
        raise ValueError(f"Неизвестный режим: {mode}")
    return {"mode": mode, "result": res}


def generate_password(length: int = 20, use_symbols: bool = True) -> dict[str, Any]:
    length = max(8, min(128, length))
    alphabet = string.ascii_letters + string.digits + ("!@#$%^&*-_=+" if use_symbols else "")
    pwd = "".join(secrets.choice(alphabet) for _ in range(length))
    entropy_bits = round(length * math.log2(len(alphabet)), 1)
    strength = "Очень надёжный" if entropy_bits >= 90 else ("Надёжный" if entropy_bits >= 65 else "Средний")
    return {"password": pwd, "length": length, "entropy_bits": entropy_bits, "strength": strength}


def _derive_aes_key(passphrase: str, salt: bytes) -> bytes:
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=200_000,
    )
    return kdf.derive(passphrase.encode("utf-8"))


def encrypt_aes_gcm(plaintext: str, passphrase: str) -> dict[str, str]:
    if not passphrase:
        raise ValueError("Укажите парольную фразу для шифрования")
    salt = os.urandom(16)
    nonce = os.urandom(12)
    key = _derive_aes_key(passphrase, salt)
    ct = AESGCM(key).encrypt(nonce, plaintext.encode("utf-8"), None)
    blob = base64.b64encode(salt + nonce + ct).decode("ascii")
    return {"ciphertext_b64": blob, "algorithm": "AES-256-GCM (PBKDF2-SHA256, 200k iter)"}


def decrypt_aes_gcm(ciphertext_b64: str, passphrase: str) -> dict[str, str]:
    raw = base64.b64decode(ciphertext_b64.strip())
    if len(raw) < 28:
        raise ValueError("Повреждённые зашифрованные данные")
    salt, nonce, ct = raw[:16], raw[16:28], raw[28:]
    key = _derive_aes_key(passphrase, salt)
    pt = AESGCM(key).decrypt(nonce, ct, None)
    return {"plaintext": pt.decode("utf-8")}
