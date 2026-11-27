<div align="center">

<img src="web/icon.svg" alt="SecDeck Logo" width="96" height="96" />

# SecDeck

**Zero-Cloud Native Cybersecurity & AppSec Desktop Workstation**

*One lightweight local hub for network radar, OWASP code auditing, AI log sanitization, host posture scoring, passive web probing, offline crypto, and zero-trust GitHub plugins.*

<p>
  <img src="https://img.shields.io/badge/release-v1.0.0-10b981?style=for-the-badge" alt="Version v1.0.0" />
  <img src="https://img.shields.io/badge/platform-Linux%20%7C%20Windows-38bdf8?style=for-the-badge" alt="Linux and Windows" />
  <img src="https://img.shields.io/badge/python-3.10%2B-3b82f6?style=for-the-badge" alt="Python 3.10+" />
  <img src="https://img.shields.io/badge/telemetry-ZERO-ef4444?style=for-the-badge" alt="Zero Telemetry" />
  <img src="https://img.shields.io/badge/license-MIT-64748b?style=for-the-badge" alt="MIT License" />
</p>

**[English](README.md)** · **[Русский](README_RU.md)**

</div>

---

## Why SecDeck?

Security engineers and developers constantly juggle risky online tools (`jwt.io`, Base64 decoders, AI chats where tokens accidentally leak) and scattered terminal scripts. **SecDeck** brings everything into one dark, razor-fast native desktop app:

* **100% Local & Offline-First** — Runs strictly on `127.0.0.1`. Your JWTs, `.env` secrets, private keys, and source code never leave your machine.
* **Native Desktop, Zero Electron Bloat** — Launches in milliseconds using **GTK3 / WebKit2** on Linux and **Edge WebView2** on Windows, with a built-in **`Ctrl + K`** command palette and **`RU / EN`** live UI switch.
* **Zero-Trust `Inspect-Before-Run` Plugins** — Import community scripts from GitHub or scaffold your own right in the app. Every plugin starts **quarantined**, undergoes static risk inspection, and is pinned to its **SHA-256** hash — modify a single byte and trust is automatically revoked.

---

## Visual Showcase

### HostAudit — Local Security Score (0–100) & Autostart Inventory
![SecDeck HostAudit](docs/screenshots/hostaudit.png)

### Zero-Trust Plugin Manager (`Inspect-Before-Run` + SHA-256 Pinning)
![SecDeck Plugins](docs/screenshots/plugins.png)

### LeakShield, OWASP CodeAudit & AI Log Sanitizer
![SecDeck LeakShield](docs/screenshots/leakshield.png)

---

## 6-in-1 Security Arsenal

| Module | What It Does |
| :--- | :--- |
| **NetRadar** | Live interactive Canvas constellation graph of active TCP/UDP connections, `Auto 3s` live radar mode, `0.0.0.0` exposure detection for sensitive ports (`SSH`, `RDP`, `MySQL`, `PostgreSQL`, `Redis`, `MongoDB`), and safe process termination. |
| **LeakShield & CodeAudit** | Scans local repositories for leaked secrets (`Telegram`, `GitHub`, `OpenAI`, `AWS`, `JWT`, private keys) and OWASP Top 10 static patterns (`eval/exec`, `shell=True`, `pickle/yaml.load`, SQL formatting, weak hashes, `DEBUG=True`) + `.md` report export. |
| **AI Log Sanitizer** | One-click redaction of tokens, Bearer headers, passwords, emails, and IPv4 addresses into `<REDACTED_...>` before pasting stack traces into AI chats. |
| **HostAudit** | Evaluates local host posture (`~/.ssh` & private key permissions, shell dotfile hygiene, non-root execution, exposed ports, user autostart units) and computes a **0–100 Security Score** with exact fix commands. |
| **WebProbe** | Passive defensive auditor for your own websites & APIs: TLS version, cipher & certificate expiry countdown, OWASP HTTP security headers (`HSTS`, `CSP`, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`), CORS checks, and `Set-Cookie` flags (`A+` to `D`). |
| **CryptoDeck** | Offline mini-CyberChef: local **JWT Inspector** (catches `alg: none` & expired/missing `exp`), `SHA-256 / SHA-512 / HMAC / bcrypt`, `Base64 / Hex / URL` codecs, Shannon-entropy password generator, and **`AES-256-GCM`** encryption (`PBKDF2-SHA256`, 200k iterations). |

---

## Security Architecture: `Inspect-Before-Run`

```mermaid
flowchart LR
    A["Local Script / GitHub URL"] --> B["Quarantine (Execution Blocked)"]
    B --> C["Static Risk Auditor + Code Preview"]
    C --> D{"User Reviews & Trusts?"}
    D -- "Yes" --> E["Pin SHA-256 Hash"]
    E --> F["Sandboxed Run (Timeout + Clean Env)"]
    F -. "Any 1-Byte File Change" .-> B
```

### Creating Your Own Plugin (30 seconds)
Click **`+ New Plugin`** inside the app, or drop a folder in `plugins/my_tool/`:

```json
{
  "id": "my_tool",
  "name": "My Security Check",
  "description": "Custom local audit script",
  "entry": "main.py",
  "runtime": "python",
  "inputs": [
    { "name": "target", "label": "Target path", "default": "." }
  ]
}
```
Inputs are injected safely as `SECDECK_INPUT_<NAME>` environment variables (never concatenated into a shell string).

---

## Quick Start

### Linux (Native GTK3 / WebKit2 App)
```bash
git clone https://github.com/Goblin-Inc/SecDeck.git
cd SecDeck

# Launch native desktop window
bash scripts/run_linux.sh

# Optional: install `secdeck` CLI command & menu entry (Rofi / Fuzzel / KDE)
bash scripts/install_desktop_linux.sh
```
*(Need browser mode over SSH? Run `bash scripts/run_linux.sh --web`.)*

### Windows 10 / 11 (Native Edge WebView2 App)
* **Run directly:** double-click `scripts\run_windows.bat`
* **Build standalone `SecDeck.exe`:** run `scripts\build_windows.bat`

---

## Keyboard Shortcuts & Testing

* **`Ctrl + K`** — Open Command Palette (jump to any module or plugin)
* **`Esc`** — Close active modal / palette
* **Run automated test suite:**
  ```bash
  .venv/bin/pytest -v
  ```

---

<div align="center">

**Defensive & Educational Use Only.** SecDeck is designed strictly for auditing your own hosts, networks, source code, and web services.

Released under the [MIT License](LICENSE) · Crafted by **[Goblin-Inc](https://github.com/Goblin-Inc)**

</div>
