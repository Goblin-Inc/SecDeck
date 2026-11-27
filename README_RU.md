<div align="center">

<img src="web/icon.svg" alt="SecDeck Logo" width="96" height="96" />

# SecDeck

**Локальная десктопная станция кибербезопасности и AppSec без облаков**

*Единое лёгкое приложение для сетевого радара, аудита кода на утечки и OWASP, очистки логов для ИИ, чек-апа ПК, пассивного аудита сайтов, оффлайн-криптографии и безопасного запуска плагинов с GitHub.*

<p>
  <img src="https://img.shields.io/badge/release-v1.0.0-10b981?style=for-the-badge" alt="Версия v1.0.0" />
  <img src="https://img.shields.io/badge/platform-Linux%20%7C%20Windows-38bdf8?style=for-the-badge" alt="Linux и Windows" />
  <img src="https://img.shields.io/badge/python-3.10%2B-3b82f6?style=for-the-badge" alt="Python 3.10+" />
  <img src="https://img.shields.io/badge/telemetry-ZERO-ef4444?style=for-the-badge" alt="Без телеметрии" />
  <img src="https://img.shields.io/badge/license-MIT-64748b?style=for-the-badge" alt="Лицензия MIT" />
</p>

**[English](README.md)** · **[Русский](README_RU.md)**

</div>

---

## Зачем нужен SecDeck?

Разработчики и специалисты по ИБ постоянно разрываются между чужими онлайн-сервисами (`jwt.io`, декодерами, ИИ-чатами, куда случайно утекают токены) и десятками разрозненных скриптов. **SecDeck** объединяет всё в одном тёмном, быстром и нативном десктоп-приложении:

* **100% локально и без телеметрии** — работает строго на `127.0.0.1`. Ни один JWT-токен, `.env`, пароль или файл не уходит на сторонние серверы.
* **Нативное окно без тяжёлого Electron** — запускается мгновенно на **GTK3 / WebKit2** (Linux) и **Edge WebView2** (Windows), с палитрой команд **`Ctrl + K`** и мгновенным переключением **`RU / EN`**.
* **Zero-Trust плагины (`Inspect-Before-Run`)** — можно создавать свои скрипты прямо в приложении или импортировать репозитории с GitHub. Любой плагин попадает в **карантин**, проходит статический аудит кода и привязывается к **SHA-256** — при изменении хотя бы 1 байта доверие автоматически отзывается.

---

## Скриншоты интерфейса

### HostAudit — Чек-ап безопасности ПК (Security Score 0–100) и автозапуск
![SecDeck HostAudit](docs/screenshots/hostaudit.png)

### Менеджер плагинов с карантином (`Inspect-Before-Run` + SHA-256)
![SecDeck Plugins](docs/screenshots/plugins.png)

### LeakShield, OWASP CodeAudit и AI Log Sanitizer
![SecDeck LeakShield](docs/screenshots/leakshield.png)

---

## 6 встроенных модулей

| Модуль | Возможности |
| :--- | :--- |
| **NetRadar** | Живой Canvas-граф активных TCP/UDP-соединений, режим автообновления `Auto 3s`, подсветка чувствительных портов на `0.0.0.0` (`SSH`, `RDP`, `MySQL`, `PostgreSQL`, `Redis`, `MongoDB`) и безопасное завершение процессов. |
| **LeakShield & CodeAudit** | Поиск утёкших секретов (`Telegram`, `GitHub`, `OpenAI`, `AWS`, `JWT`, приватные ключи) и уязвимостей OWASP Top 10 в коде (`eval/exec`, `shell=True`, `pickle/yaml.load`, SQL-форматирование, слабые хэши, `DEBUG=True`) + экспорт отчёта в `.md`. |
| **AI Log Sanitizer** | Очистка логов и конфигов в 1 клик — заменяет токены, Bearer-ключи, пароли, почты и IP-адреса на `<REDACTED_...>` перед вставкой в ChatGPT / ИИ. |
| **HostAudit** | Проверка безопасности своей машины (права `~/.ssh` и приватных ключей, права конфигов оболочки, работа без `root`, открытые порты, список автозагрузки) → итоговый **Security Score (0–100)** и готовые команды фикса. |
| **WebProbe** | Пассивный аудит своих сайтов и API: версия TLS, шифр, дней до истечения сертификата, защитные заголовки OWASP (`HSTS`, `CSP`, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`), проверка CORS и флагов `Set-Cookie` (оценка **`A+ .. D`**). |
| **CryptoDeck** | Оффлайн мини-CyberChef: локальный **JWT Inspector** (ловит `alg: none` и истёкший/отсутствующий `exp`), `SHA-256 / SHA-512 / HMAC / bcrypt`, `Base64 / Hex / URL`, генератор паролей с оценкой энтропии и шифрование **`AES-256-GCM`** (`PBKDF2-SHA256`, 200k итераций). |

---

## Архитектура безопасности `Inspect-Before-Run`

```mermaid
flowchart LR
    A["Свой скрипт / GitHub URL"] --> B["Карантин (запуск заблокирован)"]
    B --> C["Статический аудит + просмотр кода"]
    C --> D{"Пользователь доверяет?"}
    D -- "Да" --> E["Фиксация SHA-256 хэша"]
    E --> F["Изолированный запуск (таймаут)"]
    F -. "Изменён хотя бы 1 байт" .-> B
```

---

## Быстрый старт

### Linux (нативное приложение GTK3 / WebKit2)
```bash
git clone https://github.com/Goblin-Inc/SecDeck.git
cd SecDeck

# Запустить нативное окно
bash scripts/run_linux.sh

# Установить команду `secdeck` и ярлык в меню (Rofi / Fuzzel / KDE)
bash scripts/install_desktop_linux.sh
```
*(Если нужен запуск в браузере: `bash scripts/run_linux.sh --web`.)*

### Windows 10 / 11 (нативное окно Edge WebView2)
* **Запуск:** двойной клик по `scripts\run_windows.bat`
* **Сборка автономного `SecDeck.exe`:** `scripts\build_windows.bat`

---

## Горячие клавиши и тесты

* **`Ctrl + K`** — быстрая палитра команд (переход к любому модулю или плагину)
* **`Esc`** — закрыть модальное окно
* **Запуск автотестов:**
  ```bash
  .venv/bin/pytest -v
  ```

---

<div align="center">

**Только для защиты, аудита своих систем и обучения.**

Лицензия [MIT](LICENSE) · Создано **[Goblin-Inc](https://github.com/Goblin-Inc)**

</div>
