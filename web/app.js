(() => {
  const $ = (id) => document.getElementById(id);
  let activeInspectId = null;
  let cachedPlugins = [];
  let lastAuditData = null;
  let lastHostData = null;
  let lastWebData = null;
  let netAutoTimer = null;
  let currentLang = localStorage.getItem("secdeck_lang") || "ru";

  const I18N = {
    ru: {
      nav_plugins: "Плагины",
      cmd_btn: "Поиск / Команды",
      cmd_ph: "Введите команду, модуль или плагин...",
      net_sub: "Живая карта активных соединений и открытых портов твоего ПК",
      net_refresh: "Обновить скан",
      net_kpi_conns: "Активных соединений",
      net_kpi_listen: "Слушающих портов",
      net_kpi_exposed: "Открыты наружу (0.0.0.0)",
      net_kpi_remotes: "Внешних IP",
      net_graph_title: "Живой граф соединений",
      net_listen_title: "Слушающие порты",
      net_conns_title: "Активные сетевые подключения",
      th_port: "Порт",
      th_addr: "Адрес",
      th_proc: "Процесс",
      th_proc_pid: "Процесс (PID)",
      th_risk: "Риск",
      th_proto: "Протокол",
      th_local: "Локальный",
      th_remote: "Удалённый узел",
      th_status: "Статус",
      th_name: "Имя",
      th_type: "Тип",
      audit_sub: "Поиск утёкших секретов, уязвимостей OWASP в коде и очистка логов перед отправкой в ИИ",
      audit_folder_title: "Аудит локальной папки / проекта",
      audit_scan_btn: "Сканировать",
      san_title: "AI Log Sanitizer (очистка логов перед вставкой в ИИ)",
      san_in_ph: "Вставьте сюда лог ошибки, .env или конфиг с токенами, IP, паролями...",
      san_out_ph: "Очищенный безопасный вывод появится здесь...",
      san_btn: "Очистить секреты",
      san_copy: "Копировать чистый лог",
      host_sub: "Чек-ап безопасности твоего ПК: права ~/.ssh, автозапуск, открытые порты и Security Score",
      host_run: "Запустить аудит",
      export_md: "📄 Экспорт (.md)",
      kpi_grade: "Оценка",
      host_kpi_auto: "Элементов автозапуска",
      host_checks_title: "Результаты проверок",
      host_auto_title: "Автозапуск пользователя",
      web_sub: "Пассивный аудит своих сайтов и API: TLS-сертификат, OWASP-заголовки, CORS и Cookies",
      web_btn: "Проверить сайт",
      web_kpi_score: "Баллы",
      web_kpi_status: "HTTP Статус",
      web_kpi_tls: "TLS / Дней до истечения",
      web_details_title: "Детали TLS и OWASP-заголовков",
      crypto_sub: "Локальный мини-CyberChef: JWT-аудит, хэши, кодировки, генератор паролей и AES-256-GCM",
      jwt_title: "JWT Inspector (100% локально)",
      jwt_ph: "Вставьте eyJhbGciOi...",
      jwt_btn: "Разобрать и проверить JWT",
      pwd_title: "Генератор паролей + Энтропия",
      pwd_len: "Длина:",
      pwd_sym: "Спецсимволы",
      pwd_btn: "Сгенерировать",
      hash_title: "Хэши (SHA-256 / SHA-512 / HMAC / bcrypt) & Кодировки",
      hash_ph: "Текст для хэширования или Base64/Hex...",
      hash_btn: "Хэшировать",
      aes_title: "Шифрование AES-256-GCM (PBKDF2 200k)",
      aes_ph: "Секретный текст или зашифрованный Base64...",
      aes_pass_ph: "Парольная фраза",
      aes_enc: "Зашифровать",
      aes_dec: "Расшифровать",
      plug_heading: "Менеджер плагинов",
      plug_sub: "Свои скрипты и импорт с GitHub с автоматическим карантином, аудитом кода и контролем SHA-256",
      gh_ph: "https://github.com/owner/repo — импортировать в карантин для проверки",
      plug_import: "Импортировать с GitHub",
      plug_new: "+ Создать плагин",
      plug_out_title: "Вывод плагина:",
      insp_title: "Инспекция плагина",
      insp_code_title: "Исходный код плагина",
      btn_close: "Закрыть",
      btn_cancel: "Отмена",
      plug_create_title: "Создать локальный плагин",
      cp_id_ph: "id_плагина (например: my_check)",
      cp_name_ph: "Название плагина",
      cp_desc_ph: "Краткое описание",
      cp_submit: "Создать в карантине",
      plug_inspect_btn: "🔍 Инспекция кода",
      plug_run_btn: "▶ Запустить",
      plug_del_btn: "Удалить",
      plug_trusted: "✓ ДОВЕРЕННЫЙ",
      plug_quarantine: "🔒 КАРАНТИН",
      plug_tampered: "⚠ КОД ИЗМЕНЁН (КАРАНТИН)",
    },
    en: {
      nav_plugins: "Plugins",
      cmd_btn: "Search / Commands",
      cmd_ph: "Type a command, module, or plugin...",
      net_sub: "Live constellation map of active network connections and listening ports",
      net_refresh: "Refresh Scan",
      net_kpi_conns: "Active Connections",
      net_kpi_listen: "Listening Ports",
      net_kpi_exposed: "Exposed (0.0.0.0)",
      net_kpi_remotes: "External IPs",
      net_graph_title: "Live Connection Graph",
      net_listen_title: "Listening Ports",
      net_conns_title: "Active Network Connections",
      th_port: "Port",
      th_addr: "Address",
      th_proc: "Process",
      th_proc_pid: "Process (PID)",
      th_risk: "Risk",
      th_proto: "Proto",
      th_local: "Local",
      th_remote: "Remote Endpoint",
      th_status: "Status",
      th_name: "Name",
      th_type: "Type",
      audit_sub: "Scan repositories for leaked secrets, OWASP Top 10 risks, and sanitize logs for AI",
      audit_folder_title: "Local Folder / Project Audit",
      audit_scan_btn: "Scan Project",
      san_title: "AI Log Sanitizer (redact secrets before pasting into AI)",
      san_in_ph: "Paste error log, .env, or config containing tokens, IPs, passwords...",
      san_out_ph: "Sanitized safe output will appear here...",
      san_btn: "Sanitize Secrets",
      san_copy: "Copy Clean Log",
      host_sub: "Local host security checkup: ~/.ssh permissions, autostart items, exposed ports & score",
      host_run: "Run Host Audit",
      export_md: "📄 Export (.md)",
      kpi_grade: "Grade",
      host_kpi_auto: "Autostart Entries",
      host_checks_title: "Audit Checks",
      host_auto_title: "User Autostart Items",
      web_sub: "Passive audit for your sites & APIs: TLS certificate, OWASP headers, CORS & Cookies",
      web_btn: "Probe Website",
      web_kpi_score: "Score",
      web_kpi_status: "HTTP Status",
      web_kpi_tls: "TLS / Days Remaining",
      web_details_title: "TLS & OWASP Header Details",
      crypto_sub: "100% offline mini-CyberChef: JWT inspector, hashes, codecs, password entropy & AES-256-GCM",
      jwt_title: "JWT Inspector (100% Local)",
      jwt_ph: "Paste eyJhbGciOi...",
      jwt_btn: "Decode & Inspect JWT",
      pwd_title: "Password Generator + Entropy",
      pwd_len: "Length:",
      pwd_sym: "Symbols",
      pwd_btn: "Generate",
      hash_title: "Hashes (SHA-256 / SHA-512 / HMAC / bcrypt) & Codecs",
      hash_ph: "Text to hash or Base64/Hex transform...",
      hash_btn: "Hash Text",
      aes_title: "AES-256-GCM Encryption (PBKDF2 200k)",
      aes_ph: "Plaintext or encrypted Base64 payload...",
      aes_pass_ph: "Passphrase",
      aes_enc: "Encrypt",
      aes_dec: "Decrypt",
      plug_heading: "Plugin Manager",
      plug_sub: "Local scripts & GitHub imports with automatic quarantine, code audit, and SHA-256 integrity",
      gh_ph: "https://github.com/owner/repo — clone into quarantine for review",
      plug_import: "Import from GitHub",
      plug_new: "+ New Plugin",
      plug_out_title: "Plugin Output:",
      insp_title: "Plugin Inspection",
      insp_code_title: "Plugin Source Code",
      btn_close: "Close",
      btn_cancel: "Cancel",
      plug_create_title: "Create Local Plugin",
      cp_id_ph: "plugin_id (e.g. my_check)",
      cp_name_ph: "Plugin name",
      cp_desc_ph: "Short description",
      cp_submit: "Create in Quarantine",
      plug_inspect_btn: "🔍 Inspect Code",
      plug_run_btn: "▶ Run",
      plug_del_btn: "Delete",
      plug_trusted: "✓ TRUSTED",
      plug_quarantine: "🔒 QUARANTINE",
      plug_tampered: "⚠ TAMPERED (QUARANTINE)",
    },
  };

  function t(key) {
    return (I18N[currentLang] && I18N[currentLang][key]) || I18N.ru[key] || key;
  }

  function applyLang() {
    document.documentElement.lang = currentLang;
    $("btn-lang").textContent = currentLang.toUpperCase();
    document.querySelectorAll("[data-i18n]").forEach((el) => {
      const val = t(el.dataset.i18n);
      if (val) el.textContent = val;
    });
    document.querySelectorAll("[data-i18n-placeholder]").forEach((el) => {
      const val = t(el.dataset.i18nPlaceholder);
      if (val) el.placeholder = val;
    });
    if (cachedPlugins.length) renderPluginsGrid();
  }

  $("btn-lang").addEventListener("click", () => {
    currentLang = currentLang === "ru" ? "en" : "ru";
    localStorage.setItem("secdeck_lang", currentLang);
    applyLang();
  });

  async function copyText(text) {
    try {
      await navigator.clipboard.writeText(text);
      return true;
    } catch {
      const ta = document.createElement("textarea");
      ta.value = text;
      ta.style.position = "fixed";
      ta.style.opacity = "0";
      document.body.appendChild(ta);
      ta.select();
      const ok = document.execCommand("copy");
      document.body.removeChild(ta);
      return ok;
    }
  }

  async function downloadMd(filename, text) {
    try {
      const res = await api("/api/reports/save", {
        method: "POST",
        body: JSON.stringify({ filename, content: text }),
      });
      toast(`Отчёт сохранён в reports/${res.filename}`);
    } catch {
      const blob = new Blob([text], { type: "text/markdown;charset=utf-8" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = filename;
      a.click();
      URL.revokeObjectURL(url);
      toast(`Отчёт сохранён: ${filename}`);
    }
  }

  function toast(msg) {
    const el = $("toast");
    el.textContent = msg;
    el.classList.remove("hidden");
    clearTimeout(el._t);
    el._t = setTimeout(() => el.classList.add("hidden"), 3200);
  }

  function esc(s) {
    return String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  }

  async function api(path, opts = {}) {
    const headers = opts.body ? { "Content-Type": "application/json" } : {};
    const resp = await fetch(path, { ...opts, headers });
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok) throw new Error(data.detail || `HTTP ${resp.status}`);
    return data;
  }

  function switchTab(tab) {
    document.querySelectorAll(".nav-btn").forEach((b) => b.classList.toggle("active", b.dataset.tab === tab));
    document.querySelectorAll(".tab-panel").forEach((p) => p.classList.toggle("hidden", p.id !== `tab-${tab}`));
    if (tab === "net") loadNetRadar();
    if (tab === "host" && !lastHostData) runHostAudit();
    if (tab === "plugins") loadPlugins();
  }

  document.querySelectorAll(".nav-btn").forEach((btn) =>
    btn.addEventListener("click", () => switchTab(btn.dataset.tab))
  );

  // ---------- TAB 1: NETRADAR ----------

  function drawNetGraph(graph) {
    const canvas = $("net-canvas");
    const ctx = canvas.getContext("2d");
    const w = canvas.width;
    const h = canvas.height;
    ctx.clearRect(0, 0, w, h);

    const nodes = graph.nodes || [];
    const edges = graph.edges || [];
    const pos = {};
    const cx = w / 2, cy = h / 2;

    const procs = nodes.filter((n) => n.kind === "process");
    const rems = nodes.filter((n) => n.kind === "remote");
    pos["host"] = { x: cx, y: cy };

    procs.forEach((n, i) => {
      const a = (i / Math.max(1, procs.length)) * Math.PI * 2;
      pos[n.id] = { x: cx + Math.cos(a) * 95, y: cy + Math.sin(a) * 78 };
    });
    rems.forEach((n, i) => {
      const a = (i / Math.max(1, rems.length)) * Math.PI * 2 + 0.3;
      pos[n.id] = { x: cx + Math.cos(a) * 235, y: cy + Math.sin(a) * 130 };
    });

    edges.forEach((e) => {
      const p1 = pos[e.from], p2 = pos[e.to];
      if (!p1 || !p2) return;
      ctx.beginPath();
      ctx.moveTo(p1.x, p1.y);
      ctx.lineTo(p2.x, p2.y);
      ctx.strokeStyle = e.kind === "external" ? "rgba(56,189,248,0.35)" : "rgba(16,185,129,0.45)";
      ctx.lineWidth = 1.3;
      ctx.stroke();
    });

    nodes.forEach((n) => {
      const p = pos[n.id];
      if (!p) return;
      const r = n.kind === "host" ? 11 : n.kind === "process" ? 6 : 4.5;
      ctx.beginPath();
      ctx.arc(p.x, p.y, r, 0, Math.PI * 2);
      ctx.fillStyle = n.kind === "host" ? "#10b981" : n.kind === "process" ? "#38bdf8" : "#f59e0b";
      ctx.fill();
      ctx.font = "10px monospace";
      ctx.fillStyle = "#cbd5e1";
      ctx.fillText(n.label.slice(0, 18), p.x + r + 4, p.y + 3);
    });
  }

  async function loadNetRadar() {
    try {
      const data = await api("/api/net/snapshot");
      $("net-host").textContent = `@${data.hostname}`;
      $("kpi-conns").textContent = data.summary.active_connections;
      $("kpi-listen").textContent = data.summary.listening_ports;
      $("kpi-exposed").textContent = data.summary.exposed_ports;
      $("kpi-remotes").textContent = data.summary.unique_remote_ips;

      drawNetGraph(data.graph);

      const lt = $("listen-tbody");
      lt.innerHTML = "";
      data.listening.forEach((r) => {
        const tr = document.createElement("tr");
        const riskCls = r.risk === "high" ? "risk-HIGH" : r.risk === "medium" ? "risk-MEDIUM" : "risk-LOW";
        tr.innerHTML = `
          <td>${r.port} ${r.service ? `<span class="muted-sm">${esc(r.service)}</span>` : ""}</td>
          <td>${esc(r.ip)}</td>
          <td>${esc(r.process)} (${r.pid})</td>
          <td><span class="risk-pill ${riskCls}">${r.risk.toUpperCase()}</span></td>
          <td>${r.pid > 1 ? `<button class="btn btn-danger btn-xs kill-btn">Kill</button>` : ""}</td>
        `;
        const kb = tr.querySelector(".kill-btn");
        if (kb) {
          kb.addEventListener("click", async () => {
            if (!confirm(`Завершить процесс ${r.process} (PID ${r.pid})?`)) return;
            try {
              await api(`/api/net/kill/${r.pid}`, { method: "POST" });
              toast(`Процесс ${r.process} завершён`);
              loadNetRadar();
            } catch (e) { toast(e.message); }
          });
        }
        lt.appendChild(tr);
      });

      const ct = $("conns-tbody");
      ct.innerHTML = "";
      data.connections.forEach((c) => {
        const tr = document.createElement("tr");
        tr.innerHTML = `
          <td>${esc(c.process)} (${c.pid})</td>
          <td>${esc(c.proto)}</td>
          <td>${esc(c.local)}</td>
          <td>${esc(c.remote_ip)}:${c.remote_port}</td>
          <td>${esc(c.status)}</td>
        `;
        ct.appendChild(tr);
      });
    } catch (e) {
      toast(e.message);
    }
  }
  $("btn-net-refresh").addEventListener("click", async () => {
    await loadNetRadar();
    toast(currentLang === "en" ? "NetRadar scan updated" : "Скан NetRadar обновлён");
  });
  $("btn-net-auto").addEventListener("click", () => {
    if (netAutoTimer) {
      clearInterval(netAutoTimer);
      netAutoTimer = null;
      $("btn-net-auto").textContent = "Auto 3s: OFF";
      $("btn-net-auto").className = "btn btn-secondary";
    } else {
      loadNetRadar();
      netAutoTimer = setInterval(loadNetRadar, 3000);
      $("btn-net-auto").textContent = "Auto 3s: ON";
      $("btn-net-auto").className = "btn btn-accent";
    }
  });

  // ---------- TAB 2: LEAKSHIELD & CODEAUDIT ----------

  $("btn-audit-scan").addEventListener("click", async () => {
    const path = $("audit-path").value.trim();
    if (!path) return toast("Укажите путь к папке или файлу");
    try {
      const res = await api("/api/audit/scan-path", { method: "POST", body: JSON.stringify({ path }) });
      lastAuditData = res;
      $("btn-audit-export").classList.remove("hidden");
      const sc = res.severity_counts;
      $("audit-summary").textContent = `Файлов: ${res.files_scanned} | Находок: ${res.total_findings} (CRIT: ${sc.critical}, HIGH: ${sc.high}, MED: ${sc.medium}, LOW: ${sc.low})`;
      const list = $("audit-findings");
      list.innerHTML = "";
      if (!res.findings.length) {
        list.innerHTML = `<div class="finding-item sev-low">✅ Утечек секретов и явных OWASP-проблем не найдено!</div>`;
        return;
      }
      res.findings.forEach((f) => {
        const div = document.createElement("div");
        div.className = `finding-item sev-${f.severity}`;
        div.innerHTML = `
          <strong>[${f.severity.toUpperCase()}] ${esc(f.title)}</strong>
          <div class="finding-meta">${esc(f.file)}:${f.line} — <code>${esc(f.preview)}</code></div>
          <div class="muted-sm">${esc(f.advice)}</div>
        `;
        list.appendChild(div);
      });
    } catch (e) { toast(e.message); }
  });

  $("btn-audit-export").addEventListener("click", () => {
    if (!lastAuditData) return;
    const lines = [
      `# SecDeck LeakShield & CodeAudit Report`,
      `- Target: \`${lastAuditData.target}\``,
      `- Files scanned: ${lastAuditData.files_scanned}`,
      `- Total findings: ${lastAuditData.total_findings}`,
      ``,
      ...lastAuditData.findings.map((f) => `- **[${f.severity.toUpperCase()}] ${f.title}** (\`${f.file}:${f.line}\`) — ${f.advice}`),
    ];
    downloadMd("secdeck_code_audit.md", lines.join("\n"));
  });

  // ---------- TAB 3: HOST AUDIT ----------

  async function runHostAudit(manual = false) {
    const btn = $("btn-host-run");
    if (btn) {
      btn.disabled = true;
      btn.textContent = currentLang === "en" ? "Scanning..." : "Сканирую...";
    }
    try {
      const data = await api("/api/host/audit");
      lastHostData = data;
      const nowTime = new Date().toTimeString().slice(0, 8);
      $("btn-host-export").classList.remove("hidden");
      $("host-os").textContent = `${data.hostname} · ${data.os} · ${nowTime}`;
      $("host-score").textContent = `${data.score}/100`;
      $("host-grade").textContent = data.grade;
      $("host-autostart-cnt").textContent = data.autostart.length;

      const box = $("host-checks");
      box.innerHTML = "";
      data.checks.forEach((c) => {
        const sev = c.status === "fail" ? "critical" : c.status === "warn" ? "high" : "low";
        const icon = c.status === "pass" ? "✅" : c.status === "warn" ? "⚠" : "❌";
        const div = document.createElement("div");
        div.className = `finding-item sev-${sev}`;
        div.innerHTML = `
          <strong>${icon} ${esc(c.title)} ${c.points ? `(${c.points})` : ""}</strong>
          <div class="finding-meta">${esc(c.detail)}</div>
          ${c.fix ? `<div class="muted-sm">Fix: <code>${esc(c.fix)}</code></div>` : ""}
        `;
        box.appendChild(div);
      });

      const tb = $("host-autostart-tbody");
      tb.innerHTML = "";
      if (!data.autostart.length) {
        tb.innerHTML = `<tr><td colspan="2" class="muted-sm">${currentLang === "en" ? "No user autostart items found." : "Пользовательских элементов автозапуска не найдено."}</td></tr>`;
      } else {
        data.autostart.forEach((a) => {
          const tr = document.createElement("tr");
          tr.innerHTML = `<td>${esc(a.name)}</td><td>${esc(a.kind)}</td>`;
          tb.appendChild(tr);
        });
      }
      if (manual) {
        toast(currentLang === "en"
          ? `HostAudit complete: ${data.score}/100 (${data.grade})`
          : `Аудит завершён: ${data.score}/100 (${data.grade})`);
      }
    } catch (e) {
      toast(e.message);
    } finally {
      if (btn) {
        btn.disabled = false;
        btn.textContent = t("host_run");
      }
    }
  }
  $("btn-host-run").addEventListener("click", () => runHostAudit(true));
  $("btn-host-export").addEventListener("click", () => {
    if (!lastHostData) return;
    const lines = [
      `# SecDeck HostAudit Report (${lastHostData.hostname})`,
      `- OS: ${lastHostData.os}`,
      `- Security Score: **${lastHostData.score}/100 (${lastHostData.grade})**`,
      ``,
      ...lastHostData.checks.map((c) => `- [${c.status.toUpperCase()}] **${c.title}** — ${c.detail}${c.fix ? ` (Fix: \`${c.fix}\`)` : ""}`),
    ];
    downloadMd("secdeck_host_audit.md", lines.join("\n"));
  });

  // ---------- TAB 4: WEB PROBE ----------

  $("btn-web-probe").addEventListener("click", async () => {
    const url = $("web-url").value.trim();
    if (!url) return toast("Введите URL сайта");
    toast("Проверяю TLS и OWASP-заголовки...");
    try {
      const data = await api("/api/web/probe", { method: "POST", body: JSON.stringify({ url }) });
      lastWebData = data;
      $("btn-web-export").classList.remove("hidden");
      $("web-results").classList.remove("hidden");
      $("web-grade").textContent = data.grade;
      $("web-score").textContent = `${data.score}/100`;
      $("web-status").textContent = data.status_code;
      $("web-tls").textContent = data.tls.ok ? `${data.tls.protocol} (${data.tls.days_left ?? "?"} дн.)` : "Нет TLS";
      $("web-tls-detail").textContent = data.tls.ok
        ? `Итоговый URL: ${data.final_url} | Сертификат: ${data.tls.subject} (Issuer: ${data.tls.issuer}, Cipher: ${data.tls.cipher})`
        : `Итоговый URL: ${data.final_url} | TLS: ${data.tls.error || "отсутствует"}`;

      const list = $("web-checks");
      list.innerHTML = "";
      data.checks.forEach((c) => {
        const sev = c.status === "fail" ? "high" : c.status === "warn" ? "medium" : "low";
        const icon = c.status === "pass" ? "✅" : c.status === "warn" ? "⚠" : "❌";
        const d = document.createElement("div");
        d.className = `finding-item sev-${sev}`;
        d.innerHTML = `
          <strong>${icon} ${esc(c.name)}</strong>
          <div class="finding-meta">${esc(c.detail)}</div>
          ${c.fix ? `<div class="muted-sm">${esc(c.fix)}</div>` : ""}
        `;
        list.appendChild(d);
      });
    } catch (e) { toast(e.message); }
  });
  $("btn-web-export").addEventListener("click", () => {
    if (!lastWebData) return;
    const lines = [
      `# SecDeck WebProbe Report`,
      `- URL: ${lastWebData.final_url}`,
      `- Grade: **${lastWebData.grade} (${lastWebData.score}/100)**`,
      ``,
      ...lastWebData.checks.map((c) => `- [${c.status.toUpperCase()}] **${c.name}** — ${c.detail}${c.fix ? ` | Fix: ${c.fix}` : ""}`),
    ];
    downloadMd("secdeck_web_probe.md", lines.join("\n"));
  });

  $("btn-sanitize").addEventListener("click", async () => {
    try {
      const res = await api("/api/audit/sanitize", {
        method: "POST",
        body: JSON.stringify({ text: $("sanitize-in").value }),
      });
      $("sanitize-out").value = res.sanitized;
      $("sanitize-stats").textContent = `Скрыто секретов: ${res.total_redactions}`;
    } catch (e) { toast(e.message); }
  });
  $("btn-sanitize-copy").addEventListener("click", async () => {
    await copyText($("sanitize-out").value || "");
    toast("Чистый лог скопирован — можно безопасно вставлять в ИИ");
  });

  // ---------- TAB 3: CRYPTODECK ----------

  $("btn-jwt").addEventListener("click", async () => {
    try {
      const res = await api("/api/crypto/jwt", { method: "POST", body: JSON.stringify({ token: $("jwt-in").value }) });
      $("jwt-out").textContent = JSON.stringify(res, null, 2);
    } catch (e) { $("jwt-out").textContent = "Ошибка: " + e.message; }
  });

  $("btn-pwd-gen").addEventListener("click", async () => {
    try {
      const res = await api("/api/crypto/password", {
        method: "POST",
        body: JSON.stringify({ length: Number($("pwd-len").value), use_symbols: $("pwd-sym").checked }),
      });
      $("pwd-out").textContent = `${res.password}\n\nЭнтропия: ${res.entropy_bits} бит (${res.strength})`;
    } catch (e) { toast(e.message); }
  });

  $("btn-hash").addEventListener("click", async () => {
    try {
      const res = await api("/api/crypto/hash", { method: "POST", body: JSON.stringify({ text: $("hash-in").value }) });
      $("hash-out").textContent = JSON.stringify(res, null, 2);
    } catch (e) { toast(e.message); }
  });

  document.querySelectorAll(".codec-btn").forEach((b) =>
    b.addEventListener("click", async () => {
      try {
        const res = await api("/api/crypto/codec", {
          method: "POST",
          body: JSON.stringify({ text: $("hash-in").value, mode: b.dataset.mode }),
        });
        $("hash-out").textContent = res.result;
      } catch (e) { $("hash-out").textContent = "Ошибка: " + e.message; }
    })
  );

  $("btn-aes-enc").addEventListener("click", async () => {
    try {
      const res = await api("/api/crypto/aes-encrypt", {
        method: "POST",
        body: JSON.stringify({ text: $("aes-text").value, passphrase: $("aes-pass").value }),
      });
      $("aes-out").textContent = res.ciphertext_b64;
    } catch (e) { toast(e.message); }
  });

  $("btn-aes-dec").addEventListener("click", async () => {
    try {
      const res = await api("/api/crypto/aes-decrypt", {
        method: "POST",
        body: JSON.stringify({ text: $("aes-text").value, passphrase: $("aes-pass").value }),
      });
      $("aes-out").textContent = res.plaintext;
    } catch (e) { toast(e.message); }
  });

  // ---------- TAB 4: SAFE PLUGINS ----------

  async function loadPlugins() {
    try {
      const data = await api("/api/plugins");
      cachedPlugins = data.plugins || [];
      renderPluginsGrid();
    } catch (e) { toast(e.message); }
  }

  function renderPluginsGrid() {
    const grid = $("plugins-grid");
    grid.innerHTML = "";
    cachedPlugins.forEach((p) => {
      const card = document.createElement("div");
      card.className = "card plugin-card";
      const statusBadge = p.tampered
        ? `<span class="risk-pill risk-CRITICAL">${t("plug_tampered")}</span>`
        : p.trusted
        ? `<span class="risk-pill risk-LOW">${t("plug_trusted")}</span>`
        : `<span class="risk-pill risk-MEDIUM">${t("plug_quarantine")}</span>`;

      const inputsHtml = (p.inputs || []).map((inp) =>
        `<input class="plug-inp" data-name="${esc(inp.name)}" placeholder="${esc(inp.label || inp.name)}" value="${esc(inp.default || "")}" />`
      ).join("");

      card.innerHTML = `
        <div class="row between">
          <strong>${esc(p.name)}</strong>
          <span class="risk-pill risk-${p.risk_level}">RISK: ${p.risk_level}</span>
        </div>
        <div class="muted-sm">${esc(p.description || "")}</div>
        <div class="row between muted-sm">
          <span>${statusBadge}</span>
          <code>sha256:${esc(p.sha256)}</code>
        </div>
        ${inputsHtml}
        <div class="row wrap">
          <button class="btn btn-secondary btn-xs btn-inspect">${t("plug_inspect_btn")}</button>
          <button class="btn btn-accent btn-xs btn-run" ${p.trusted ? "" : "disabled style='opacity:0.45'"}>${t("plug_run_btn")}</button>
          ${p.source !== "builtin" ? `<button class="btn btn-danger btn-xs btn-del">${t("plug_del_btn")}</button>` : ""}
        </div>
      `;

      card.querySelector(".btn-inspect").addEventListener("click", () => openInspect(p.id));
      card.querySelector(".btn-run").addEventListener("click", async () => {
        const inputs = {};
        card.querySelectorAll(".plug-inp").forEach((el) => (inputs[el.dataset.name] = el.value));
        try {
          const res = await api(`/api/plugins/${encodeURIComponent(p.id)}/run`, {
            method: "POST",
            body: JSON.stringify({ inputs }),
          });
          $("plugin-run-name").textContent = `${p.name} (exit=${res.exit_code})`;
          $("plugin-run-out").textContent = (res.stdout || "") + (res.stderr ? `\n[STDERR]\n${res.stderr}` : "");
          $("plugin-output-card").classList.remove("hidden");
        } catch (e) { toast(e.message); }
      });
      const delBtn = card.querySelector(".btn-del");
      if (delBtn) {
        delBtn.addEventListener("click", async () => {
          if (!confirm(`Delete plugin ${p.name}?`)) return;
          await api(`/api/plugins/${encodeURIComponent(p.id)}`, { method: "DELETE" });
          toast("Deleted");
          loadPlugins();
        });
      }
      grid.appendChild(card);
    });
  }

  async function openInspect(pluginId) {
    try {
      const data = await api(`/api/plugins/${encodeURIComponent(pluginId)}/inspect`);
      activeInspectId = pluginId;
      $("inspect-title").textContent = `Инспекция: ${data.plugin.name}`;
      const rl = data.audit.risk_level;
      $("inspect-risk").textContent = `RISK: ${rl}`;
      $("inspect-risk").className = `risk-pill risk-${rl}`;
      $("inspect-meta").textContent = `SHA-256: ${data.sha256} | Источник: ${data.plugin.source || "local"}`;

      const fl = $("inspect-findings");
      fl.innerHTML = "";
      if (!data.audit.findings.length) {
        fl.innerHTML = `<div class="finding-item sev-low">✅ Подозрительных вызовов не обнаружено.</div>`;
      } else {
        data.audit.findings.forEach((f) => {
          const d = document.createElement("div");
          d.className = `finding-item sev-${f.severity}`;
          d.innerHTML = `<strong>[${f.severity.toUpperCase()}] ${esc(f.title)}</strong><div class="finding-meta">${esc(f.file)}:${f.line} — <code>${esc(f.preview)}</code></div>`;
          fl.appendChild(d);
        });
      }

      $("inspect-code").textContent = data.audit.files.map((f) => `// === ${f.file} ===\n${f.content}`).join("\n\n");
      $("btn-inspect-trust").textContent = data.trusted ? "Отозвать доверие (в карантин)" : "✓ Доверять этому SHA-256";
      $("btn-inspect-trust").dataset.nextTrust = data.trusted ? "0" : "1";
      $("inspect-modal").classList.remove("hidden");
    } catch (e) { toast(e.message); }
  }

  $("btn-inspect-close").addEventListener("click", () => $("inspect-modal").classList.add("hidden"));
  $("btn-inspect-trust").addEventListener("click", async () => {
    if (!activeInspectId) return;
    const nextTrust = $("btn-inspect-trust").dataset.nextTrust === "1";
    try {
      await api(`/api/plugins/${encodeURIComponent(activeInspectId)}/trust`, {
        method: "POST",
        body: JSON.stringify({ trusted: nextTrust }),
      });
      $("inspect-modal").classList.add("hidden");
      toast(nextTrust ? "Плагин одобрен и готов к запуску" : "Плагин возвращён в карантин");
      loadPlugins();
    } catch (e) { toast(e.message); }
  });

  $("btn-new-plugin").addEventListener("click", () => {
    $("create-plug-form").reset();
    $("cp-code").value = 'import platform\nprint("OS:", platform.platform())\n';
    $("create-plug-modal").classList.remove("hidden");
  });
  $("btn-cp-cancel").addEventListener("click", () => $("create-plug-modal").classList.add("hidden"));
  $("create-plug-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      const res = await api("/api/plugins/create", {
        method: "POST",
        body: JSON.stringify({
          plugin_id: $("cp-id").value,
          name: $("cp-name").value,
          description: $("cp-desc").value,
          runtime: $("cp-runtime").value,
          code: $("cp-code").value,
        }),
      });
      $("create-plug-modal").classList.add("hidden");
      toast("Плагин создан в карантине — проверьте и включите");
      await loadPlugins();
      openInspect(res.plugin.id);
    } catch (err) { toast(err.message); }
  });

  $("btn-gh-import").addEventListener("click", async () => {
    const url = $("gh-url").value.trim();
    if (!url) return toast("Вставьте ссылку https://github.com/owner/repo");
    toast("Клонирую в карантин и проверяю код...");
    try {
      const res = await api("/api/plugins/import-github", { method: "POST", body: JSON.stringify({ repo_url: url }) });
      $("gh-url").value = "";
      await loadPlugins();
      openInspect(res.plugin.id);
    } catch (e) { toast(e.message); }
  });

  // ---------- CTRL+K COMMAND PALETTE ----------

  function getCommands() {
    const base = [
      { label: "NetRadar — Живая карта соединений и портов", action: () => switchTab("net") },
      { label: "LeakShield & CodeAudit — Сканер секретов и OWASP", action: () => switchTab("audit") },
      { label: "AI Log Sanitizer — Очистить лог перед отправкой в ИИ", action: () => { switchTab("audit"); $("sanitize-in").focus(); } },
      { label: "HostAudit — Security Score и аудит твоего ПК", action: () => switchTab("host") },
      { label: "WebProbe — Аудит TLS, OWASP-заголовков и Cookies", action: () => switchTab("web") },
      { label: "CryptoDeck — JWT Inspector / Хэши / AES-256-GCM", action: () => switchTab("crypto") },
      { label: "Plugins — Менеджер плагинов (Inspect-Before-Run)", action: () => switchTab("plugins") },
    ];
    cachedPlugins.forEach((p) => {
      base.push({
        label: `Плагин: ${p.name} (${p.trusted ? "готов" : "карантин"})`,
        action: () => { switchTab("plugins"); openInspect(p.id); },
      });
    });
    return base;
  }

  function renderCmdList(query = "") {
    const q = query.trim().toLowerCase();
    const list = $("cmd-list");
    list.innerHTML = "";
    getCommands()
      .filter((c) => !q || c.label.toLowerCase().includes(q))
      .forEach((c) => {
        const div = document.createElement("div");
        div.className = "cmd-item";
        div.textContent = c.label;
        div.addEventListener("click", () => {
          $("cmd-modal").classList.add("hidden");
          c.action();
        });
        list.appendChild(div);
      });
  }

  function openCmd() {
    $("cmd-input").value = "";
    renderCmdList();
    $("cmd-modal").classList.remove("hidden");
    $("cmd-input").focus();
  }

  $("btn-cmd").addEventListener("click", openCmd);
  $("cmd-input").addEventListener("input", (e) => renderCmdList(e.target.value));
  $("cmd-modal").addEventListener("click", (e) => { if (e.target.id === "cmd-modal") $("cmd-modal").classList.add("hidden"); });
  document.addEventListener("keydown", (e) => {
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
      e.preventDefault();
      openCmd();
    } else if (e.key === "Escape") {
      $("cmd-modal").classList.add("hidden");
      $("inspect-modal").classList.add("hidden");
      $("create-plug-modal").classList.add("hidden");
    }
  });

  // Boot
  applyLang();
  loadNetRadar();
  loadPlugins();
})();
