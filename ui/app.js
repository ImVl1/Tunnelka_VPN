"use strict";

const invoke = window.__TAURI__?.core?.invoke ?? (async (cmd) => { throw new Error(`Tauri недоступен (${cmd})`); });
const $ = (s) => document.querySelector(s);
const $$ = (s) => [...document.querySelectorAll(s)];

let data = null;          // { settings, subscriptions, selected }
let status = null;
let pings = {};           // id сервера → мс (0 — нет ответа, -1 — UDP)
const serverIps = new Map();   // id сервера → { sig, list: [{host, ip}] }
const ipPings = {};            // `id|адрес` → мс конкретного адреса
const ipsBusy = new Set();     // id/ключи, которые сейчас резолвятся или пингуются
const ipsInFlight = new Map(); // id сервера → Promise<boolean> активного запроса адресов
let openIpMenu = null;         // id сервера с раскрытым списком IP
let addingIpFor = null;        // id сервера, у которого открыто поле «добавить адрес»
const RECENT_SERVERS_KEY = "tunnelka.recent-servers.v1";
const RECENT_LIMIT = 20;
let recentServers = loadRecentServers(); // subId → [serverId, ...] (свежие первыми)
let activeSub = null;     // открытая вкладка подписки
let lastTraffic = null;   // { up, down, t }
let view = "home";
let platform = "windows";  // windows | android
const isAndroid = () => platform === "android";

// ---------------------------------------------------------------------------
// утилиты
// ---------------------------------------------------------------------------

const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

function bytes(n) {
  const u = ["Б", "КБ", "МБ", "ГБ", "ТБ"];
  let i = 0;
  while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; }
  return `${n.toFixed(n < 10 && i ? 1 : 0)} ${u[i]}`;
}

function duration(sec) {
  const h = Math.floor(sec / 3600), m = Math.floor(sec / 60) % 60, s = sec % 60;
  return [h, m, s].map((v) => String(v).padStart(2, "0")).join(":");
}

let toastTimer;
function toast(msg, isErr = false) {
  const t = $("#toast");
  t.textContent = msg;
  t.classList.toggle("err", isErr);
  t.classList.add("show");
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => t.classList.remove("show"), isErr ? 6000 : 2600);
}

async function call(cmd, args, okMsg) {
  try {
    const r = await invoke(cmd, args);
    if (okMsg) toast(okMsg);
    return r;
  } catch (e) {
    toast(String(e), true);
    throw e;
  }
}

async function reload() {
  const version = settingsVersion;
  const state = await invoke("get_state");
  if (version !== settingsVersion) state.settings = data.settings;
  data = state;
  pruneServerCaches();
  if (!activeSub || !data.subscriptions.some((s) => s.id === activeSub)) {
    activeSub = selectedSubId() ?? data.subscriptions[0]?.id ?? null;
  }
  render();
  refreshServerIps();
}

function openUrl(url) {
  if (!/^(https?|tg):\/\//.test(url)) return;
  // Ссылки всегда открываются во внешнем браузере.
  call("open_url", { url });
}

function needsXray() {
  return !!data?.subscriptions.some((sub) => sub.servers.some((x) => x.xray && !x.outbound));
}

function selectedSubId() {
  const sel = data?.selected;
  if (!sel || sel === "auto+") return null;
  if (sel.startsWith("auto:")) return sel.slice(5);
  return data.subscriptions.find((s) => s.servers.some((x) => x.id === sel))?.id ?? null;
}

function loadRecentServers() {
  try {
    const raw = JSON.parse(localStorage.getItem(RECENT_SERVERS_KEY) || "{}");
    if (!raw || typeof raw !== "object" || Array.isArray(raw)) return {};
    const out = {};
    for (const [subId, ids] of Object.entries(raw)) {
      if (Array.isArray(ids)) out[subId] = ids.filter((x) => typeof x === "string").slice(0, RECENT_LIMIT);
    }
    return out;
  } catch { return {}; }
}

function saveRecentServers() {
  try { localStorage.setItem(RECENT_SERVERS_KEY, JSON.stringify(recentServers)); }
  catch { /* storage unavailable */ }
}

function recordRecentServer(serverId) {
  if (!data || !serverId || serverId === "auto+" || serverId.startsWith("auto:")) return false;
  const sub = data.subscriptions.find((g) => g.servers.some((s) => s.id === serverId));
  if (!sub) return false;
  const prev = recentServers[sub.id] ?? [];
  if (prev[0] === serverId) return false;
  recentServers[sub.id] = [serverId, ...prev.filter((id) => id !== serverId)].slice(0, RECENT_LIMIT);
  saveRecentServers();
  return true;
}

function homeServersFor(sub, limit = 6) {
  if (!sub) return [];
  const byId = new Map(sub.servers.map((s) => [s.id, s]));
  const picked = [];
  const seen = new Set();
  for (const id of recentServers[sub.id] ?? []) {
    const srv = byId.get(id);
    if (srv && !seen.has(srv.id)) {
      picked.push(srv);
      seen.add(srv.id);
      if (picked.length >= limit) return picked;
    }
  }
  for (const srv of sub.servers) {
    if (!seen.has(srv.id)) {
      picked.push(srv);
      seen.add(srv.id);
      if (picked.length >= limit) break;
    }
  }
  return picked;
}

// ---------------------------------------------------------------------------
// навигация
// ---------------------------------------------------------------------------

function show(v) {
  if (v !== view) {
    flushSettings();
    $("main").scrollTop = 0;
  }
  view = v;
  $$("nav button").forEach((b) => {
    b.classList.toggle("active", b.dataset.view === v);
    if (b.dataset.view === v) b.setAttribute("aria-current", "page");
    else b.removeAttribute("aria-current");
  });
  $$(".view").forEach((s) => s.classList.toggle("active", s.id === `view-${v}`));
  if (v === "logs") loadLogs();
  render();
  if (v === "home" || v === "servers") refreshServerIps();
}
$$("nav button").forEach((b) => (b.onclick = () => show(b.dataset.view)));
$("#home-scan").onclick = () => { show("servers"); $("#scan-btn").click(); };
$("#home-sub").onclick = $("#current-server").onclick = () => show("servers");
const goAdd = () => { show("servers"); $("#add-input").focus(); };
$("#home-add").onclick = $("#home-add-icon").onclick = goAdd;
$("#open-logs").onclick = () => show("logs");
$("#home-refresh").onclick = async () => {
  if (!activeSub) return;
  const b = $("#home-refresh");
  b.classList.add("busy");
  try { await call("update_subscription", { id: activeSub }, "Подписка обновлена"); }
  finally { b.classList.remove("busy"); await reload(); }
};
$("#home-kill").onchange = e => editSetting("kill_switch", e.target.checked);
$("#home-lan").onchange = e => editSetting("allow_lan", e.target.checked);
$("#home-ru").onchange = e => {
  splitDraft ??= structuredClone(settingsEdits.split ?? data.settings.split);
  splitDraft.ru_direct = e.target.checked;
  editSetting("split", structuredClone(splitDraft));
};
$("#home-ping").onclick = () => runPing(activeSub);
// Выбор сервера — делегирование для всех списков серверов.
async function pickServer(id) {
  liveLatency = null;
  delayTick = 0;
  status = await call("select_server", { id });
  await reload();
}
for (const sel of ["#home-server-list", "#server-list", "#auto-all"]) {
  const box = $(sel);
  box.addEventListener("click", async (e) => {
    if (e.target.closest("[data-del]")) return;
    // Стрелка IP и строки списка IP не выбирают сервер.
    const tog = e.target.closest("[data-ip-toggle]");
    if (tog) { toggleIpMenu(tog.dataset.ipToggle); return; }
    const rmIp = e.target.closest("[data-ip-rm]");
    if (rmIp) { await removeAddedAddress(rmIp.dataset.ipRm, rmIp.dataset.custom); return; }
    const row = e.target.closest("[data-ip-pick]");
    if (row) { await pickServerIp(row.dataset.ipPick, row.dataset.ip || null); return; }
    const addBtn = e.target.closest("[data-ip-add]");
    if (addBtn) { addingIpFor = addBtn.dataset.ipAdd; rerenderServers(); wireIpAddInput(); return; }
    const saveBtn = e.target.closest("[data-ip-save]");
    if (saveBtn) { await saveAddedAddress(saveBtn.dataset.ipSave); return; }
    const tile = e.target.closest("[data-server]");
    if (!tile || tile.classList.contains("disabled")) return;
    await pickServer(tile.dataset.server);
  });
  box.addEventListener("keydown", (e) => {
    if (e.key !== "Enter" && e.key !== " ") return;
    const tile = e.target.closest("[data-server]");
    if (!tile || e.target.closest("[data-del], [data-ip-toggle], [data-ip-pick], [data-ip-rm]")) return;
    e.preventDefault();
    tile.click();
  });
}

// ---------------------------------------------------------------------------
// главный экран
// ---------------------------------------------------------------------------

let lastUptime = null;
let liveLatency = null;
let delayTick = 0;
let delayProbing = false;

function renderProtection() {
  const summary = protectionSummary(status, data?.settings);
  const setText = (selector, value) => {
    const el = $(selector);
    if (el.textContent !== value) el.textContent = value;
    return el;
  };
  setText("#dns-status", summary.dns);
  setText("#sharing-status", summary.sharing);
  setText("#firewall-status", summary.firewall).classList.toggle("warning", summary.warning);
  const brief = summary.warning ? "Проверьте защиту"
    : status?.kill_switch_status === "active" ? "Политика активна" : "";
  setText("#home-firewall", brief).classList.toggle("warning", summary.warning);
  const note = setText("#protection-notice", summary.message);
  note.hidden = !summary.message;
  note.classList.toggle("warning", summary.warning);
  return summary;
}

function renderHome() {
  const protection = renderProtection();
  document.body.classList.toggle("protection-warning", protection.warning);
  const on = !!status?.running;
  const busy = !!status?.busy;
  const paused = !!status?.paused;
  document.body.classList.toggle("on", on && !paused);
  document.body.classList.toggle("busy", busy);
  document.body.classList.toggle("paused", paused);
  $("#power").disabled = busy;
  $("#power span").textContent = busy ? "Подключение…" : paused ? "Продолжить" : on ? "Отключить" : "Подключить";
  $("#state-pill-text").textContent = busy ? "Подключение" : paused ? "VPN на паузе"
    : on ? (status.checking ? "Проверяю соединение…" : "Подключено") : "Не подключено";
  const sub = $("#state-sub");
  sub.classList.remove("error");
  if (!status?.core_found) {
    sub.textContent = "Не найдено ядро sing-box. Переустановите приложение.";
    sub.classList.add("error");
  } else if (!status?.xray_found && needsXray()) {
    sub.textContent = "Для XHTTP-серверов нужно ядро Xray. Переустановите приложение.";
    sub.classList.add("error");
  } else if (status?.last_error && !on && !busy) {
    sub.textContent = status.last_error;
    sub.classList.add("error");
  } else if (!on && !busy && status?.kill_switch_can_restore) {
    sub.textContent = "Сохранена политика kill switch. Подключитесь или нажмите «Разблокировать интернет»";
    sub.classList.add("error");
  } else if (paused) {
    sub.textContent = "Трафик идёт напрямую";
  } else if (on) {
    sub.textContent = protection.traffic
      + (lastUptime ? ` · ${lastUptime}` : "");
  } else if (busy) {
    sub.textContent = "Запускаю ядро и проверяю сервер";
  } else {
    sub.textContent = "Трафик идёт напрямую";
  }
  const exit = $("#exit-info");
  exit.hidden = !(on && !paused && status?.exit_ip);
  exit.textContent = status?.exit_ip ? `${status.exit_ip}${status.exit_place ? ` · ${status.exit_place}` : ""}` : "";
  const notice = $("#notice");
  notice.hidden = !(on && status?.notice);
  notice.textContent = status?.notice ?? "";
  $("#unblock").hidden = on || busy || !status?.kill_switch_can_restore;
  $("#current-name").textContent = status?.selected_name ?? "Не выбран — добавьте подписку";
  if (!data) return;
  $("#home-kill").checked = settingsEdits.kill_switch ?? data.settings.kill_switch;
  $("#home-lan").checked = settingsEdits.allow_lan ?? data.settings.allow_lan;
  $("#home-ru").checked = (settingsEdits.split ?? data.settings.split).ru_direct;
  const subGroup = data?.subscriptions.find(s => s.id === activeSub);
  $("#home-sub-name").textContent = subGroup?.name ?? "Подписки";
  $("#appbar-sub").textContent = subGroup?.name ?? "";
  const info = subGroup?.info;
  const quotaText = info ? `${bytes(info.upload + info.download)}${info.total ? ` / ${bytes(info.total)}` : ""}` : "";
  $("#home-sub-meta").textContent = info
    ? [quotaText, info.expire ? `до ${new Date(info.expire * 1000).toLocaleDateString("ru-RU")}` : ""].filter(Boolean).join(" · ")
    : "";
  const selected = subGroup?.servers.find(s => s.id === data.selected);
  const protocol = $("#home-protocol");
  protocol.textContent = selected ? [selected.protocol, selected.transport].filter(Boolean).join(" · ") : status?.selected_protocol ?? "";
  protocol.hidden = !protocol.textContent;
  $("#home-ping").disabled = pingRunning || !subGroup?.servers.length;
  const pingBtn = $("#ping-btn");
  if (pingBtn) pingBtn.disabled = pingRunning || !subGroup?.servers.length;
  // телеметрия: задержка выбранного сервера, скорость и трафик
  const lat = $("#latency");
  const lp = on && !paused && liveLatency > 0
    ? { cls: liveLatency < 200 ? "good" : liveLatency < 500 ? "mid" : "bad", text: `${liveLatency} мс` }
    : (data?.selected && data.selected in pings ? pingHtml(data.selected) : null);
  lat.textContent = lp?.text || "—";
  lat.className = `mono big-num ${lp?.cls ?? ""}`.trim();
  if (!on || paused) $("#down").textContent = $("#up").textContent = $("#throughput").textContent = "—";
  $("#quota").textContent = quotaText || "—";
  const mode = settingsEdits.mode ?? (on ? status.mode : data?.settings.mode) ?? "tun";
  $$("[data-mode]").forEach((b) => b.classList.toggle("active", b.dataset.mode === mode));
  if (on && !paused && recordRecentServer(status?.selected ?? data?.selected)) renderHomeServers();
  renderSideOnly();
}

$("#power").onclick = async () => {
  if (status?.busy) return;
  if (status?.running && !status?.paused) {
    status = await call("disconnect");
  } else {
    if (!data?.selected) { show("servers"); return toast("Сначала добавьте подписку и выберите сервер", true); }
    status = { ...(status ?? {}), busy: true };
    renderHome();
    try { status = await call("connect"); } catch { status = await invoke("status"); }
  }
  renderHome();
};

$("#unblock").onclick = async () => {
  status = await call("unblock");
  if (status.kill_switch_can_restore) toast("Не удалось восстановить настройки брандмауэра", true);
  renderHome();
};

$$("button[data-mode]").forEach(b => b.onclick = () => {
  editSetting("mode", b.dataset.mode);
  renderHome();
});

let polling = false;
async function poll() {
  if (polling) return;
  polling = true;
  try {
    try {
      status = await invoke("status");
    } catch (error) {
      if (status?.kill_switch_requested || status?.kill_switch_can_restore) {
        status.kill_switch_status = "unverified";
        if (view === "home") renderHome(); else renderProtection();
      }
      throw error;
    }
    if (view === "home" || view === "settings") renderProtection();
    if (data && !status.busy && status.selected !== data.selected) {
      // Автопереключение или фоновое обновление могло заменить и список серверов.
      if (activeSub === selectedSubId()) activeSub = null;
      liveLatency = null;
      delayTick = 0;
      await reload();
    }
    if (status.running && !status.paused) {
      if (recordRecentServer(status.selected) && view === "home") renderHomeServers();
      lastUptime = duration(Math.max(0, Math.floor(Date.now() / 1000) - status.started_at));
      if (!status.busy && !status.checking && !delayProbing && (liveLatency === null || ++delayTick % 15 === 0)) {
        delayProbing = true;
        const selected = status.selected;
        invoke("current_delay")
          .then((ms) => { if (ms > 0 && status?.selected === selected && status.running && !status.paused) { liveLatency = ms; if (view === "home") renderHome(); } })
          .catch(() => {})
          .finally(() => { delayProbing = false; });
      }
      const tr = await invoke("traffic");
      if (tr) {
        const t = performance.now();
        if (lastTraffic) {
          const dt = (t - lastTraffic.t) / 1000;
          if (dt >= 0.2) {
            const downText = `${bytes(Math.max(0, tr.down - lastTraffic.down) / dt)}/с`;
            const upText = `${bytes(Math.max(0, tr.up - lastTraffic.up) / dt)}/с`;
            $("#down").textContent = downText;
            $("#up").textContent = upText;
            $("#throughput").textContent = `${downText} / ${upText}`;
          }
        }
        lastTraffic = { ...tr, t };
      } else {
        lastTraffic = null;
      }
    } else {
      lastTraffic = null;
      lastUptime = null;
      liveLatency = null;
      delayTick = 0;
    }
    if (view === "home") renderHome(); else renderSideOnly();
    if (view === "settings" && isAndroid() && ++batteryTick % 5 === 0) renderBattery();
    if (view === "logs") loadLogs();
  } catch { /* окно в фоне */ }
  finally { polling = false; }
}

function renderSideOnly() {
  const foot = $("#side-status");
  const on = !!status?.running && !status?.paused;
  const connecting = !!status?.busy || (on && !!status?.checking);
  const connected = on && !status?.busy && !status?.checking;
  foot.classList.toggle("on", on);
  foot.classList.toggle("busy", !!status?.busy);
  document.body.classList.toggle("on", on);
  document.body.classList.toggle("nav-connecting", connecting);
  document.body.classList.toggle("nav-connected", connected);
  $("#side-note").textContent = status?.paused ? "Пауза"
    : status?.busy ? "Подключение…"
    : on && status?.checking ? "Проверка соединения…"
    : on ? `Подключено · ${status.selected_name ?? ""}`
    : "Не подключено";
  const count = data?.subscriptions?.length ?? 0;
  const badge = $("#sub-count");
  if (badge) {
    badge.hidden = !count;
    badge.textContent = String(count);
  }
}

// ---------------------------------------------------------------------------
// серверы и подписки
// ---------------------------------------------------------------------------

function pingHtml(id) {
  if (id in pings) {
    const v = pings[id];
    if (v === -1) return { cls: "", text: "UDP" };
    if (!v) return { cls: "bad", text: "нет ответа" };
    return { cls: v < 200 ? "good" : v < 500 ? "mid" : "bad", text: `${v} мс` };
  }
  return { cls: "", text: pingBusy.has(id) ? "…" : "" };
}
/** Плитка сервера в сетке .tile-grid. */
function serverTileHtml(s, group) {
  const ok = !!(s.outbound || s.xray);
  const sel = data.selected === s.id;
  const connected = !!status?.running && !status?.paused;
  return `
    <div class="tile ${sel ? "sel" : ""} ${ok ? "" : "disabled"}" data-server="${esc(s.id)}" role="button" tabindex="${ok ? "0" : "-1"}" ${ok ? "" : `title="${esc(s.error ?? "")}"`}>
      <span class="tile-body">
        <span class="tile-name"><b>${esc(s.name)}</b>${ok && sel && connected ? '<i class="dot"></i>' : ""}</span>
        ${ok
          ? `<small>${esc([s.protocol, s.transport].filter(Boolean).join(" · "))}${s.pinned_ip ? ` <b class="xr" title="Закреплённый IP">${esc(s.pinned_ip)}</b>` : ""}${s.xray && !s.outbound ? ' <b class="xr" title="Работает через ядро Xray">Xray</b>' : ""}</small>`
          : `<small class="err">${esc(s.error ?? "Сервер недоступен")}</small>`}
      </span>
      <span class="tile-end">
        ${ok ? pingCell(s) : ""}
        ${ok ? `<button type="button" class="icon-btn ghost ip-toggle ${openIpMenu === s.id ? "open" : ""}" data-ip-toggle="${esc(s.id)}" title="Выбрать IP-адрес" aria-label="Выбрать IP-адрес"><i class="symbol">expand_more</i></button>` : ""}
        ${group?.id === "manual" ? `<button type="button" class="icon-btn ghost del" data-del="${esc(s.id)}" title="Удалить сервер" aria-label="Удалить сервер"><i class="symbol">close</i></button>` : ""}
      </span>
    </div>`;
}

// ---------------------------------------------------------------------------
// выбор конкретного адреса сервера: разрешённый домен, дополнительные
// адреса пользователя и закреплённый IP
// ---------------------------------------------------------------------------

const serverIpsFor = (s) => serverIps.get(s.id)?.list ?? [];
const findServer = (id) => data?.subscriptions.flatMap((x) => x.servers).find((x) => x.id === id);
const rerenderServers = () => (view === "servers" ? renderServers() : renderHomeServers());

function pruneServerCaches() {
  const current = new Map(data.subscriptions.flatMap(sub => sub.servers.map(s => [s.id, s])));
  for (const [id, cached] of serverIps) {
    const server = current.get(id);
    if (!server || cached.sig !== serverSig(server)) serverIps.delete(id);
  }
  for (const key of Object.keys(ipPings)) {
    if (!serverIps.has(key.split("|", 1)[0])) delete ipPings[key];
  }
  for (const id of Object.keys(pings)) {
    if (!current.has(id)) delete pings[id];
  }
  const subById = new Map(data.subscriptions.map((sub) => [sub.id, new Set(sub.servers.map((s) => s.id))]));
  let recentChanged = false;
  for (const [subId, ids] of Object.entries(recentServers)) {
    const valid = subById.get(subId);
    if (!valid) {
      delete recentServers[subId];
      recentChanged = true;
    } else {
      const filtered = ids.filter((id) => valid.has(id));
      if (filtered.length !== ids.length) {
        if (filtered.length) recentServers[subId] = filtered;
        else delete recentServers[subId];
        recentChanged = true;
      }
    }
  }
  if (recentChanged) saveRecentServers();
  if (!current.has(openIpMenu)) openIpMenu = addingIpFor = null;
}

function serverSig(s) {
  return `${s.address}|${(s.extra_addresses ?? []).join(",")}|${(s.auto_addresses ?? []).join(",")}`;
}

const isIpLiteral = (addr) => {
  const s = String(addr ?? "").trim();
  return /^(?:\d{1,3}\.){3}\d{1,3}$/.test(s) || s.includes(":");
};

async function ensureServerIps(s, force = false) {
  if (!s || !(s.outbound || s.xray)) return false;
  const sig = serverSig(s);
  const cached = serverIps.get(s.id);
  if (!force && cached && cached.sig === sig) return false;
  const existing = ipsInFlight.get(s.id);
  if (existing) {
    const res = await existing;
    if (!force) return res;
  }
  const task = (async () => {
    ipsBusy.add(s.id);
    try {
      const list = (await invoke("server_ips", { id: s.id })) ?? [];
      const current = findServer(s.id);
      if (!current || serverSig(current) !== sig) return false;
      const prev = serverIps.get(s.id);
      const prevJson = JSON.stringify(prev?.list ?? []);
      serverIps.set(s.id, { sig, list });
      return prevJson !== JSON.stringify(list);
    } catch {
      return false;
    } finally {
      ipsBusy.delete(s.id);
      if (ipsInFlight.get(s.id) === task) ipsInFlight.delete(s.id);
    }
  })();
  ipsInFlight.set(s.id, task);
  return task;
}

/** Собрать адреса видимых серверов ограниченными пачками, не забивая DNS сотнями запросов разом. */
async function refreshServerIps() {
  if (!data) return;
  const sub = data.subscriptions.find((s) => s.id === activeSub);
  const visible = view === "servers"
    ? ($("#server-search")?.value.trim() ? data.subscriptions.flatMap((g) => g.servers) : (sub?.servers ?? []))
    : homeServersFor(sub, 6);
  const queue = visible.filter((s) => (s.outbound || s.xray) && serverIps.get(s.id)?.sig !== serverSig(s));
  if (!queue.length) return;
  let changed = false;
  let idx = 0;
  const workers = Array.from({ length: Math.min(6, queue.length) }, async () => {
    while (idx < queue.length) {
      const s = queue[idx++];
      if (await ensureServerIps(s)) changed = true;
    }
  });
  await Promise.all(workers);
  if (changed && (view === "home" || view === "servers")) {
    rerenderServers();
    if (openIpMenu) pingServerIps(openIpMenu);
  }
}

async function toggleIpMenu(id) {
  openIpMenu = openIpMenu === id ? null : id;
  addingIpFor = null;
  rerenderServers();
  if (!openIpMenu) return;
  const s = findServer(id);
  if (s) {
    const cached = serverIps.get(id);
    const sig = serverSig(s);
    const needsRefresh = !cached
      || cached.sig !== sig
      || !cached.list.length
      || cached.list.some((o) => !o.ip)
      || (cached.list.length <= 1 && !isIpLiteral(s.address));
    if (needsRefresh) {
      await ensureServerIps(s, true);
      if (openIpMenu === id) rerenderServers();
    }
  }
  if (openIpMenu === id) pingServerIps(id);
}

/** Пинг каждого адреса открытого списка (результаты появляются по мере готовности). */
async function pingServerIps(id) {
  const s = findServer(id);
  if (!s) return;
  const udp = ["hysteria2", "tuic", "hysteria"].includes(s.protocol);
  const list = [...serverIpsFor(s)];
  if (s.pinned_ip && !list.some((o) => (o.ip || o.host) === s.pinned_ip)) {
    list.push({ host: "", ip: s.pinned_ip });
  }
  for (const o of list) {
    const ip = o.ip || o.host;
    if (!ip) continue;
    const key = `${id}|${ip}`;
    if (key in ipPings || ipsBusy.has(key)) continue;
    if (udp) { ipPings[key] = -1; paintIpPings(); continue; }
    ipsBusy.add(key);
    const cached = serverIps.get(id);
    invoke("ping_ip", { host: ip, port: o.port || s.port })
      .catch(() => 0)
      .then((ms) => { if (serverIps.get(id) === cached) ipPings[key] = ms ?? 0; })
      .finally(() => { ipsBusy.delete(key); paintIpPings(); });
  }
}

function paintIpPings() {
  for (const el of $$("[data-ipping]")) {
    const v = ipPings[el.dataset.ipping];
    if (v === undefined) { el.textContent = "…"; continue; }
    const p = v === -1
      ? { cls: "", text: "UDP" }
      : !v ? { cls: "bad", text: "нет ответа" }
        : { cls: v < 200 ? "good" : v < 500 ? "mid" : "bad", text: `${v} мс` };
    el.className = `ping ${p.cls}`;
    el.textContent = p.text;
  }
}

/** Раскрывающийся список адресов под плиткой сервера. */
function ipDropHtml(s) {
  const ap = pingHtml(s.id);
  const list = [...serverIpsFor(s)];
  if (s.pinned_ip && !list.some((o) => (o.ip || o.host) === s.pinned_ip)) {
    list.unshift({ host: "", ip: s.pinned_ip });
  }
  const rows = [`
    <button type="button" class="ip-row ${!s.pinned_ip ? "on" : ""}" data-ip-pick="${esc(s.id)}" data-ip="">
      <span class="radio"></span><span class="lbl">Авто · выбрать лучший адрес</span>
      <span class="ping ${ap.cls}">${esc(ap.text)}</span>
    </button>`];
  if (!list.length && ipsBusy.has(s.id)) {
    rows.push(`<div class="ip-row"><span class="lbl muted">Определяю адреса…</span></div>`);
  }
  for (const o of list) {
    const target = o.ip || o.host;
    if (!target) continue;
    const v = ipPings[`${s.id}|${target}`];
    let cls = "", text = "…";
    if (v !== undefined) {
      if (v === -1) { text = "UDP"; }
      else if (!v) { cls = "bad"; text = "нет ответа"; }
      else { cls = v < 200 ? "good" : v < 500 ? "mid" : "bad"; text = `${v} мс`; }
    }
    const tip = `${o.host || target}${o.port ? `:${o.port}` : ""}`;
    rows.push(`
    <div class="ip-row-wrap">
      <button type="button" class="ip-row ${s.pinned_ip === target ? "on" : ""}" data-ip-pick="${esc(s.id)}" data-ip="${esc(target)}" title="${esc(tip)}">
        <span class="radio"></span><span class="lbl mono">${esc(target)}</span>
        <span class="ping ${cls}" data-ipping="${esc(`${s.id}|${target}`)}">${esc(text)}</span>
      </button>
      ${o.custom ? `<button type="button" class="icon-btn ghost del ip-del" data-ip-rm="${esc(s.id)}" data-custom="${esc(o.custom)}" title="Удалить адрес ${esc(o.custom)}" aria-label="Удалить адрес"><i class="symbol">close</i></button>` : ""}
    </div>`);
  }
  rows.push(addingIpFor === s.id ? `
    <div class="ip-add-row">
      <input type="text" placeholder="IP или домен… (пусто — удалить все)" data-ip-input="${esc(s.id)}" autocomplete="off" spellcheck="false">
      <button type="button" data-ip-save="${esc(s.id)}">ОК</button>
    </div>` : `
    <button type="button" class="ip-row add" data-ip-add="${esc(s.id)}">
      <span class="radio plus">+</span><span class="lbl">Добавить свой IP или хост…</span>
    </button>`);
  return `<div class="ip-drop" data-ipdrop="${esc(s.id)}">${rows.join("")}</div>`;
}

/** Плитка + раскрытый список адресов (если открыт). */
function serverBlockHtml(s, group) {
  const ok = !!(s.outbound || s.xray);
  return serverTileHtml(s, group) + (ok && openIpMenu === s.id ? ipDropHtml(s) : "");
}

async function pickServerIp(id, ip) {
  openIpMenu = null;
  liveLatency = null;
  delayTick = 0;
  await call("pin_server_ip", { id, ip }, ip ? `Подключаемся к ${ip}` : "Автовыбор адреса включён");
  await reload();
}

/** Сохранить добавленный пользователем адрес сервера. */
async function saveAddedAddress(id) {
  const inp = document.querySelector("[data-ip-input]");
  const val = (inp?.value ?? "").trim();
  addingIpFor = null;
  await call("add_server_address", { id, address: val }, val ? "Адрес добавлен" : "Добавленные адреса удалены");
  serverIps.delete(id);
  openIpMenu = id;
  await reload();
  if (openIpMenu === id) {
    const s = findServer(id);
    if (s) { await ensureServerIps(s); rerenderServers(); pingServerIps(id); }
  }
}

/** Удалить один конкретный добавленный пользователем адрес. */
async function removeAddedAddress(id, custom) {
  if (!custom) return;
  await call("add_server_address", { id, address: `-${custom}` }, "Адрес удалён");
  serverIps.delete(id);
  openIpMenu = id;
  await reload();
  if (openIpMenu === id) {
    const s = findServer(id);
    if (s) { await ensureServerIps(s); rerenderServers(); pingServerIps(id); }
  }
}

/** Фокус и обработчики поля «добавить адрес» после перерисовки. */
function wireIpAddInput() {
  const inp = document.querySelector("[data-ip-input]");
  if (!inp) return;
  inp.focus();
  inp.onkeydown = (e) => {
    e.stopPropagation();
    if (e.key === "Enter") saveAddedAddress(addingIpFor);
    else if (e.key === "Escape") { addingIpFor = null; rerenderServers(); }
  };
}

function renderHomeServers() {
  const group = data.subscriptions.find(s => s.id === activeSub);
  const servers = homeServersFor(group, 6);
  const hasRecent = !!group && (recentServers[group.id] ?? []).some((id) => group.servers.some((s) => s.id === id));
  $("#home-servers-title").textContent = hasRecent ? "Недавние серверы" : "Серверы";
  $("#home-server-list").innerHTML = servers.map((s) => serverBlockHtml(s)).join("")
    || '<div class="empty">Добавьте подписку, чтобы здесь появились серверы.</div>';
  if (addingIpFor) wireIpAddInput();
  const chip = $("#home-auto");
  const autoId = homeAutoId(data.subscriptions);
  const selected = !!autoId && data.selected === autoId;
  chip.hidden = !autoId;
  chip.classList.toggle("active", selected);
  chip.setAttribute("aria-pressed", String(selected));
  chip.title = autoId === "auto+" ? "Лучший сервер из всех подписок" : "Лучший сервер подписки";
  chip.onclick = autoId ? () => pickServer(autoId) : null;
}

function pingCell(s) {
  const p = pingHtml(s.id);
  return `<span class="ping ${p.cls}" data-ping="${esc(s.id)}">${esc(p.text)}</span>`;
}
/** Обновляет только ячейки пинга, не перерисовывая список. */
function paintPings() {
  $$("[data-ping]").forEach((el) => {
    const p = pingHtml(el.dataset.ping);
    el.className = `ping ${p.cls}`;
    el.textContent = p.text;
  });
}

const usableServer = (server) => server.outbound || server.xray;
const usableSubscriptions = (subs) => subs.filter(sub => sub.servers.some(usableServer));

function homeAutoId(subs) {
  const usable = usableSubscriptions(subs);
  if (usable.length > 1) return "auto+";
  const [sub] = usable;
  return sub && sub.servers.filter(usableServer).length > 1 ? `auto:${sub.id}` : null;
}

function matchingServers(sub, query) {
  const words = query.toLowerCase().trim().split(/\s+/);
  return sub.servers.filter(server => {
    const text = [sub.name, server.name, server.address, server.protocol, server.transport].join(" ").toLowerCase();
    return words.every(word => text.includes(word));
  });
}
$("#server-search").oninput = () => { renderServers(); refreshServerIps(); };
$("#ping-btn").onclick = () => { if (activeSub) runPing(activeSub); };
$("#sub-tabs").addEventListener("wheel", (e) => {
  const el = e.currentTarget;
  if (el.scrollWidth <= el.clientWidth) return;
  if (Math.abs(e.deltaY) > Math.abs(e.deltaX)) {
    el.scrollLeft += e.deltaY;
    e.preventDefault();
  }
}, { passive: false });

/** Карточка подписки в сетке .sub-grid. */
function subCardHtml(sub) {
  const info = sub.info;
  const meta = [];
  if (info) {
    const used = info.upload + info.download;
    meta.push(info.total ? `${bytes(used)} / ${bytes(info.total)}` : `${bytes(used)} · безлимит`);
    if (info.expire) {
      const d = new Date(info.expire * 1000);
      const days = Math.ceil((info.expire * 1000 - Date.now()) / 86400000);
      meta.push(days >= 0 ? `до ${d.toLocaleDateString("ru-RU")} (${days} дн.)` : `истекла ${d.toLocaleDateString("ru-RU")}`);
    } else meta.push("бессрочно");
  }
  if (sub.url && sub.updated_at) meta.push(`обновлена ${new Date(sub.updated_at * 1000).toLocaleString("ru-RU", { dateStyle: "short", timeStyle: "short" })}`);
  const pct = info?.total ? Math.min(100, ((info.upload + info.download) / info.total) * 100) : null;
  return `
    <article class="sub-card ${sub.id === activeSub ? "active" : ""}" data-sub="${esc(sub.id)}" role="button" tabindex="0" aria-pressed="${sub.id === activeSub}">
      <div class="sub-main">
        <header class="sub-head">
          <div>
            <h2>${esc(sub.name)}</h2>
            <p>${meta.map(esc).join(" · ")}</p>
          </div>
          <span class="badge proto">${sub.servers.length} серверов</span>
        </header>
        ${pct !== null ? `<div class="usage"><i class="${pct > 85 ? "high" : ""}" style="width:${pct}%"></i></div>` : ""}
      </div>
      ${sub.announce || sub.last_error ? `
      <div class="sub-info ${sub.last_error ? "error" : ""}">
        <span class="label ${sub.last_error ? "" : "accent"}">${sub.last_error ? "Ошибка обновления" : "Объявление провайдера"}</span>
        <p>${esc(sub.last_error ? `Последнее обновление не удалось: ${sub.last_error}` : sub.announce)}</p>
      </div>` : ""}
      <footer class="sub-foot">
        <div class="btn-group">
          <button type="button" class="btn small" data-upd ${pingRunning ? "disabled" : ""}>Обновить</button>
          <button type="button" class="btn small" data-more aria-label="Ещё">Ещё</button>
        </div>
        ${sub.url ? `<button type="button" class="icon-btn ghost" data-copy title="${shareLabel()}" aria-label="${shareLabel()}"><i class="symbol">content_copy</i></button>` : ""}
      </footer>
    </article>`;
}

function renderServers() {
  const subs = data.subscriptions;
  const query = $("#server-search").value.trim();
  $("#sub-tabs").hidden = !!query;
  // «Автовыбор+» — поверх всех подписок.
  $("#auto-all").innerHTML = !query && usableSubscriptions(subs).length > 1 ? `
    <div class="tile plus ${data.selected === "auto+" ? "sel" : ""}" data-server="auto+" role="button" tabindex="0">
      <span class="tile-body"><span class="tile-name"><b>Автовыбор+</b></span><small>лучший сервер из всех подписок</small></span>
    </div>` : "";

  const tabsEl = $("#sub-tabs");
  const prevScroll = tabsEl.scrollLeft;
  tabsEl.innerHTML = subs.map(subCardHtml).join("");
  tabsEl.scrollLeft = prevScroll;
  $$("#sub-tabs .sub-card").forEach((card) => {
    const sub = subs.find((s) => s.id === card.dataset.sub);
    const pick = () => {
      activeSub = sub.id;
      renderServers();
      refreshServerIps();
      const activeCard = $(`#sub-tabs .sub-card[data-sub="${CSS.escape(sub.id)}"]`);
      activeCard?.scrollIntoView({ behavior: "smooth", block: "nearest", inline: "nearest" });
    };
    card.onclick = (e) => { if (!e.target.closest("button")) pick(); };
    card.onkeydown = (e) => {
      if ((e.key === "Enter" || e.key === " ") && !e.target.closest("button")) { e.preventDefault(); pick(); }
    };
    const upd = card.querySelector("[data-upd]");
    if (upd) upd.onclick = async () => {
      upd.disabled = true;
      try { await call("update_subscription", { id: sub.id }, "Подписка обновлена"); } finally { await reload(); }
    };
    card.querySelector("[data-more]").onclick = () => openSubMenu(sub);
    const copy = card.querySelector("[data-copy]");
    if (copy) copy.onclick = () => shareLink(sub);
  });

  // список серверов
  const sub = subs.find((s) => s.id === activeSub);
  const rows = [];
  if (!query && sub) {
    const autoId = `auto:${sub.id}`;
    const usable = sub.servers.filter(usableServer);
    if (usable.length > 1) {
      rows.push(`
        <div class="tile plus ${data.selected === autoId ? "sel" : ""}" data-server="${esc(autoId)}" role="button" tabindex="0">
          <span class="tile-body"><span class="tile-name"><b>Автовыбор</b></span><small>лучший сервер этой подписки</small></span>
        </div>`);
    }
  }
  for (const group of query ? subs : sub ? [sub] : []) {
    const matches = query ? matchingServers(group, query) : group.servers;
    if (query && matches.length) rows.push(`<h3 class="result-heading">${esc(group.name)}</h3>`);
    for (const s of matches) rows.push(serverBlockHtml(s, group));
  }
  $("#server-list").innerHTML = rows.join("") || `<div class="empty">${!sub ? "Добавьте ссылку на подписку из бота или личного кабинета вашего VPN — серверы появятся здесь." : query ? "Серверы не найдены" : "В подписке нет серверов"}</div>`;
  $$("#server-list [data-del]").forEach((b) => (b.onclick = async () => {
    try { await call("remove_server", { id: b.dataset.del }); } finally { await reload(); }
  }));
  if (addingIpFor) wireIpAddInput();
}

// Проверка пинга: результаты появляются по мере готовности.
let pingRunning = false;
let pingBusy = new Set();
function mergePings(results) {
  const ids = new Set(data.subscriptions.flatMap(sub => sub.servers.map(s => s.id)));
  for (const [id, value] of Object.entries(results)) {
    if (ids.has(id)) pings[id] = value;
  }
  if (status?.running && !status?.paused && data?.selected && results[data.selected] > 0) {
    liveLatency = results[data.selected];
  }
}
async function runPing(subId) {
  if (pingRunning) return;
  pingRunning = true;
  const sub = data.subscriptions.find((s) => s.id === subId);
  pingBusy = new Set((sub?.servers ?? []).map((s) => s.id));
  for (const id of pingBusy) delete pings[id];
  if (view === "servers") renderServers();
  const timer = setInterval(async () => {
    try { mergePings(await invoke("ping_progress")); paintPings(); } catch { /* */ }
  }, 400);
  try {
    mergePings(await call("ping", { subId }));
  } finally {
    clearInterval(timer);
    pingRunning = false;
    pingBusy = new Set();
    paintPings();
    if (view === "servers") renderServers();
  }
}

// ---- меню подписки ----

function shareLabel() { return isAndroid() ? "Поделиться ссылкой" : "Скопировать ссылку"; }

async function copyText(text) {
  try { await navigator.clipboard.writeText(text); return toast("Ссылка скопирована"); } catch { /* ниже — запасной способ */ }
  const t = document.createElement("textarea");
  t.value = text;
  document.body.append(t);
  t.select();
  const ok = document.execCommand("copy");
  t.remove();
  toast(ok ? "Ссылка скопирована" : "Не удалось скопировать ссылку", !ok);
}

async function shareLink(sub) {
  if (isAndroid()) {
    try { await invoke("share_text", { text: sub.url, title: sub.name }); return; } catch { /* ниже — копирование */ }
  }
  copyText(sub.url);
}

function showQr(sub) {
  try {
    const q = qrcode(0, "M");
    q.addData(sub.url, "Byte");
    q.make();
    $("#qr-box").innerHTML = q.createSvgTag({ cellSize: 4, margin: 0, scalable: true });
  } catch {
    return toast("Ссылка слишком длинная для QR-кода", true);
  }
  $("#qr-title").textContent = sub.name;
  $("#qr-copy").onclick = () => copyText(sub.url);
  $("#qr-dialog").showModal();
}

function ask({ title, text, ok, danger }) {
  return new Promise(resolve => {
    const d = $("#ask-dialog");
    $("#ask-title").textContent = title;
    $("#ask-text").textContent = text;
    $("#ask-ok").textContent = ok;
    $("#ask-ok").classList.toggle("danger", danger);
    d.onclose = () => resolve(d.returnValue === "ok");
    d.returnValue = "";
    d.showModal();
  });
}

let renameQueue = Promise.resolve();
function renameSubscription(sub) {
  const dialog = $("#rename-dialog");
  const input = $("#rename-input");
  const saved = sub.name;
  input.value = saved;
  input.oninput = () => {
    input.setCustomValidity(input.value.trim() ? "" : "Введите название подписки");
  };
  input.setCustomValidity("");
  $("#rename-cancel").onclick = () => {
    dialog.returnValue = "cancel";
    dialog.close();
  };
  dialog.onclose = () => {
    if (dialog.returnValue !== "ok") return;
    const name = input.value.trim();
    if (!name || name === saved) return;
    renameQueue = renameQueue.then(async () => {
      await call("rename_subscription", { id: sub.id, name });
      await reload();
    }).catch(() => {}); // call() displays the error; subsequent edits can retry.
  };
  dialog.returnValue = "";
  dialog.showModal();
  input.select();
}

function openSubMenu(sub) {
  const items = [];
  if (sub.url) {
    items.push(["share", shareLabel(), ""]);
    items.push(["qr", "Показать QR-код", "для другого устройства"]);
  }
  if (sub.web_page_url) items.push(["site", "Сайт", ""]);
  if (sub.support_url) items.push(["support", "Поддержка", ""]);
  items.push(["rename", "Переименовать", ""]);
  items.push(["delete", "Удалить подписку", ""]);
  $("#sub-menu-title").textContent = sub.name;
  $("#sub-menu-list").innerHTML = items
    .map(([k, t, h]) => `<button type="button" data-act="${k}" class="${k === "delete" ? "danger" : ""}">${esc(t)}${h ? `<small>${esc(h)}</small>` : ""}</button>`)
    .join("");
  const menu = $("#sub-menu");
  $$("#sub-menu-list button").forEach((b) => (b.onclick = async () => {
    menu.close();
    const act = b.dataset.act;
    if (act === "share") shareLink(sub);
    if (act === "qr") showQr(sub);
    if (act === "site") openUrl(sub.web_page_url);
    if (act === "support") openUrl(sub.support_url);
    if (act === "rename") renameSubscription(sub);
    if (act === "delete") {
      const yes = await ask({ title: `Удалить «${sub.name}»?`, text: "Серверы этой подписки пропадут из списка. Её можно будет добавить снова по ссылке.", ok: "Удалить", danger: true });
      if (!yes) return;
      try {
        await call("remove_subscription", { id: sub.id }, "Удалено");
        activeSub = null;
      } finally { await reload(); }
    }
  }));
  menu.showModal();
}

$("#add-btn").onclick = async () => {
  const input = $("#add-input").value.trim();
  if (!input) return toast("Вставьте ссылку", true);
  const btn = $("#add-btn");
  const prevHtml = btn.innerHTML;
  btn.disabled = true;
  btn.textContent = "Загружаю…";
  try {
    activeSub = await call("add_subscription", { input }, "Добавлено");
    $("#add-input").value = "";
  } finally {
    btn.disabled = false;
    btn.innerHTML = prevHtml;
    await reload();
  }
};

$("#paste-btn").onclick = async () => {
  try {
    $("#add-input").value = isAndroid() ? await invoke("read_clipboard") : await navigator.clipboard.readText();
    $("#add-btn").click();
  } catch {
    toast("Не удалось прочитать буфер обмена — вставьте ссылку вручную (Ctrl+V)", true);
  }
};

$("#scan-btn").onclick = async () => {
  try {
    const text = (await invoke("scan_qr")).trim();
    if (!text) return;
    $("#add-input").value = text;
    $("#add-btn").click();
  } catch (e) {
    toast(String(e), true);
  }
};

$("#update-all").onclick = async (e) => {
  e.target.disabled = true;
  try {
    const errors = await call("update_all");
    toast(errors.length ? `Обновлено с ошибками: ${errors.join("; ")}` : "Все подписки обновлены", errors.length > 0);
  } finally {
    e.target.disabled = false;
    await reload();
  }
};

// ---------------------------------------------------------------------------
// раздельное туннелирование
// ---------------------------------------------------------------------------

let splitDraft = null;

/** Список приложений выбранного режима: у каждого режима он свой. */
function appList() {
  return splitDraft.app_mode === "include" ? splitDraft.apps_include : splitDraft.apps_exclude;
}

const APP_TEXT = {
  windows: {
    exclude: "Эти программы работают без VPN, всё остальное — через VPN.",
    include: "Через VPN работают только эти программы, остальные — напрямую.",
    placeholder: "chrome.exe, C:\\Games\\game.exe или папка C:\\Games\\",
    pick: "Выбрать из запущенных",
    title: "Запущенные программы",
    hint: "Имя программы совпадает с именем .exe. Папка с «\\» на конце захватывает все программы внутри.",
  },
  android: {
    exclude: "Эти приложения работают без VPN — например, банки и госуслуги: их трафик идёт напрямую, мимо туннеля.",
    include: "Через VPN работают только эти приложения, остальные — напрямую.",
    placeholder: "Имя пакета, например org.telegram.messenger",
    pick: "Выбрать приложения",
    title: "Приложения",
    hint: "Списки для режимов «кроме выбранных» и «только выбранные» хранятся отдельно.",
  },
};

const APP_LABELS_KEY = "tunnelka.app-labels.v1";
const ROUTE_DIRECT = "direct";
const ROUTE_PROXY = "__proxy";
let appLabels = (() => {
  try { return JSON.parse(localStorage.getItem(APP_LABELS_KEY) || "{}") || {}; }
  catch { return {}; }
})();
let appLabelsLoading = false;
let appLabelsLoadedOnce = false;

function saveAppLabels(list) {
  let changed = false;
  for (const p of list) {
    if (p?.id && p?.label && p.label !== p.id && appLabels[p.id] !== p.label) {
      appLabels[p.id] = p.label;
      changed = true;
    }
  }
  if (changed) {
    try { localStorage.setItem(APP_LABELS_KEY, JSON.stringify(appLabels)); } catch { /* */ }
  }
  return changed;
}

async function ensureAppLabels(force = false) {
  if (!isAndroid() || appLabelsLoading) return;
  if (!force && appLabelsLoadedOnce) {
    const split = splitDraft ?? settingsEdits.split ?? data?.settings?.split;
    if (!split) return;
    const all = [
      ...(split.apps_include || []),
      ...(split.apps_exclude || []),
      ...(split.app_routes || []).map(r => r.app),
    ];
    if (all.every(id => appLabels[id])) return;
  }
  appLabelsLoading = true;
  try {
    const list = await invoke("list_apps");
    appLabelsLoadedOnce = true;
    if (saveAppLabels(list) && view === "split") renderSplit();
  } catch { /* */ }
  finally { appLabelsLoading = false; }
}

function renderSplit() {
  if (!splitDraft) splitDraft = structuredClone(settingsEdits.split ?? data.settings.split);
  splitDraft.app_routes ??= [];
  splitDraft.site_routes ??= [];
  if (isAndroid()) ensureAppLabels();
  const t = APP_TEXT[platform];
  renderAppRoutes();
  $("#route-app").placeholder = isAndroid()
    ? "Сайт, ссылка или IP (youtube.com, 1.1.1.1)"
    : "Сайт, ссылка, IP или программа (youtube.com, 1.1.1.1, chrome.exe)";
  $("#route-add span").textContent = isAndroid() ? "Добавить адрес" : "Добавить правило";
  $("#route-pick span").textContent = t.pick;
  $$("#app-mode button").forEach((b) => b.classList.toggle("active", b.dataset.appMode === splitDraft.app_mode));
  const off = splitDraft.app_mode === "off";
  if (off) {
    $("#apps-caption").textContent = "";
    $("#apps").innerHTML = `<div class="rule-empty">Разделение по приложениям выключено — выберите режим выше.</div>`;
  } else {
    $("#apps-caption").textContent = t[splitDraft.app_mode];
    const q = ($("#app-filter")?.value || "").trim().toLowerCase();
    const items = appList()
      .map((a) => ({ raw: a, label: appLabels[a] ?? a }))
      .filter((x) => !q || x.label.toLowerCase().includes(q) || x.raw.toLowerCase().includes(q))
      .sort((a, b) => a.label.localeCompare(b.label, "ru"));
    $("#apps").innerHTML = items.map((x) => `
  <span class="app-chip" title="${esc(x.raw)}">
    <span class="app-chip-name">${esc(x.label)}</span>
    <button type="button" class="app-chip-x" data-app="${esc(x.raw)}" aria-label="Убрать"><i class="symbol">close</i></button>
  </span>`).join("") || `<div class="rule-empty">Приложения не выбраны</div>`;
    $$("#apps [data-app]").forEach((b) => (b.onclick = () => { removeApp(b.dataset.app); splitChanged(); }));
  }
  $("#app-input").placeholder = t.placeholder;
  $("#app-pick span").textContent = t.pick;
  $("#apps-hint").textContent = t.hint;
  $("#ru-direct").checked = splitDraft.ru_direct;
}

$$("#app-mode button").forEach((b) => (b.onclick = () => { splitDraft.app_mode = b.dataset.appMode; splitChanged(); }));
$("#ru-direct").onchange = (e) => { splitDraft.ru_direct = e.target.checked; splitChanged(); };
$("#app-filter").oninput = renderSplit;

function addApp(name) {
  name = name.trim();
  const list = appList();
  if (name && !list.some((a) => a.toLowerCase() === name.toLowerCase())) list.push(name);
}
function removeApp(name) {
  const list = appList();
  const i = list.findIndex((a) => a.toLowerCase() === name.toLowerCase());
  if (i >= 0) list.splice(i, 1);
}
$("#app-add").onclick = () => { addApp($("#app-input").value); $("#app-input").value = ""; splitChanged(); };
$("#app-input").onkeydown = (e) => { if (e.key === "Enter") $("#app-add").click(); };

let editingRoute = null; // { kind: "app" | "site", idx: number }

function routeDestInfo(serverId, servers) {
  if (serverId === ROUTE_PROXY) return { dest: "Через VPN · выбранный сервер", cls: "proxy" };
  if (serverId === ROUTE_DIRECT) return { dest: "Без VPN · напрямую", cls: "direct" };
  if (!serverId) return { dest: "Без интернета", cls: "blocked" };
  if (servers.has(serverId)) return { dest: servers.get(serverId), cls: "" };
  return { dest: "Сервер недоступен · без интернета", cls: "blocked" };
}

function renderAppRoutes() {
  splitDraft.app_routes ??= [];
  splitDraft.site_routes ??= [];
  const servers = new Map();
  for (const sub of data.subscriptions) {
    for (const server of sub.servers) {
      if (server.xray || server.outbound) servers.set(server.id, sub.name + " · " + server.name);
    }
  }
  const select = $("#route-target");
  if (select.value !== ROUTE_PROXY && select.value !== ROUTE_DIRECT && select.value !== "" && !servers.has(select.value)) {
    select.value = ROUTE_PROXY;
  }
  select.querySelector("span").textContent = select.value === ROUTE_PROXY
    ? "Через VPN"
    : select.value === ROUTE_DIRECT
      ? "Без VPN"
      : (servers.get(select.value) ?? "Без интернета");
  const items = [
    ...splitDraft.app_routes.map((r, i) => ({
      kind: "app", idx: i, title: appLabels[r.app] ?? r.app, raw: r.app, server: r.server,
    })),
    ...splitDraft.site_routes.map((r, i) => ({
      kind: "site", idx: i, title: r.site, raw: r.site, server: r.server,
    })),
  ];
  $("#app-routes").innerHTML = items.map(item => {
    const { dest, cls } = routeDestInfo(item.server, servers);
    return `<div class="rule-row">
      <span class="rule-text"><b class="${item.kind === "site" ? "mono" : ""}" title="${esc(item.raw)}">${esc(item.title)}</b><small class="${cls}">${esc(dest)}</small></span>
      <span class="rule-end">
        <button type="button" class="icon-btn ghost" data-edit="${item.idx}" data-kind="${item.kind}" title="Изменить правило" aria-label="Изменить правило"><i class="symbol">edit</i></button>
        <button type="button" class="icon-btn ghost del" data-del="${item.idx}" data-kind="${item.kind}" title="Удалить правило" aria-label="Удалить правило"><i class="symbol">close</i></button>
      </span>
    </div>`;
  }).join("") || `<div class="rule-empty">Правил нет — всё идёт по выбранному режиму.</div>`;
  $$("#app-routes [data-edit]").forEach(b => b.onclick = () => {
    const kind = b.dataset.kind;
    const idx = +b.dataset.edit;
    const list = kind === "site" ? splitDraft.site_routes : splitDraft.app_routes;
    const rule = list[idx];
    if (!rule) return;
    editingRoute = { kind, idx };
    $("#target-title").textContent = kind === "site" ? rule.site : (appLabels[rule.app] ?? rule.app);
    $("#target-search").value = "";
    renderTargetList();
    openPicker($("#target-dialog"));
  });
  $$("#app-routes [data-del]").forEach(b => b.onclick = () => {
    const list = b.dataset.kind === "site" ? splitDraft.site_routes : splitDraft.app_routes;
    list.splice(+b.dataset.del, 1);
    splitChanged();
  });
}

const pickerListeners = new WeakMap();
function releasePicker(dialog) {
  const registration = pickerListeners.get(dialog);
  pickerListeners.delete(dialog);
  if (registration) registration.then(listener => listener.unregister()).catch(err => toast(String(err), true));
}
function closePicker(dialog) {
  if (dialog.open) dialog.close();
  releasePicker(dialog);
}
function openPicker(dialog) {
  dialog.showModal();
  if (!isAndroid()) return;
  const registration = window.__TAURI__.app.onBackButtonPress(() => closePicker(dialog));
  pickerListeners.set(dialog, registration);
  registration.catch(err => toast(String(err), true));
}
$$(".picker-back").forEach(button => {
  const dialog = button.closest("dialog");
  button.onclick = () => closePicker(dialog);
  dialog.addEventListener("close", () => { if (!dialog.open) releasePicker(dialog); });
});
// Закрытие диалоговых окон при клике по затемнённому фону снаружи.
$$("dialog").forEach(dialog => dialog.addEventListener("mousedown", e => {
  if (e.target !== dialog) return;
  if (dialog.id === "update-dialog" && $("#update-go").disabled) return;
  const r = dialog.getBoundingClientRect();
  if (e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom) {
    if (dialog.id === "rename-dialog") dialog.returnValue = "cancel";
    closePicker(dialog);
  }
}));

function editingRouteValue() {
  if (!editingRoute) return $("#route-target").value;
  const list = editingRoute.kind === "site" ? splitDraft.site_routes : splitDraft.app_routes;
  return list[editingRoute.idx]?.server ?? "";
}

function renderTargetList() {
  const query = $("#target-search").value.trim();
  const q = query.toLowerCase();
  const target = editingRouteValue();
  const groups = [];
  if (!q || "через vpn впн текущий сервер".includes(q)) {
    groups.push(`<button type="button" data-target="${ROUTE_PROXY}" aria-pressed="${target === ROUTE_PROXY}"><span>Через VPN</span><small>выбранный сервер</small></button>`);
  }
  if (!q || "без vpn впн напрямую".includes(q)) {
    groups.push(`<button type="button" data-target="${ROUTE_DIRECT}" aria-pressed="${target === ROUTE_DIRECT}"><span>Без VPN</span><small>напрямую</small></button>`);
  }
  if (!q || "без интернета блокировать".includes(q)) {
    groups.push(`<button type="button" data-target="" aria-pressed="${!target}"><span>Без интернета</span><small>блокировать</small></button>`);
  }
  for (const sub of data.subscriptions) {
    const matches = matchingServers(sub, query).filter(server => server.outbound || server.xray);
    if (!matches.length) continue;
    const expand = query || matches.some(server => server.id === target) || data.subscriptions.length === 1;
    groups.push(`<details ${expand ? "open" : ""}><summary>${esc(sub.name)} <small>${matches.length}</small></summary>
      ${matches.map(server => `<button type="button" data-target="${esc(server.id)}" aria-pressed="${server.id === target}">
        <span>${esc(server.name)}</span><small>${esc(server.protocol)}</small></button>`).join("")}</details>`);
  }
  $("#target-list").innerHTML = groups.join("") || '<div class="empty">Серверы не найдены</div>';
}
$("#target-dialog").addEventListener("close", () => { editingRoute = null; });
$("#route-target").onclick = () => {
  editingRoute = null;
  $("#target-title").textContent = "Доступ к интернету";
  $("#target-search").value = "";
  renderTargetList();
  openPicker($("#target-dialog"));
};
$("#target-search").oninput = renderTargetList;
$("#target-list").onclick = e => {
  const button = e.target.closest("[data-target]");
  if (!button) return;
  const val = button.dataset.target;
  if (editingRoute) {
    const list = editingRoute.kind === "site" ? splitDraft.site_routes : splitDraft.app_routes;
    if (list[editingRoute.idx]) list[editingRoute.idx].server = val || null;
    editingRoute = null;
    splitChanged();
  } else {
    $("#route-target").value = val;
    renderAppRoutes();
  }
  closePicker($("#target-dialog"));
};

function isWindowsAppEntry(raw) {
  const s = raw.trim().replace(/^"+|"+$/g, "");
  if (!s || /^[a-z][a-z0-9+.-]*:\/\//i.test(s)) return false;
  if (/^(full|keyword|regexp):/i.test(s)) return false;
  return s.includes("\\") || /^[a-z]:\//i.test(s) || /\.exe$/i.test(s);
}

function normalizeSiteEntry(raw) {
  let s = raw.trim();
  if (!s || s.startsWith("#") || s.startsWith("//")) return null;
  if (/^regexp:.+/i.test(s)) return "regexp:" + s.slice(7);
  if (/^keyword:.+/i.test(s)) return "keyword:" + s.slice(8).toLowerCase();
  if (/^full:.+/i.test(s)) return "full:" + s.slice(5).toLowerCase();

  const hasScheme = s.includes("://");
  let body = hasScheme ? s.slice(s.indexOf("://") + 3) : s;
  if (hasScheme) {
    body = body.split(/[/?#]/)[0];
    const at = body.lastIndexOf("@");
    if (at >= 0) body = body.slice(at + 1);
  }

  const slashIdx = body.indexOf("/");
  const hostPart = slashIdx >= 0 ? body.slice(0, slashIdx) : body;
  const maskPart = slashIdx >= 0 ? body.slice(slashIdx + 1) : null;
  if (maskPart === null || /^\d{1,3}$/.test(maskPart)) {
    let ipCandidate = hostPart;
    if (ipCandidate.startsWith("[") && ipCandidate.includes("]")) {
      const end = ipCandidate.indexOf("]");
      const tail = ipCandidate.slice(end + 1);
      if (!tail || /^:\d{1,5}$/.test(tail)) ipCandidate = ipCandidate.slice(1, end);
    } else if (/^\d{1,3}(\.\d{1,3}){3}:\d{1,5}$/.test(ipCandidate)) {
      ipCandidate = ipCandidate.split(":")[0];
    }
    const v4 = /^\d{1,3}(\.\d{1,3}){3}$/.test(ipCandidate)
      && ipCandidate.split(".").every(n => +n >= 0 && +n <= 255);
    const v6 = ipCandidate.includes(":") && /^[0-9a-fA-F:]+$/.test(ipCandidate);
    if (v4 || v6) {
      const maxBits = v4 ? 32 : 128;
      if (maskPart !== null) {
        const bits = +maskPart;
        if (bits < 0 || bits > maxBits) return null;
        return `${ipCandidate.toLowerCase()}/${bits}`;
      }
      return ipCandidate.toLowerCase();
    }
  }

  let h = body.split(/[/?#]/)[0];
  const at = h.lastIndexOf("@");
  if (at >= 0) h = h.slice(at + 1);
  if (h.startsWith("[")) return null;
  h = h.split(":")[0].toLowerCase();
  const wildcard = h.startsWith("*.") || h.startsWith(".");
  h = h.replace(/^[*.]+/, "").replace(/\.+$/, "");
  if (hasScheme && h.startsWith("www.") && h.slice(4).includes(".")) {
    h = h.slice(4);
  }
  if (!h || /^[\d.]+$/.test(h)) return null;
  if (!/^[\p{L}\p{N}._-]+$/u.test(h)) return null;
  return wildcard ? `*.${h}` : h;
}

function setAppRoute(app) {
  app = app.trim().replace(/^"+|"+$/g, "");
  if (!app) return;
  const server = $("#route-target").value || null;
  const existing = splitDraft.app_routes.find(r => r.app.toLowerCase() === app.toLowerCase());
  if (existing) existing.server = server;
  else splitDraft.app_routes.push({ app, server });
}

function setSiteRoute(site) {
  const server = $("#route-target").value || null;
  splitDraft.site_routes ??= [];
  const existing = splitDraft.site_routes.find(r => r.site.toLowerCase() === site.toLowerCase());
  if (existing) existing.server = server;
  else splitDraft.site_routes.push({ site, server });
}

$("#route-add").onclick = () => {
  const raw = $("#route-app").value.trim();
  if (!raw) return;
  if (!isAndroid() && isWindowsAppEntry(raw)) {
    setAppRoute(raw);
    $("#route-app").value = "";
    splitChanged();
    return;
  }
  const tokens = /^regexp:/i.test(raw) ? [raw] : raw.split(/[\r\n,;\s]+/).filter(Boolean);
  const parsed = tokens.map(normalizeSiteEntry).filter(Boolean);
  if (!parsed.length) {
    toast("Укажите корректный сайт, ссылку или IP-адрес", true);
    return;
  }
  for (const site of parsed) setSiteRoute(site);
  $("#route-app").value = "";
  splitChanged();
};
$("#route-app").onkeydown = (e) => { if (e.key === "Enter") $("#route-add").click(); };
let appRequest = 0;
let pickingRoutes = false;
let procs = [];
function renderProcs() {
  const f = $("#proc-filter").value.toLowerCase();
  const selected = pickingRoutes ? splitDraft.app_routes.filter(r => (r.server || "") === $("#route-target").value).map(r => r.app) : appList();
  const chosen = new Set(selected.map((a) => a.toLowerCase()));
  $("#proc-list").innerHTML = procs
    .filter((p) => !f || p.label.toLowerCase().includes(f) || (p.detail ?? "").toLowerCase().includes(f))
    .map((p) => `<label title="${esc(p.detail ?? p.label)}"><input type="checkbox" value="${esc(p.id)}" ${chosen.has(p.id.toLowerCase()) ? "checked" : ""} /><span class="proc-name">${esc(p.label)}</span><small>${esc(p.detail ?? "")}</small></label>`)
    .join("") || `<div class="empty">Ничего не найдено</div>`;
  $$("#proc-list input").forEach((i) => (i.onchange = () => {
    if (pickingRoutes) {
      if (i.checked) setAppRoute(i.value);
      else splitDraft.app_routes = splitDraft.app_routes.filter(r => r.app.toLowerCase() !== i.value.toLowerCase());
    } else if (i.checked) {
      addApp(i.value);
    } else {
      removeApp(i.value);
    }
    splitChanged();
  }));
}
$("#route-pick").onclick = () => openAppPicker(true);
$("#app-pick").onclick = () => openAppPicker(false);
async function openAppPicker(routes) {
  pickingRoutes = routes;
  $("#proc-title").textContent = APP_TEXT[platform].title;
  const dialog = $("#proc-dialog");
  $("#proc-filter").value = "";
  $("#proc-list").textContent = "Загрузка приложений…";
  procs = [];
  const request = ++appRequest;
  openPicker(dialog);
  try {
    const list = await call("list_apps");
    if (!dialog.open || request !== appRequest) return;
    procs = list;
    saveAppLabels(procs);
    renderProcs();
  } catch {
    if (dialog.open && request === appRequest) dialog.close();
  }
}
$("#proc-filter").oninput = renderProcs;

function splitChanged() {
  editSetting("split", structuredClone(splitDraft));
  renderSplit();
}

// ---------------------------------------------------------------------------
// настройки
// ---------------------------------------------------------------------------

const FIELDS = [
  ["#s-dns-remote", "dns_remote"], ["#s-dns-direct", "dns_direct"], ["#s-ua", "user_agent"], ["#s-log", "log_level"],
  ["#s-core", "core"], ["#s-mixed", "mixed_port", Number], ["#s-lan-port", "lan_port", Number],
];
const CHECKS = [
  ["#s-ipv6", "ipv6"], ["#s-lan", "allow_lan"], ["#s-auto", "auto_connect"], ["#s-autostart", "autostart"],
  ["#s-killswitch", "kill_switch"], ["#s-fallback", "tun_fallback"], ["#s-notify", "notification"],
  ["#s-autoswitch", "auto_switch"], ["#s-block-ads", "block_ads"],
];

const settingsEdits = {};
let saveTimer;
let savingSettings = false;
let saveError = "";
const savedSections = new Set();
let settingsVersion = 0;

function splitAppsMissing(split) {
  if (!split || split.app_mode === "off") return false;
  const list = split.app_mode === "include" ? split.apps_include : split.apps_exclude;
  return !list.length;
}

function effectiveSplit(split) {
  return splitAppsMissing(split) ? { ...split, app_mode: "off" } : split;
}

function validationError(key, value) {
  if (key === "mixed_port" || key === "lan_port") {
    if (key === "mixed_port" && value === 0) return "";
    if (!Number.isInteger(value) || value < 1024 || value > 65535)
      return key === "mixed_port" ? "Допустимый порт — 0 или 1024–65535" : "Допустимый порт — 1024–65535";
  }
  return "";
}

// A mobile WebView can be stopped before the debounce timer or IPC completes.
const pendingKey = "tunnelka.pending-settings.v1";
function pendingChanges() {
  return Object.fromEntries(Object.entries(settingsEdits).filter(([key, value]) => !validationError(key, value)));
}

function rememberChanges() {
  try {
    const pending = pendingChanges();
    // Включение раздачи требует явного выбора в текущей сети.
    if (pending.allow_lan) delete pending.allow_lan;
    if (Object.keys(pending).length) localStorage.setItem(pendingKey, JSON.stringify(pending));
    else localStorage.removeItem(pendingKey);
  } catch { /* In-memory autosave still works if storage is unavailable. */ }
}

function resumeChanges() {
  try {
    const pending = JSON.parse(localStorage.getItem(pendingKey) || "{}");
    for (const [key, value] of Object.entries(pending)) {
      if (key === "allow_lan" && value) continue;
      if (Object.hasOwn(data.settings, key) && !Object.hasOwn(settingsEdits, key) && !validationError(key, value))
        settingsEdits[key] = value;
    }
  } catch { /* Ignore an unreadable draft. */ }
  if (Object.keys(settingsEdits).length) flushSettings();
}

function updateSaveStatus() {
  for (const [id, rules] of [["#settings-status", false], ["#split-status", true]]) {
    const edits = Object.entries(settingsEdits).filter(([key]) => (key === "split") === rules);
    const error = edits.map(([key, value]) => validationError(key, value)).find(Boolean)
      || (rules && splitAppsMissing(splitDraft) ? "Выберите хотя бы одно приложение" : "");
    const el = $(id);
    el.textContent = edits.length ? (saveError || "Сохранение…") : (error || (savedSections.has(rules) ? "Сохранено" : ""));
    if (id === "#settings-status") el.hidden = !el.textContent;
  }
}

function editSetting(key, value, delay = 0) {
  settingsEdits[key] = value;
  rememberChanges();
  saveError = "";
  updateSaveStatus();
  clearTimeout(saveTimer);
  saveTimer = setTimeout(flushSettings, delay);
}

async function flushSettings() {
  clearTimeout(saveTimer);
  saveTimer = undefined;
  if (savingSettings || !data) return;
  const changes = pendingChanges();
  if (!Object.keys(changes).length) return;
  const next = { ...data.settings, ...changes };
  if ("split" in changes) next.split = effectiveSplit(changes.split);
  for (const [key, value] of Object.entries(changes)) {
    if (typeof value === "string") next[key] = value.trim();
  }
  savingSettings = true;
  let succeeded = false;
  try {
    if (Object.keys(changes).some(k => JSON.stringify(next[k]) !== JSON.stringify(data.settings[k]))) {
      status = await invoke("save_settings", { settings: next });
      data.settings = next;
      settingsVersion++;
    }
    for (const [key, value] of Object.entries(changes)) {
      savedSections.add(key === "split");
      if (settingsEdits[key] === value) delete settingsEdits[key];
    }
    saveError = "";
    succeeded = true;
  } catch (err) {
    saveError = "Ошибка сохранения";
    if (changes.allow_lan && settingsEdits.allow_lan) delete settingsEdits.allow_lan;
    toast(String(err), true);
    // The backend can persist settings before reporting a restart failure.
    try { await reload(); } catch { /* Keep the draft for a retry. */ }
  } finally {
    savingSettings = false;
    rememberChanges();
    updateSaveStatus();
    if (view === "home") renderHome();
    if (view === "settings") renderProtection();
    const revised = Object.entries(settingsEdits).some(([k,v]) =>
      !validationError(k,v) && (succeeded || !(k in changes) || changes[k] !== v));
    if (revised && saveTimer === undefined) flushSettings();
  }
}
document.addEventListener("visibilitychange", () => { if (document.hidden) flushSettings(); });
window.addEventListener("pagehide", flushSettings);

for (const [sel, key, convert] of FIELDS) {
  $(sel).addEventListener("blur", flushSettings);
  $(sel).addEventListener("input", e => {
    const raw = e.target.value;
    const value = convert && raw !== "" ? convert(raw) : raw;
    e.target.setCustomValidity(validationError(key, value));
    editSetting(key, value, e.target.tagName === "SELECT" ? 0 : 800);
  });
}
for (const [sel, key] of CHECKS) {
  $(sel).addEventListener("change", e => editSetting(key, e.target.checked));
}

const ORDER = {
  type: ["Такой же тип подключения", "например, VLESS XHTTP → VLESS XHTTP в другой стране"],
  country: ["Та же страна", "например, Нидерланды → другой сервер в Нидерландах"],
  subscription: ["Та же подписка", "серверы того же провайдера"],
};
let orderDraft = [];  // [[ключ, включён]]

function orderSummary(list) {
  const on = list.filter(([, v]) => v).map(([k]) => ORDER[k][0].toLowerCase());
  return [...on, "остальные серверы"].join(" → ").replace(/^./, (c) => c.toUpperCase());
}

function renderOrder() {
  $("#order-list").innerHTML = orderDraft.map(([k, on], i) => `
    <div class="order-item ${on ? "" : "off"}">
      <span class="n">${on ? orderDraft.slice(0, i + 1).filter(([, v]) => v).length : ""}</span>
      <input type="checkbox" data-i="${i}" ${on ? "checked" : ""} aria-label="Использовать шаг" />
      <span>${esc(ORDER[k][0])}<small>${esc(ORDER[k][1])}</small></span>
      <button type="button" class="icon-btn ghost" data-up="${i}" ${i === 0 ? "disabled" : ""} aria-label="Выше"><i class="symbol">arrow_upward</i></button>
      <button type="button" class="icon-btn ghost" data-down="${i}" ${i === orderDraft.length - 1 ? "disabled" : ""} aria-label="Ниже"><i class="symbol">arrow_downward</i></button>
    </div>`).join("");
  $$("#order-list input").forEach((c) => (c.onchange = () => { orderDraft[+c.dataset.i][1] = c.checked; orderChanged(); }));
  const move = (i, d) => { const [x] = orderDraft.splice(i, 1); orderDraft.splice(i + d, 0, x); orderChanged(); };
  $$("[data-up]").forEach((b) => (b.onclick = () => move(+b.dataset.up, -1)));
  $$("[data-down]").forEach((b) => (b.onclick = () => move(+b.dataset.down, 1)));
}

function orderFromSettings() {
  const on = (settingsEdits.switch_order ?? data.settings.switch_order ?? []).filter((k) => ORDER[k]);
  return [...on.map((k) => [k, true]), ...Object.keys(ORDER).filter((k) => !on.includes(k)).map((k) => [k, false])];
}

$("#order-open").onclick = () => {
  orderDraft = orderFromSettings();
  renderOrder();
  $("#order-dialog").showModal();
};
function orderChanged() {
  editSetting("switch_order", orderDraft.filter(([, v]) => v).map(([k]) => k), 350);
  $("#order-summary").textContent = orderSummary(orderFromSettings());
  renderOrder();
}
$("#order-dialog").onclose = flushSettings;
$("#s-autoswitch").onchange = (e) => ($("#order-open").disabled = !e.target.checked);
function syncAdGuardDnsField(on) {
  const input = $("#s-dns-remote");
  input.disabled = !!on;
  input.title = on ? "Используется AdGuard DNS (выключите блокировку рекламы, чтобы задать свой DNS)" : "";
}
$("#s-block-ads").addEventListener("change", (e) => syncAdGuardDnsField(e.target.checked));

function renderSettings() {
  renderProtection();
  const s = { ...data.settings, ...settingsEdits };
  updateSaveStatus();
  $("#order-summary").textContent = orderSummary(orderFromSettings());
  $("#order-open").disabled = !s.auto_switch;
  for (const [sel, key] of FIELDS) if ($(sel).value !== String(s[key])) $(sel).value = s[key];
  for (const [sel, key] of CHECKS) $(sel).checked = s[key];
  syncAdGuardDnsField(s.block_ads);
  $("#lan-info").hidden = !s.allow_lan;
  if (s.allow_lan) showLanAddresses(s.lan_port);
  if (isAndroid() && !renderSettings.battery) { renderSettings.battery = true; renderBattery(); }
}
$("#s-lan").onchange = (e) => {
  if (!e.target.checked && validationError("lan_port", settingsEdits.lan_port)) {
    delete settingsEdits.lan_port;
    $("#s-lan-port").value = data.settings.lan_port;
    $("#s-lan-port").setCustomValidity("");
    updateSaveStatus();
  }
  $("#lan-info").hidden = !e.target.checked;
  if (e.target.checked) showLanAddresses(+$("#s-lan-port").value || data.settings.lan_port);
};
$("#s-lan-port").oninput = (e) => showLanAddresses(+e.target.value || data.settings.lan_port);

// Точку доступа могут включить, пока открыты настройки, — адрес обновляется сам.
setInterval(() => {
  if (isAndroid() && view === "settings" && $("#s-lan").checked) showLanAddresses(+$("#s-lan-port").value || data.settings.lan_port);
}, 5000);

// Адреса телефона в сети точки доступа: их указывают на подключённом устройстве.
async function showLanAddresses(port) {
  let list = [];
  try { list = await invoke("lan_addresses"); } catch { /* */ }
  const kind = (n) => /^(swlan|ap|softap|wlan[1-9])/.test(n) ? "точка доступа" : /^(rndis|ncm|usb)/.test(n) ? "USB-модем" : /^bt/.test(n) ? "Bluetooth" : /^wlan0$/.test(n) ? "Wi-Fi" : n;
  $("#lan-addr").innerHTML = list.length
    ? list.map((a) => `<div><span>Сервер <code>${esc(a.ip)}</code> · порт <code>${port}</code></span><small>${esc(kind(a.name))}</small></div>`).join("")
    : `<div><span class="muted">Включите точку доступа — здесь появится адрес. Порт: <code>${port}</code></span></div>`;
}

// ---- обновление приложения: только по кнопке ----
let updateInfo = null;
$("#update-check").onclick = async () => {
  const b = $("#update-check");
  if (b.classList.contains("busy")) return;
  b.classList.add("busy");
  try {
    updateInfo = await invoke("check_update");
  } catch (e) {
    return toast(`Не удалось проверить обновления: ${e}`, true);
  } finally {
    b.classList.remove("busy");
  }
  if (!updateInfo.available) return toast(`У вас последняя версия — ${updateInfo.current}`);
  const mb = updateInfo.size ? ` · ${(updateInfo.size / 1048576).toFixed(0)} МБ` : "";
  $("#update-title").textContent = `Доступна версия ${updateInfo.latest}`;
  $("#update-sub").textContent = `Сейчас установлена ${updateInfo.current}${mb}. ` + (isAndroid()
    ? "После скачивания откроется окно установки Android."
    : "После скачивания приложение закроется, установится новая версия и запустится снова. VPN на это время отключится.");
  $("#update-notes").textContent = updateInfo.notes.trim();
  $("#update-progress").hidden = true;
  $("#update-go").disabled = false;
  $("#update-later").disabled = false;
  $("#update-dialog").showModal();
};

$("#update-go").onclick = async () => {
  if (!updateInfo) return;
  const go = $("#update-go");
  go.disabled = true;
  $("#update-later").disabled = true;
  const bar = $("#update-progress");
  bar.hidden = false;
  const paint = (got, total) => {
    const pct = total ? Math.round((got / total) * 100) : 0;
    bar.querySelector("i").style.width = `${pct}%`;
    bar.querySelector("span").textContent = total ? `Скачивание… ${pct}%` : "Скачивание…";
  };
  paint(0, 0);
  const timer = setInterval(async () => {
    try { const [got, total] = await invoke("update_progress"); paint(got, total); } catch { /* */ }
  }, 300);
  try {
    await invoke("install_update", { url: updateInfo.url });
    bar.querySelector("i").style.width = "100%";
    bar.querySelector("span").textContent = isAndroid() ? "Подтвердите установку в окне Android" : "Устанавливаю…";
    if (isAndroid()) setTimeout(() => $("#update-dialog").close(), 1500);
  } catch (e) {
    bar.hidden = true;
    toast(String(e), true);
    go.disabled = false;
  } finally {
    clearInterval(timer);
    $("#update-later").disabled = false;
  }
};

$("#open-vpn-settings").onclick = () => call("open_vpn_settings");
$("#open-notify-settings").onclick = () => call("open_notification_settings");
$("#battery-btn").onclick = async () => { await call("open_battery_settings"); setTimeout(renderBattery, 1500); };

let batteryTick = 0;
async function renderBattery() {
  try {
    const free = await invoke("battery_status");
    $("#battery-btn").hidden = free;
    $("#battery-hint").textContent = free
      ? "Работа в фоне не ограничена: система не будет выключать VPN для экономии батареи."
      : "Система может останавливать приложения в фоне для экономии батареи. Чтобы VPN не выключался, разрешите Tunnelka работать без ограничений. На Samsung также уберите Tunnelka из «Спящих приложений».";
  } catch { /* не Android */ }
}

// ---------------------------------------------------------------------------
// журнал
// ---------------------------------------------------------------------------

// «Только приложение» — сообщения самой Tunnelka без сотен строк ядер.
let logFilter = "all";
const ownLine = (x) => /^\[(app|ks|vpn)\]/.test(x);
async function logLines() {
  const l = await invoke("logs");
  return logFilter === "app" ? l.filter(ownLine) : l;
}
async function loadLogs() {
  const box = $("#log-box");
  const atBottom = box.scrollTop + box.clientHeight >= box.scrollHeight - 30;
  const l = await logLines();
  box.textContent = l.join("\n") || (logFilter === "app" ? "Сообщений приложения пока нет." : "Журнал пуст. Здесь появятся сообщения ядра после подключения.");
  if (atBottom) box.scrollTop = box.scrollHeight;
}
$$("#log-filter button").forEach((b) => (b.onclick = () => {
  logFilter = b.dataset.f;
  $$("#log-filter button").forEach((x) => x.classList.toggle("active", x === b));
  loadLogs();
}));
$("#logs-copy").onclick = async () => {
  const text = (await logLines()).join("\n");
  if (!text) return toast("Журнал пуст");
  try { await navigator.clipboard.writeText(text); }
  catch {
    const t = document.createElement("textarea");
    t.value = text; document.body.append(t); t.select(); document.execCommand("copy"); t.remove();
  }
  toast("Журнал скопирован");
};
$$("[data-link]").forEach((b) => (b.onclick = () => openUrl(b.dataset.link)));
$("#logs-clear").onclick = async () => { await invoke("clear_logs"); loadLogs(); };

// ---------------------------------------------------------------------------

function render() {
  if (!data) return;
  if (view === "home") { renderHome(); renderHomeServers(); }
  if (view === "servers") renderServers();
  if (view === "split") renderSplit();
  if (view === "settings") renderSettings();
  renderSideOnly();
}

// На телефоне быстрые переключатели выезжают из телеметрии в отдельную карточку.
const narrowMQ = window.matchMedia("(max-width: 700px)");
function placeQuickControls() {
  (narrowMQ.matches ? $("#quick-slot") : $("#telemetry")).append($("#quick-controls"));
}
narrowMQ.addEventListener?.("change", placeQuickControls);
placeQuickControls();

(async () => {
  try {
    status = await invoke("status");
    platform = status.platform;
    document.body.classList.add(`p-${platform}`);
    window.__TAURI__?.app?.getVersion?.().then((v) => $$(".app-version").forEach((el) => (el.textContent = `v${v}`))).catch(() => {});
    await reload();
    resumeChanges();
    ensureAppLabels(true);
  } catch (e) {
    toast(String(e), true);
  }
  setInterval(poll, 1000);
})();
