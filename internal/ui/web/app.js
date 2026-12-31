"use strict";
// The settings page (index.html). common.js, loaded first, has the shared
// helpers: $, T, LOC, api, el, icon, parseTime and the journal KINDS.

const state = {
  paused: false, st: "", current: "", engines: [], known: [], running: [],
  networks: [], log: [], unopened: [], unopenedHosts: "", cfg: null, cfgSaved: "", lastOk: null,
  scope: "current", source: "", query: "", sort: { key: "added", dir: -1 },
  gquery: "", gkind: "", update: null, newest: [],
};

// emptyState: the icon, title and line a card shows when it has nothing.
function emptyState(sym, title, text, err) {
  const d = el("div", null, "empty");
  const i = el("div", null, "eic" + (err ? " err" : ""));
  i.append(icon(sym));
  d.append(i, el("b", title));
  if (text) d.append(el("p", text, err ? "mono small" : ""));
  return d;
}

let msgTimer = 0;
function msg(text, isErr, sticky) {
  const m = $("msg");
  clearTimeout(msgTimer);
  $("msgtext").textContent = text || "";
  $("msgglyph").setAttribute("href", isErr ? "#k-failed" : "#k-check");
  m.className = "toast" + (isErr ? " err" : "");
  m.hidden = !text;
  if (text && !isErr && !sticky) msgTimer = setTimeout(() => { m.hidden = true; }, 7000);
}
$("msgclose").onclick = () => msg("");

/* ---------- tabs ---------- */

const TABS = ["overview", "list", "settings", "maint", "log", "coffee"];
function showTab(name) {
  if (!TABS.includes(name)) name = "overview";
  for (const v of document.querySelectorAll(".view")) v.hidden = v.dataset.view !== name;
  for (const a of document.querySelectorAll("#tabs a")) {
    const on = a.dataset.tab === name;
    a.classList.toggle("on", on);
    if (on) a.setAttribute("aria-current", "page"); else a.removeAttribute("aria-current");
  }
}
// Links into a tab live in the hash (#list, #settings…), so reload and back keep it.
window.addEventListener("hashchange", () => { showTab(location.hash.slice(1)); window.scrollTo(0, 0); });
document.addEventListener("click", (ev) => {
  const a = ev.target.closest("a[data-focus]");
  if (a) setTimeout(() => $(a.dataset.focus).focus(), 0);
});
showTab(location.hash.slice(1));
setupCoins();

/* ---------- names ---------- */

const STATE_LABEL = {
  active: T("Aktif", "Active"), standby: T("Beklemede", "Standby"), paused: T("Duraklatıldı", "Paused"),
  offline: T("Çevrimdışı", "Offline"), error: T("Hata", "Error"), starting: T("Başlıyor", "Starting"),
};
// What each state means for the traffic, under the hero's title.
const STATE_LEAD = {
  active: T("Engelli siteler motorla açılıyor; diğer trafik doğrudan gidiyor.", "Blocked sites go through an engine; everything else goes direct."),
  standby: T("Yakalama kurulu değil; trafik doğrudan gidiyor. Uygun olunca servis kendisi devreye girer.", "The capture is not set up; traffic goes direct. The service takes over once it can."),
  paused: T("Tüm trafik serbest; engelli siteler açılmaz. Servis açık kalır.", "All traffic is let go; blocked sites do not open. The service stays on."),
  offline: T("Ağ bağlantısı yok.", "There is no network connection."),
  error: T("Servis yakalamayı kuramadı; yeniden deneyecek.", "The service could not set up the capture; it will try again."),
  starting: T("Servis yakalamayı kuruyor; bu sırada trafiğe dokunulmuyor.", "The service is setting up the capture; traffic is untouched meanwhile."),
};
const STATE_CLS = { active: "st-active", standby: "st-standby", paused: "st-paused", offline: "st-offline", error: "st-error", starting: "st-starting" };
// The header's badge glyph per state, from the sprite in the page (the macOS app's symbols).
const STATE_GLYPH = { "st-active": "st-active", "st-standby": "st-half", "st-starting": "st-half", "st-paused": "st-paused", "st-offline": "st-offline", "st-error": "st-error", "st-unreach": "st-unreachable", "st-unknown": "st-half" };
const kindLabel = (k) => kindOf(k)[2];
const SOURCE_LABEL = { auto: T("otomatik", "automatic"), manual: T("elle", "manual") };

/* ---------- time ---------- */

function fmtTime(s) {
  const d = parseTime(s);
  return d ? d.toLocaleString(LOC) : "";
}
function fmtShort(s) {
  const d = parseTime(s);
  if (!d) return "";
  const today = new Date();
  const sameDay = d.toDateString() === today.toDateString();
  return sameDay
    ? d.toLocaleTimeString(LOC)
    : d.toLocaleDateString(LOC, { day: "2-digit", month: "2-digit" }) + " " + d.toLocaleTimeString(LOC, { hour: "2-digit", minute: "2-digit" });
}
const rtf = new Intl.RelativeTimeFormat(LOC, { numeric: "always", style: "short" });
// ago: "3 sa. önce", as the popover's list says it.
function ago(s) {
  const d = parseTime(s);
  if (!d) return "";
  const sec = (d.getTime() - Date.now()) / 1000, a = Math.abs(sec);
  if (a < 60) return T("az önce", "just now");
  if (a < 3600) return rtf.format(Math.round(sec / 60), "minute");
  if (a < 86400) return rtf.format(Math.round(sec / 3600), "hour");
  return rtf.format(Math.round(sec / 86400), "day");
}
// dayLabel heads a day of the log: today, yesterday, or the date.
function dayLabel(d) {
  const y = new Date(); y.setDate(y.getDate() - 1);
  const date = d.toLocaleDateString(LOC, { day: "numeric", month: "long" });
  if (d.toDateString() === new Date().toDateString()) return T("Bugün", "Today");
  if (d.toDateString() === y.toDateString()) return T("Dün", "Yesterday") + " · " + date;
  return date;
}
const nf = new Intl.NumberFormat(LOC);
const num = (v) => (v === undefined || v === null ? "-" : nf.format(v));
const put = (id, v) => { $(id).textContent = v === undefined || v === null || v === "" ? "-" : String(v); };
function count(id, n) { $(id).textContent = n ? nf.format(n) : ""; $(id).hidden = !n; }

/* ---------- status ---------- */

// setBadge paints the header, the hero and the tab title with one state.
function setBadge(cls, title, lead, detail) {
  document.body.className = "page " + cls;
  const glyph = "#" + (STATE_GLYPH[cls] || "st-half");
  $("badgeglyph").setAttribute("href", glyph);
  $("herobadge").setAttribute("href", glyph);
  setText("badgetext", title);
  $("herotitle").textContent = title;
  $("herolead").textContent = lead || "";
  $("herodet").textContent = detail || "";
  $("herodet").hidden = !detail;
  document.title = "DPIShield · " + title;
}

function setCTA(which) {
  $("herocta").hidden = !which;
  $("heroresume").hidden = which !== "resume";
  $("heroretry").hidden = which !== "retry";
  $("herotiles").hidden = which === "resume";
}

// The five-minute trial, from the page as from the apps: stop it, or
// install now. Installing goes through the window's own setup (the Windows
// tray serves this page and has it); elsewhere the line says where.
let trayActs = null;
api("GET", "/api/tray").then(showHost).catch(() => { trayActs = []; });
function renderTrialStrip(left) {
  const strip = $("trialstrip");
  strip.hidden = !left;
  if (!left) return;
  const canInstall = !!trayActs && trayActs.includes("trial-install");
  const clock = Math.floor(left / 60) + ":" + String(left % 60).padStart(2, "0");
  $("trialstriptext").textContent = T("5 dakikalık deneme: " + clock + " kaldı. Süre dolunca DPIShield kapanır ve ağ ayarlarınız eski hâline döner.",
    "Five-minute trial: " + clock + " left. When the time is up DPIShield stops and your network settings go back to what they were.") +
    (canInstall ? "" : T(" Kurmak için menü çubuğundaki DPIShield'de Şimdi kur'a basın.", " To install, press Install Now in DPIShield in the menu bar."));
  $("trialstripinstall").hidden = !canInstall;
}
$("trialstripstop").onclick = async () => {
  if (!confirm(T("Deneme durdurulsun mu? Ağ ayarlarınız eski hâline döner.", "Stop the trial? Your network settings go back to what they were."))) return;
  try { await api("POST", "/api/maint/shutdown"); msg(T("Deneme durduruldu.", "The trial was stopped.")); }
  catch (e) { msg(e.message, true); }
  refresh();
};
$("trialstripinstall").onclick = async (ev) => {
  const b = ev.currentTarget;
  b.disabled = true;
  msg(T("Deneme durduruluyor, ardından kuruluyor… (yönetici izni penceresini onaylayın)", "Stopping the trial, then installing… (approve the permission prompt)"), false, true);
  try { await api("POST", "/api/tray/trial-install"); msg(T("Kuruldu.", "Installed.")); }
  catch (e) { msg(e.message, true); }
  b.disabled = false;
  refresh();
};

async function loadStatus() {
  try {
    const s = await api("GET", "/api/status");
    state.paused = s.state === "paused";
    state.st = s.state;
    state.lastOk = new Date();
    setBadge(STATE_CLS[s.state] || "st-unknown", STATE_LABEL[s.state] || s.state, STATE_LEAD[s.state], s.detail);
    $("toggletext").textContent = state.paused ? T("Sürdür", "Resume") : T("Duraklat", "Pause");
    $("toggleglyph").setAttribute("href", state.paused ? "#i-play" : "#i-pause");
    const t = $("toggle");
    t.className = "pill" + (state.paused ? " resume" : "");
    t.title = state.paused ? T("Sürdür", "Resume") : T("Duraklat: tüm trafik serbest bırakılır (servis açık kalır)", "Pause: all traffic is let go (the service stays on)");
    // Not while a press is still followed (settle): the second click of a
    // double click found it on again and paused, then resumed.
    t.disabled = !!state.toggling;
    setCTA(state.paused ? "resume" : "");
    $("hero").classList.remove("unreach");
    showUp(true);

    const n = s.network || {}, o = s.observer || {};
    put("s-version", s.version); put("s-pid", s.pid); put("s-uptime", s.uptime);
    $("s-sbpid").textContent = s.singbox_pid ? "· sing-box " + s.singbox_pid : "";
    $("f-version").textContent = s.version || "";
    $("m-svc").textContent = [s.version, s.pid ? "pid " + s.pid : "", s.uptime].filter(Boolean).join(" · ");
    renderUpdate(s.update);
    renderWarp(s.warp);
    renderTrialStrip(s.trial_left || 0);
    put("s-netlabel", n.Label || n.Key);
    put("s-iface", n.Iface); put("s-gw", n.Gateway); put("s-key", n.Key);
    const on = $("s-online");
    on.textContent = n.Online ? T("çevrimiçi", "online") : T("çevrimdışı", "offline");
    on.className = "tag " + (n.Online ? "on" : "off");
    on.hidden = false;
    put("s-entries", num(s.entries)); put("s-open", num(s.open));
    count("n-list", s.entries);

    const ch = $("s-engines");
    ch.replaceChildren();
    const eng = s.engines || [];
    if (!eng.length) ch.append(el("li", "-"));
    eng.forEach((e, i) => { const li = el("li"); li.append(el("span", e, "chip" + (i ? "" : " first"))); ch.append(li); });
    renderAddEngines(eng);

    // Flows no path could open are not counted (observer.Stats): no box for them.
    // Through an engine: the one a site is listed for (Listed), or another.
    const via = (o.Fallback || 0) + (o.Listed || 0);
    put("o-conns", num(o.Conns)); put("o-direct", num(o.Direct)); put("o-fallback", num(via));
    put("o-pass", num(o.Passthrough));
    const tot = (o.Direct || 0) + via + (o.Passthrough || 0);
    const bar = $("o-bar").children;
    $("o-bar").classList.toggle("none", !tot);
    [o.Direct, via, o.Passthrough].forEach((v, i) => { bar[i].style.width = tot ? (100 * (v || 0) / tot).toFixed(2) + "%" : "0"; });

    state.current = n.Key || "";
    $("updated").textContent = T("Canlı · ", "Live · ") + state.lastOk.toLocaleTimeString(LOC);
    $("updated").classList.remove("stale");
  } catch (e) {
    state.st = "";
    if (e.kind === "down") {
      renderTrialStrip(0); // a trial that was running is over
      renderUpdate(null); // nothing there to install it
      showUp(false);
    }
    const [title, lead] = unreachText(e);
    setBadge("st-unreach", title, lead, e.kind === "gone" ? "" : e.message);
    $("toggle").disabled = true;
    setCTA(e.kind === "gone" ? "" : "retry");
    if (!$("s-engines").children.length) $("s-engines").append(el("li", "-"));
    $("hero").classList.add("unreach");
    $("updated").textContent = state.lastOk ? T("Son yanıt ", "Last answer ") + state.lastOk.toLocaleTimeString(LOC) : "";
    $("updated").classList.add("stale");
  }
}
$("heroretry").onclick = () => refresh();

/* ---------- learned list ---------- */

async function loadList() {
  try {
    // The answer held is named (rev): unchanged, the service sends no list.
    // The name is only ever written together with its list: two requests
    // can pass each other, and a "same" must not put its name on another
    // answer's list (it would stand until the list next changed).
    const r = await api("GET", "/api/list" + (state.listRev ? "?rev=" + encodeURIComponent(state.listRev) : "")) || {};
    if (!r.same) [state.networks, state.listRev] = [r.networks || [], r.rev || ""];
    state.listErr = "";
  } catch (e) {
    state.networks = [];
    state.listRev = "";
    state.listErr = e.message;
  }
  // The same answer is not drawn again: every look rebuilt the table, which
  // took the keyboard focus off a row's Remove button and, with a few
  // thousand entries, close to half a second each time.
  // The day is part of it: times read "today" until midnight.
  const raw = JSON.stringify([state.listRev || state.networks, state.listErr, new Date().toDateString()]);
  if (raw !== state.listRaw) {
    state.listRaw = raw;
    renderList();
    const cur = state.networks.find((n) => n.current);
    state.newest = ((cur && cur.entries) || []).slice().sort((a, b) => sortVal({ e: b }, "added") - sortVal({ e: a }, "added"));
  }
  renderListPreview();
  await loadUnopened();
}

function flatRows() {
  const rows = [];
  for (const n of state.networks) {
    if (state.scope === "current" && !n.current) continue;
    for (const e of n.entries || []) {
      rows.push({ e, net: n.label || n.key, key: n.key, cur: !!n.current });
    }
  }
  return rows;
}

function sortVal(r, key) {
  switch (key) {
    case "domain": return r.e.domain.toLowerCase();
    case "net": return r.net.toLowerCase();
    case "engine": return r.e.engine || "";
    case "source": return r.e.source || "";
    case "status": { const d = parseTime(r.e.checked); return d ? d.getTime() : 0; }
    case "added": { const d = parseTime(r.e.added); return d ? d.getTime() : 0; }
  }
  return 0;
}

function sourceTag(src) {
  const tag = el("span", null, "tag src-" + String(src).replace(/[^a-z]/g, ""));
  if (src === "manual" || src === "auto") tag.append(icon(src === "manual" ? "i-person" : "i-seal"));
  tag.append(el("span", SOURCE_LABEL[src] || src || "-"));
  return tag;
}

function emptyRow(body, node) {
  const tr = body.insertRow();
  tr.className = "none";
  const td = tr.insertCell();
  td.colSpan = 7;
  td.append(node);
}

function renderList() {
  const body = $("lbody");
  $("ltable").classList.toggle("one-net", state.scope === "current");
  const all = flatRows();
  const q = state.query.trim().toLowerCase();
  const rows = all.filter((r) => {
    if (state.source && r.e.source !== state.source) return false;
    if (!q) return true;
    return (r.e.domain + " " + (r.e.host || "") + " " + (r.e.engine || "") + " " + r.net + " " + (SOURCE_LABEL[r.e.source] || r.e.source || "")).toLowerCase().includes(q);
  });
  const { key, dir } = state.sort;
  rows.sort((a, b) => {
    const x = sortVal(a, key), y = sortVal(b, key);
    const c = x < y ? -1 : x > y ? 1 : 0;
    return c ? c * dir : a.e.domain.localeCompare(b.e.domain);
  });

  for (const th of document.querySelectorAll("#ltable th[data-k]")) th.removeAttribute("aria-sort");
  const active = document.querySelector('#ltable button[data-sort="' + key + '"]');
  if (active) active.parentElement.setAttribute("aria-sort", dir > 0 ? "ascending" : "descending");

  const cur = state.networks.find((n) => n.current);
  const where = state.scope === "current" ? (cur ? " · " + (cur.label || cur.key) : "") : T(" · tüm ağlar", " · all networks");
  $("l-count").textContent = state.listErr ? "" : (rows.length === all.length ? all.length : rows.length + " / " + all.length) + T(" kayıt", " entries") + where;
  body.replaceChildren();
  if (!rows.length) {
    emptyRow(body, state.listErr ? emptyState("i-warn", T("Liste okunamadı", "The list could not be read"), state.listErr, true)
      : all.length ? emptyState("i-search", T("Aramayla eşleşen kayıt yok", "No entry matches the search"))
        : emptyState("i-seal", state.networks.length || state.scope === "current" ? T("Bu ağda henüz kayıt yok", "No entries on this network yet") : T("Henüz kayıtlı ağ yok", "No network recorded yet"),
          T("DPIShield engellenen bir siteye rastlayınca onu buraya kendisi ekler. Yukarıdan elle de ekleyebilirsiniz.", "DPIShield adds a blocked site here on its own when it meets one. You can also add one above.")));
    return;
  }
  for (const r of rows) {
    const e = r.e, tr = body.insertRow();
    const d = tr.insertCell();
    d.className = "dom";
    const shut = veiled(e.domain);
    d.textContent = shut ? DOTS : e.domain;
    peek(d, e.domain);
    if (!shut && e.host && e.host !== e.domain) d.title = T("görülen: ", "seen: ") + e.host;
    const nc = tr.insertCell();
    nc.className = "net";
    nc.textContent = r.net;
    if (r.cur) nc.append(el("span", T("geçerli", "current"), "tag cur"));
    tr.insertCell().append(el("span", e.engine || T("varsayılan", "default"), "chip" + (e.engine ? "" : " def")));
    const sc = tr.insertCell();
    sc.className = "src";
    sc.append(sourceTag(e.source));
    const st = tr.insertCell();
    st.className = "time wide";
    st.textContent = e.source === "manual" ? T("elle (kontrol edilmez)", "manual (not checked)") : (fmtShort(e.checked) || "-");
    if (e.checked) st.title = fmtTime(e.checked);
    const ad = tr.insertCell();
    ad.className = "time wide";
    ad.textContent = fmtShort(e.added);
    ad.title = fmtTime(e.added);
    const act = tr.insertCell();
    act.className = "act";
    if (r.cur) {
      const b = el("button", T("Kaldır", "Remove"), "btn sm ghost");
      b.type = "button";
      b.setAttribute("aria-label", T("Kaldır: ", "Remove: ") + d.textContent);
      b.onclick = () => removeDomain(e.domain, r.key);
      act.append(b);
    }
  }
}

// The overview's list card: this network's newest entries, as popover rows.
function renderListPreview() {
  const ul = $("p-list");
  ul.replaceChildren();
  const ents = state.newest;
  $("p-listcount").textContent = state.listErr ? "" : T("bu ağ · ", "this network · ") + ents.length + T(" kayıt", " entries");
  if (!ents.length) {
    const li = el("li", null, "empty-li");
    li.append(state.listErr ? emptyState("i-warn", T("Liste okunamadı", "The list could not be read"), state.listErr, true)
      : emptyState("i-seal", T("Bu ağda henüz kayıt yok", "No entries on this network yet"), T("DPIShield engellenen bir siteye rastlayınca onu buraya kendisi ekler.", "DPIShield adds a blocked site here on its own when it meets one.")));
    ul.append(li);
    return;
  }
  for (const e of ents.slice(0, 6)) {
    const li = el("li");
    const ic = el("span", null, "ic " + (e.source === "manual" ? "kc-blue" : "kc-green"));
    ic.append(icon(e.source === "manual" ? "i-person" : "i-seal"));
    const txt = el("div", null, "txt");
    const when = ago(e.added);
    txt.append(el("div", veiled(e.domain) ? DOTS : e.domain, "t1"), el("div", (SOURCE_LABEL[e.source] || e.source || "-").replace(/^./, (c) => c.toLocaleUpperCase(LOC)) + (when ? " · " + when : ""), "t2"));
    txt.lastChild.title = fmtTime(e.added);
    peek(txt.firstChild, e.domain);
    li.append(ic, txt, el("span", e.engine || T("varsayılan", "default"), "end chip" + (e.engine ? "" : " def")));
    ul.append(li);
  }
}

for (const th of document.querySelectorAll("#ltable thead th")) {
  const b = th.querySelector("button[data-sort]");
  if (!b) continue;
  th.dataset.k = b.dataset.sort;
  b.onclick = () => {
    const k = b.dataset.sort;
    state.sort = state.sort.key === k ? { key: k, dir: -state.sort.dir } : { key: k, dir: k === "added" ? -1 : 1 };
    renderList();
  };
}
$("lsearch").oninput = (ev) => { state.query = ev.target.value; renderList(); };
$("lsource").onchange = (ev) => { state.source = ev.target.value; renderList(); };
for (const b of document.querySelectorAll("#lscope button")) {
  b.onclick = () => {
    state.scope = b.dataset.scope;
    for (const o of document.querySelectorAll("#lscope button")) {
      o.classList.toggle("on", o === b);
      o.setAttribute("aria-pressed", String(o === b));
    }
    renderList();
  };
}

async function removeDomain(d, key) {
  if (!confirm(T(d + " listeden çıkarılsın mı?", "Remove " + d + " from the list?"))) return;
  try {
    // The service removes from the network it is on now. The question stood
    // open with the page stopped: on another network by now, the same name
    // there (a manual entry, perhaps) would be the one removed.
    const now = ((await api("GET", "/api/list")).networks || []).find((n) => n.current);
    if (!now || now.key !== key) {
      msg(T("Ağ değişti; " + d + " çıkarılmadı. Listeye yeniden bakın.", "The network changed; " + d + " was not removed. Look at the list again."), true);
    } else {
      await api("POST", "/api/remove", { domain: d });
      msg(T("Çıkarıldı: ", "Removed: ") + d);
    }
  } catch (e) { msg(e.message, true); }
  refresh();
}

$("addform").onsubmit = async (ev) => {
  ev.preventDefault();
  const d = asciiName($("adddomain").value.trim());
  try {
    const r = await api("POST", "/api/add", { domain: d, engine: $("addengine").value });
    msg((r.added ? T("Eklendi: ", "Added: ") : T("Zaten listede: ", "Already listed: ")) + r.domain);
    $("adddomain").value = "";
  } catch (e) { msg(e.message, true); }
  refresh();
};

/* ---------- site check ---------- */

// What a verdict means to someone whose site does not open.
const VERDICT = {
  clean: { cls: "ok", label: T("Engel yok", "Not blocked"), what: T("Bu ağda doğrudan açılıyor; DPIShield'in yapacağı bir şey yok. Açılmıyorsa sorun sitede ya da tarayıcıda.", "It opens directly on this network; there is nothing for DPIShield to do. If it does not open for you, the problem is with the site or the browser.") },
  blocked: { cls: "ok", label: T("Engelli, açılıyor", "Blocked, and opened"), what: T("Bu ağda engelli; DPIShield açabiliyor.", "It is blocked on this network; DPIShield can open it.") },
  unfixed: { cls: "bad", label: T("Engelli, açılamıyor", "Blocked, not opened"), what: T("Bu ağda engelli ve hiçbir motor açamadı. Başka bir ağı deneyin.", "It is blocked on this network and no engine could open it. Try another network.") },
  unreachable: { cls: "warn", label: T("Ulaşılamıyor", "Unreachable"), what: T("Sunucu yanıt vermiyor. Bu bir engele benzemiyor: site kapalı olabilir ya da bağlantınızda sorun olabilir.", "The server does not answer. This does not look like a block: the site may be down, or your connection may have a problem.") },
  unknown: { cls: "warn", label: T("Belirsiz", "Unclear"), what: T("Karar verilemedi (bağlantı kararsız olabilir). Biraz sonra yeniden deneyin.", "No verdict (the connection may be unsteady). Try again in a moment.") },
  suspect: { cls: "warn", label: T("Büyük olasılıkla engelli", "Most likely blocked"), what: T("Doğrudan yanıt gelmiyor, ama bir motor açıyor. Listeye ekleyebilirsiniz.", "It gives no answer directly, but an engine opens it. You can add it to the list.") },
};

async function checkSite(host) {
  host = asciiName((host || "").trim());
  const btn = $("checkbtn"), out = $("checkout");
  // One at a time, as the form's own button: a second one (a double click
  // on a Check button of the unopened sites) ran beside it, and whichever
  // answer came last was shown, the button on again while one still ran.
  if (!host || btn.disabled) return;
  $("checkhost").value = host;
  btn.disabled = true;
  out.hidden = false;
  $("checkverdict").className = "";
  $("checkverdict").textContent = host;
  $("checkwhat").textContent = T("denetleniyor…", "checking…");
  $("checkrows").replaceChildren();
  $("checkadd").hidden = true;
  $("checklab").hidden = true;
  $("checklabout").hidden = true;
  try {
    const r = await api("POST", "/api/test", { host });
    const v = VERDICT[r.verdict] || { cls: "warn", label: r.verdict, what: "" };
    $("checkverdict").className = v.cls;
    $("checkverdict").textContent = r.host + ": " + v.label;
    // WARP is what is left where nothing else opens a site; on, it was tried.
    const warp = r.verdict === "unfixed" && state.warp && !state.warp.on
      ? T(" Cloudflare WARP son çare motoru olarak açabilir: Ayarlar, Motor sırası.", " Cloudflare WARP may open it as the last-resort engine: Settings, Engine order.") : "";
    $("checkwhat").textContent = v.what + warp + (r.engine ? " " + T("Açan motor: ", "Opened by: ") + r.engine + "." : "");
    const rows = [];
    (r.direct || []).forEach((d, i) => rows.push(T("doğrudan #", "direct #") + (i + 1) + ": " + d));
    if (r.control) rows.push(T("kontrol (nötr ad): ", "control (neutral name): ") + r.control);
    for (const name of r.order || Object.keys(r.engines || {})) rows.push(name + ": " + r.engines[name]);
    $("checkrows").replaceChildren(...rows.map((t) => el("li", t)));
    const lab = $("checklab");
    lab.hidden = !state.canLab;
    lab.disabled = false;
    lab.onclick = async () => {
      lab.disabled = true;
      const out = $("checklabout");
      out.hidden = false;
      out.textContent = T("ölçülüyor… (birkaç dakika sürebilir)", "measuring… (this can take a few minutes)");
      try { out.textContent = (await api("POST", "/api/lab", { host: r.host })).output || ""; }
      catch (e) { out.textContent = e.message; }
      lab.disabled = false;
    };
    const listed = flatRows().some((x) => x.cur && (r.host === x.e.domain || r.host.endsWith("." + x.e.domain)));
    const add = $("checkadd");
    add.hidden = !((r.verdict === "blocked" || r.verdict === "suspect") && r.engine && !listed);
    add.onclick = async () => {
      add.disabled = true;
      try {
        const a = await api("POST", "/api/add", { domain: r.host, engine: r.engine });
        msg((a.added ? T("Eklendi: ", "Added: ") : T("Zaten listede: ", "Already listed: ")) + a.domain);
        add.hidden = true;
      } catch (e) { msg(e.message, true); }
      add.disabled = false;
      refresh();
    };
  } catch (e) {
    $("checkverdict").className = "bad";
    $("checkverdict").textContent = host;
    $("checkwhat").textContent = e.message;
  }
  btn.disabled = false;
}
$("checkform").onsubmit = (ev) => { ev.preventDefault(); checkSite($("checkhost").value); };

async function loadUnopened() {
  let rows = [];
  try { rows = (await api("GET", "/api/unopened")) || []; } catch (e) { rows = []; }
  state.unopened = rows;
  renderUnopened();
}

function renderUnopened() {
  const rows = state.unopened;
  $("unopenedcard").hidden = !rows.length;
  $("u-count").textContent = rows.length ? String(rows.length) : "";
  const ul = $("u-list");
  // The same sites in the same order: their lines are written over in
  // place. Built again on every look, they took the keyboard focus off a
  // Check button; left alone, "3 min ago" would stand still.
  const hosts = rows.map((u) => u.host).join("\n");
  if (hosts !== state.unopenedHosts || ul.children.length !== rows.length) {
    state.unopenedHosts = hosts;
    ul.replaceChildren(...rows.map((u) => {
      const li = el("li");
      const b = el("button", T("Denetle", "Check"), "btn sm");
      b.type = "button";
      const name = el("span", veiled(u.host) ? DOTS : u.host, "uhost");
      peek(name, u.host);
      b.setAttribute("aria-label", T("Denetle: ", "Check: ") + name.textContent);
      b.onclick = () => { $("checkform").scrollIntoView({ block: "center" }); checkSite(u.host); };
      li.append(name, el("span", null, "udet mono"), el("span", null, "utime"), b);
      return li;
    }));
  }
  rows.forEach((u, i) => {
    const [, det, when] = ul.children[i].children;
    det.textContent = det.title = veiled(u.host) ? veil(u.detail) : u.detail || "";
    when.textContent = ago(u.time) + (u.count > 1 ? " · ×" + u.count : "");
    when.title = fmtTime(u.time);
  });
}

async function toggle() {
  if (state.toggling) return;
  state.toggling = true;
  const b = $("toggle");
  b.disabled = true;
  $("heroresume").disabled = true;
  const resuming = state.paused;
  try {
    try { await api("POST", resuming ? "/api/resume" : "/api/pause"); msg(resuming ? T("Sürdürüldü.", "Resumed.") : T("Duraklatıldı.", "Paused.")); }
    catch (e) { msg(e.message, true); return; }
    await settle(resuming);
  } finally {
    state.toggling = false;
    $("heroresume").disabled = false;
    refresh();
  }
}
$("toggle").onclick = toggle;
$("heroresume").onclick = toggle;

// settle follows the state for a few seconds after a pause or resume: the
// service applies it in the background (it stops or starts the capture), so
// the state right after the request is often the old one. As the macOS app.
async function settle(resuming) {
  for (let i = 0; i < 16; i++) {
    await loadStatus();
    if (resuming ? !state.paused && state.st !== "starting" : state.paused) return;
    await new Promise((r) => setTimeout(r, 500));
  }
}

/* ---------- log ---------- */

async function loadLog() {
  try {
    state.log = ((await api("GET", "/api/log")) || []).slice().reverse();
    state.logErr = "";
  } catch (e) {
    state.log = [];
    state.logErr = e.message;
  }
  const raw = JSON.stringify([state.log, state.logErr, new Date().toDateString()]);
  if (raw !== state.logRaw) { state.logRaw = raw; renderLog(); } // as the list: the kind chips keep the focus
  renderLogPreview();
}

// kindMark: the colored icon and label of a journal kind.
function kindMark(kind, cls) {
  const [sym, color, label] = kindOf(kind);
  const k = el("span", null, cls + " kc-" + color);
  k.append(icon(sym), el("span", label));
  k.title = kind;
  return k;
}

// The kind chips: one per kind in the journal, with its count; "all" first.
function renderKinds() {
  const box = $("gkinds");
  const n = new Map();
  for (const j of state.log) n.set(j.kind, (n.get(j.kind) || 0) + 1);
  if (state.gkind && !n.has(state.gkind)) n.set(state.gkind, 0);
  const kinds = [...n.keys()].sort((a, b) => n.get(b) - n.get(a) || kindLabel(a).localeCompare(kindLabel(b), LOC));
  box.replaceChildren();
  const chip = (kind, label, c) => {
    const b = el("button", null, "kchip" + (state.gkind === kind ? " on" : ""));
    b.type = "button";
    b.setAttribute("aria-pressed", state.gkind === kind ? "true" : "false");
    if (kind) { const [sym, color] = kindOf(kind); b.append(icon(sym, "kc-" + color)); }
    b.append(el("span", label), el("i", nf.format(c)));
    b.onclick = () => { state.gkind = kind; renderLog(); };
    box.append(b);
  };
  chip("", T("Tümü", "All"), state.log.length);
  for (const k of kinds) chip(k, kindLabel(k), n.get(k));
  box.hidden = !state.log.length;
}

// eventText is an entry's subject and detail as they are shown now.
function eventText(j) {
  const text = [subjectOf(j), j.detail || ""];
  return namesSites(j) && veiled(eventKey(j)) ? text.map(veil) : text;
}

sites.redraw = () => {
  for (const box of LOOKS) if (box.dataset.name === "hide") box.checked = sites.hide; // the eye beside the list switches it too
  renderList(); renderListPreview(); renderLog(); renderLogPreview();
  state.unopenedHosts = "";
  renderUnopened();
};

function renderLog() {
  const box = $("log");
  renderKinds();
  const q = state.gquery.trim().toLowerCase();
  const rows = state.log.filter((j) =>
    (!state.gkind || j.kind === state.gkind) &&
    (!q || (kindLabel(j.kind) + " " + j.kind + " " + (j.subject || "") + " " + subjectOf(j) + " " + (j.detail || "")).toLowerCase().includes(q)));
  $("g-count").textContent = state.logErr ? "" : (rows.length === state.log.length ? state.log.length : rows.length + " / " + state.log.length) + T(" olay", " events");
  count("n-log", state.log.length);
  box.replaceChildren();
  if (!rows.length) {
    box.append(state.logErr ? emptyState("i-warn", T("Günlük okunamadı", "The log could not be read"), state.logErr, true)
      : state.log.length ? emptyState("i-search", T("Eşleşen olay yok", "No event matches"))
        : emptyState("i-text", T("Henüz olay yok", "Nothing recorded yet"), T("Servis bir siteyi onardığında, listeye eklediğinde ya da ağ değiştiğinde burada görünür.", "Shows up here when the service repairs a site, lists one or the network changes.")));
    return;
  }
  const frag = document.createDocumentFragment();
  let day = "";
  for (const j of rows) {
    const d = parseTime(j.time);
    const dk = d ? d.toDateString() : "";
    if (dk !== day) { day = dk; if (d) frag.append(el("div", dayLabel(d), "day")); }
    const r = el("div", null, "lrow");
    const tm = el("span", d ? d.toLocaleTimeString(LOC) : "", "time");
    tm.title = fmtTime(j.time);
    const [subject, detail] = eventText(j);
    r.append(tm, kindMark(j.kind, "k"), el("span", subject, "subj"), el("span", detail, "det"));
    r.lastChild.previousSibling.title = subject;
    if (namesSites(j)) peek(r, eventKey(j));
    frag.append(r);
  }
  box.append(frag);
}
$("gsearch").oninput = (ev) => { state.gquery = ev.target.value; renderLog(); };

// The overview's events card: the newest entries, as popover rows.
function renderLogPreview() {
  const ul = $("p-log");
  ul.replaceChildren();
  $("p-logcount").textContent = state.logErr ? "" : nf.format(state.log.length) + T(" olay", " events");
  if (!state.log.length) {
    const li = el("li", null, "empty-li");
    li.append(state.logErr ? emptyState("i-warn", T("Günlük okunamadı", "The log could not be read"), state.logErr, true)
      : emptyState("i-text", T("Henüz olay yok", "Nothing recorded yet"), T("Servis bir siteyi onardığında, listeye eklediğinde ya da ağ değiştiğinde burada görünür.", "Shows up here when the service repairs a site, lists one or the network changes.")));
    ul.append(li);
    return;
  }
  for (const j of state.log.slice(0, 6)) {
    const [sym, color, label] = kindOf(j.kind);
    const li = el("li");
    const ic = el("span", null, "ic kc-" + color);
    ic.append(icon(sym));
    const txt = el("div", null, "txt");
    const t2 = el("div", null, "t2");
    const [subject, detail] = eventText(j);
    t2.append(el("b", label, "kc-" + color), document.createTextNode(detail));
    t2.title = detail;
    txt.append(el("div", subject || label, "t1"), t2);
    if (namesSites(j)) peek(txt, eventKey(j));
    const tm = el("span", fmtShort(j.time), "time");
    tm.title = fmtTime(j.time);
    li.append(ic, txt, tm);
    ul.append(li);
  }
}

/* ---------- settings ---------- */

// Every engine there is has its row: the ones in use in their order, the ones
// switched off below them. WARP's row is always there and follows the ones in
// use, since it is tried last (warpRow).
function renderEngines() {
  const ol = $("engines");
  ol.replaceChildren();
  const on = state.engines;
  const last = on.length - 1;
  const row = (name, i) => {
    const used = i >= 0;
    const li = engineRow(name, i);
    const mk = (sym, title, to, dis) => {
      const b = el("button", null, "btn icon");
      b.type = "button"; b.disabled = dis; b.title = title; b.setAttribute("aria-label", title + ": " + name);
      b.onclick = () => { [on[i], on[to]] = [on[to], on[i]]; renderEngines(); };
      b.append(icon(sym));
      return b;
    };
    if (used) li.append(
      mk("i-up", T("Yukarı taşı", "Move up"), i - 1, i === 0),
      mk("i-down", T("Aşağı taşı", "Move down"), i + 1, i >= last));
    const only = used && on.length === 1; // the service needs one
    li.append(engineSwitch(name, used, only, only ? T("En az bir motor açık kalmalı", "At least one engine has to stay on") : "", () => {
      if (used) on.splice(i, 1);
      else on.push(name);
      renderEngines();
    }));
    ol.append(li);
  };
  on.forEach(row);
  if (state.warp) ol.append(warpRow(on.length)); // none during a trial
  for (const k of state.known) if (!on.includes(k)) row(k, -1);
  markDirty();
}

function engineRow(name, i) {
  const li = el("li", null, i >= 0 ? "" : "off");
  li.append(el("span", i >= 0 ? String(i + 1) : "–", "n"), el("span", name, "e"));
  return li;
}

function engineSwitch(name, checked, disabled, why, flip) {
  const l = el("label", null, "engsw"), box = el("input", null, "sw-in"), tr = el("span", null, "track");
  box.type = "checkbox"; box.checked = checked; box.disabled = disabled;
  l.title = why || (checked ? T("Kapat", "Turn off") : T("Aç", "Turn on"));
  box.setAttribute("aria-label", T("Kullan", "Use") + ": " + name);
  box.onchange = flip;
  tr.setAttribute("aria-hidden", "true");
  l.append(box, tr);
  return l;
}

// WARP's row: the installed Cloudflare WARP client as the last engine. Where
// it is not installed the switch is off and cannot be turned on; the note
// under the list says what makes it work. Unlike the other rows it acts at
// once (the service sets WARP up and starts again), apart from the form's Save.
function warpRow(i) {
  const w = state.warp || {};
  const li = engineRow("warp", w.on ? i : -1);
  li.append(el("span", T("son çare", "last resort"), "cap"),
    engineSwitch("warp", !!w.on !== !!state.warpBusy, !!state.warpBusy || !(w.installed || w.on),
      w.installed || w.on ? "" : T("Cloudflare WARP kurulu değil", "Cloudflare WARP is not installed"), switchWarp));
  return li;
}

function renderWarp(w) {
  if (JSON.stringify(w) === JSON.stringify(state.warp)) return;
  state.warp = w;
  const note = $("warpnote");
  note.hidden = !w;
  if (!note.hidden) {
    const what = T("WARP, diğer motorların açamadığı bağlantılar için son çaredir: bunlar Cloudflare'in ağından geçer. WARP tüm trafiği almaz, yerel proxy kipinde çalışır. ", "WARP is the last resort for connections no other engine can open: they go over Cloudflare's network. WARP does not take all traffic, it runs in its local proxy mode. ");
    note.textContent = what + (
      w.on && w.connected ? T("Şu an bağlı.", "It is connected.")
      : w.on && w.resting ? T("Şu an kapalı: DPIShield onu gerektiğinde açar, kullanılmayınca kapatır.", "It is stopped right now: DPIShield starts it when it is needed and stops it when it is not used.")
      : w.on ? T("Şu an kullanılamıyor: bağlanamadı ya da WARP uygulamasında başka bir kipe alındı. O zamana kadar atlanır.", "It cannot be used right now: it did not connect, or it was put in another mode in the WARP app. It is passed over until then.")
      : w.kept_off ? T("Siz kapattınız; yeniden açana kadar kullanılmaz.", "You switched it off; it is not used until you switch it on again.")
      : w.installed ? T("Bu bilgisayarda kurulu: kurulumu tamamsa ve VPN olarak bağlı değilse birkaç dakika içinde kendiliğinden açılır.", "It is installed on this computer: once it is set up, and while it is not connected as a VPN, it turns on by itself within a few minutes.")
      : T("Bu bilgisayarda kurulu değil. Cloudflare WARP'ı kurup kurulumunu tamamlayın ve bağlantısını kapalı bırakın; birkaç dakika içinde kendiliğinden açılır.", "It is not installed on this computer. Install Cloudflare WARP, finish its setup and leave it disconnected; it turns on by itself within a few minutes."));
  }
  if (state.cfg) renderEngines();
}

// The add form offers the engines the service runs: it refuses any other (one
// not in its ladder, tlsspoof without root).
function renderAddEngines(names) {
  if (names.join("|") === state.running.join("|")) return;
  state.running = names.slice();
  const ae = $("addengine"), keep = ae.value;
  ae.replaceChildren(new Option(T("varsayılan motor", "default engine"), ""));
  for (const k of names) ae.append(new Option(k, k));
  ae.value = names.includes(keep) ? keep : "";
}

async function switchWarp(ev) {
  const on = ev.target.checked;
  state.warpBusy = true;
  renderEngines();
  try {
    const r = await api("POST", "/api/maint/" + (on ? "warp-on" : "warp-off"));
    const again = r.restarting ? T(" Servis yeniden başlıyor (birkaç saniye).", " The service is starting again (a few seconds).") : "";
    if (r.warning) msg(r.warning + again, true, true);
    else msg((on ? T("WARP son motor olarak eklendi.", "WARP was added as the last engine.") : T("WARP motoru kapatıldı.", "The WARP engine was switched off.")) + again);
    state.warp = { ...state.warp, on, connected: false }; // what the service comes back with; its status has the rest
  } catch (e) {
    msg(e.message, true, true);
  } finally {
    state.warpBusy = false;
    renderEngines();
    setTimeout(refresh, 4000);
  }
}

function cfgBody() {
  return {
    engines: state.engines.slice(), // a copy: the order can be changed while a save waits for the password
    spoof_sni: $("spoof_sni").value,
    dns_takeover: $("dns_takeover").checked,
    block_quic: $("block_quic").checked,
    doh_http3: $("doh_http3").checked,
    ech_resolver: $("ech_resolver").value.trim(),
    escalate_on_silence: $("escalate_on_silence").checked,
    local_domains: $("local_domains").value.split(/[\s,]+/).map((d) => asciiName(d.trim().replace(/^\./, "").toLowerCase())).filter(Boolean),
    retest_hours: parseInt($("retest_hours").value, 10) || 0,
    hedge_ms: parseInt($("hedge_ms").value, 10) || 0,
    language: $("language").value,
    update_check_hours: parseInt($("update_check_hours").value, 10) || 0,
    direct_domains: $("direct_domains").value.split(/[\s,]+/).map((d) => asciiName(d.trim().replace(/^\./, "").toLowerCase())).filter(Boolean),
    doh_servers: $("doh_servers").value.split(/[\s,]+/).map((d) => d.trim()).filter(Boolean),
  };
}

// markDirty lights the save bar while the form differs from the file.
function markDirty() {
  if (!state.cfg) return;
  const dirty = JSON.stringify(cfgBody()) !== state.cfgSaved;
  $("savebar").classList.toggle("on", dirty);
  $("dirtytext").textContent = dirty ? T("Kaydedilmemiş değişiklik", "Unsaved changes") : T("Değişiklik yok", "No changes");
  $("cfgsave").disabled = $("cfgreset").disabled = !dirty || !!state.saving;
}
$("cfgform").addEventListener("input", markDirty);
$("cfgform").addEventListener("change", markDirty);
// The resolver belongs to the ECH switch: with it off there is nothing to set.
$("ech").addEventListener("change", switchECH);

// The ECH switch is applied at once, by the service, the way the WARP row is:
// it needs no administrator prompt and no Save.
async function switchECH(ev) {
  const on = ev.target.checked;
  $("ech").disabled = true;
  $("ech_resolver").closest(".field").hidden = !on;
  try {
    const r = await api("POST", "/api/maint/" + (on ? "ech-on" : "ech-off"));
    const again = r.restarting ? T(" Servis yeniden başlıyor (birkaç saniye).", " The service is starting again (a few seconds).") : "";
    if (r.warning) msg(r.warning + again, true, true);
    else msg((on ? T("ECH açıldı.", "ECH is on.") : T("ECH kapatıldı.", "ECH is off.")) + again);
  } catch (e) {
    $("ech").checked = !on;
    msg(e.message, true, true);
  } finally {
    $("ech").disabled = false;
    setTimeout(refresh, 4000);
  }
}

// The overview's engine card shows the values the file holds.
function renderCfgSummary() {
  const s = state.cfg || {};
  put("c-sni", s.spoof_sni);
  put("c-hedge", s.hedge_ms ? nf.format(s.hedge_ms) + " ms" : "");
  put("c-retest", s.retest_hours ? T(s.retest_hours + " saatte bir", "every " + s.retest_hours + " h") : "");
}

// loadConfig fills the form from the file; true when it did and the file is in order.
async function loadConfig() {
  try {
    const c = await api("GET", "/api/config");
    const s = c.settings;
    state.known = c.known_engines;
    // WARP last, as the service tries it; an installed WARP client is not
    // the form's at all (warpRow).
    state.engines = s.engines.filter((n) => n !== "warp");
    $("cfgpath").textContent = c.path;
    $("maint-li-report").hidden = !c.report;
    $("maint-li-doctor").hidden = !c.doctor;
    $("maint-li-conflict").hidden = !c.conflict;
    $("maint-li-proxy").hidden = !c.proxy;
    state.canLab = !!c.lab;
    for (const box of LOOKS) {
      const on = (c.looks || {})[box.dataset.name];
      box.closest(".swrow").hidden = on === undefined;
      box.checked = !!on;
    }
    setHide((c.looks || {}).hide);
    $("dns_takeover").closest(".swrow").hidden = !c.dns_takeover;
    put("s-cfgpath", c.path);
    $("spoof_sni").value = s.spoof_sni;
    $("retest_hours").value = s.retest_hours;
    $("hedge_ms").value = s.hedge_ms;
    $("dns_takeover").checked = s.dns_takeover;
    $("block_quic").checked = s.block_quic;
    $("doh_http3").checked = !!s.doh_http3;
    $("ech").checked = !!s.ech;
    $("ech_resolver").value = s.ech_resolver || "";
    $("ech_resolver").closest(".field").hidden = !s.ech;
    $("escalate_on_silence").checked = !!s.escalate_on_silence;
    $("local_domains").value = (s.local_domains || []).join(", ");
    $("direct_domains").value = (s.direct_domains || []).join(", ");
    $("doh_servers").value = (s.doh_servers || []).join(", ");
    $("language").value = s.language || "";
    setHoursOption(s.update_check_hours);
    state.language = s.language || "";
    state.cfg = s;
    // An unreadable file: what the page shows is not what is on disk, so
    // there is something to save even before anything is touched.
    state.cfgSaved = c.broken ? "" : JSON.stringify(cfgBody());
    renderEngines();
    renderCfgSummary();
    if (c.broken) { msg(c.warning, true); markDirty(); }
    else if (c.warning) msg(T("config.json uyarısı: ", "config.json warning: ") + c.warning, true);
    return !c.warning;
  } catch (e) { msg(e.message, true); return false; }
}
// How the app looks is its own choice, not config.json: it is switched on the
// spot, apart from the form and its Save. Only what this app has is shown.
const LOOKS = document.querySelectorAll(".swrow.look input");
const LOOK_SAID = {
  color: [T("Menü çubuğu simgesi artık renkli.", "The menu bar icon is colored now."), T("Menü çubuğu simgesi artık tek renk.", "The menu bar icon is plain now.")],
  text: [T("Durum artık menü çubuğunda yazıyor.", "The state is written in the menu bar now."), T("Menü çubuğunda artık yalnızca simge var.", "The menu bar shows the icon only now.")],
  glass: [T("Pencere artık saydam.", "The window is see-through now."), T("Pencere artık düz renk.", "The window is plain now.")],
  hide: [T("Site adları artık gizli; görmek için satıra tıklayın.", "Site names are hidden now; click a row to see one."), T("Site adları artık görünüyor.", "Site names are shown now.")],
};
for (const box of LOOKS) {
  box.onchange = async (ev) => {
    ev.stopPropagation();
    const name = box.dataset.name;
    box.disabled = true;
    try {
      const r = await api("POST", "/api/look", { name, on: box.checked });
      box.checked = !!r[name];
      if (name === "hide") setHide(r.hide);
      msg(LOOK_SAID[name][box.checked ? 0 : 1]);
    } catch (e) {
      box.checked = !box.checked;
      msg(e.message, true);
    } finally { box.disabled = false; }
  };
}
$("cfgreset").onclick = async () => { if (await loadConfig()) msg(T("Ayarlar dosyadaki haline döndürüldü.", "Settings reverted to the file.")); };

$("cfgform").onsubmit = async (ev) => {
  ev.preventDefault();
  if (state.saving) return; // a second one would ask for the password again
  state.saving = true;
  $("cfgsave").disabled = $("cfgreset").disabled = true;
  const all = cfgBody(), was = state.cfgSaved ? JSON.parse(state.cfgSaved) : {};
  // Only what was changed here. A field left out keeps what the file has: the
  // whole form put back, unsaid, what another open page had saved since.
  const body = Object.fromEntries(Object.entries(all).filter(([k, v]) => JSON.stringify(v) !== JSON.stringify(was[k])));
  msg(T("Kaydediliyor… (yönetici izni sorulursa onaylayın)", "Saving… (approve the administrator prompt if one comes up)"), false, true);
  try {
    const r = await api("POST", "/api/config", body);
    msg(r.message);
    state.cfgSaved = JSON.stringify(all);
    state.cfg = Object.assign({}, state.cfg, all);
    renderCfgSummary();
    if (all.language !== state.language) { // the page in the new language, once the line above can be read
      api.reloading = true;
      setTimeout(() => location.reload(), 4000);
    }
  } catch (e) { msg(T("Kaydedilemedi: ", "Not saved: ") + e.message, true); }
  state.saving = false;
  markDirty();
};

/* ---------- updates ---------- */

// A value the select does not list (written by hand in config.json) gets an
// option of its own, so saving keeps it.
function setHoursOption(h) {
  const sel = $("update_check_hours");
  const v = String(h || 0);
  if (![...sel.options].some((o) => o.value === v)) {
    const o = el("option", T(v + " saatte bir", "Every " + v + " hours"));
    o.value = v;
    sel.append(o);
  }
  sel.value = v;
}

function updateLine(u) {
  if (!u) return "";
  const parts = [];
  const checked = parseTime(u.checked);
  parts.push(checked ? T("Son denetim ", "Last checked ") + fmtShort(u.checked) : T("Henüz denetlenmedi", "Not checked yet"));
  // What failed is said by name, and a look that failed is no ground for
  // "up to date": nothing was learned.
  const failed = u.error ? u.error_kind || "check" : "";
  if (u.latest) parts.push(T(u.latest + " hazır", u.latest + " is out"));
  else if (checked && failed !== "check") parts.push(T(u.current + " güncel", u.current + " is up to date"));
  if (u.latest && u.pending) parts.push(T("önceki güncelleme doğrulanıyor", "the last update is still being confirmed"));
  if (failed === "check") parts.push(T("denetlenemedi: ", "the check failed: ") + u.error);
  else if (failed === "download") parts.push(T("indirilemedi: ", "the download failed: ") + u.error);
  else if (failed) parts.push(T("kurulamadı: ", "the install failed: ") + u.error);
  const l = u.last;
  if (l && l.to) parts.push(l.ok ? T("son güncelleme " + l.from + " → " + l.to, "last update " + l.from + " → " + l.to)
    : u.current === l.to ? T(l.to + " geri alınamadı: " + (l.error || ""), l.to + " could not be rolled back: " + (l.error || ""))
    : T(l.to + " geri alındı", l.to + " was rolled back"));
  return parts.join(" · ");
}

function renderUpdate(u) {
  state.update = u || null;
  const n = updateNotice(u);
  $("updbanner").hidden = !n;
  if (n) {
    setText("updtitle", n.title);
    setText("updtext", n.text);
    drawActs($("updacts"), n, "btn sm", updateAct);
  }
  $("updstate").textContent = updateLine(u);
  put("s-update", !u ? "" : u.latest ? T(u.latest + " hazır", u.latest + " is out")
    : u.error && (u.error_kind || "check") === "check" ? T("denetlenemedi", "check failed")
    : parseTime(u.checked) ? T("güncel", "up to date") : "");
}

async function updateAct(a) {
  const u = state.update || {};
  if (a === "notes") { if (u.url) window.open(u.url, "_blank", "noopener"); return; }
  try {
    renderUpdate(await api("POST", "/api/update/" + a));
    if (a === "install") msg(T("Güncelleme başlatıldı.", "The update was started."));
  } catch (e) { msg(e.message, true); }
}

$("updcheck").onclick = async () => {
  const b = $("updcheck");
  const r = $("updresult");
  const show = (text, isErr) => {
    r.textContent = text;
    r.className = "updresult" + (isErr ? " err" : "");
    r.hidden = !text;
  };
  b.disabled = true;
  show(T("Denetleniyor…", "Checking…"));
  try {
    const u = await api("POST", "/api/update/check");
    renderUpdate(u);
    if (u.error) show(T("Denetlenemedi: ", "The check failed: ") + u.error, true);
    else show(u.latest ? T("Sürüm " + u.latest + " hazır.", "Version " + u.latest + " is out.") : T("DPIShield güncel.", "DPIShield is up to date."));
  } catch (e) { show(e.message, true); }
  b.disabled = false;
};

/* ---------- maintenance ---------- */

// group: the card it sits in; confirm: asked first, none = harmless, runs at
// once; thisNet: it is about the network the page showed when it was pressed.
const MAINT = [
  { id: "reconcile", group: "net", sym: "k-waves", color: "teal", label: T("Yenile", "Refresh"), title: T("Yakalamayı yeniden değerlendir", "Re-evaluate the capture"),
    note: T("Ağ ve sağlık durumuna bakıp yakalamayı hemen yeniden kurmayı dener (bekleme süresini atlar).", "Looks at the network and health and tries to set the capture up again right away (skips the wait)."),
    done: () => T("Yeniden değerlendiriliyor.", "Re-evaluating.") },
  { id: "flush-dns", group: "net", sym: "k-globe", color: "indigo", label: T("Temizle", "Flush"), title: T("DNS önbelleğini temizle", "Flush the DNS cache"),
    note: T("Sistemin çözümleme önbelleği boşaltılır; zehirli ya da eski cevaplar atılır.", "The system's resolver cache is emptied; poisoned or stale answers go."),
    done: () => T("DNS önbelleği temizlendi.", "DNS cache flushed.") },
  { id: "retest", group: "net", sym: "k-pulse", color: "mint", label: T("Sına", "Re-test"), title: T("Listeyi şimdi yeniden sına", "Re-test the list now"),
    note: T("Otomatik kayıtlar arka planda sınanır; artık engelli olmayanlar listeden düşer.", "Automatic entries are tested in the background; those no longer blocked leave the list."),
    done: () => T("Yeniden sınama başladı.", "Re-test started.") },
  { id: "open-reset", group: "net", path: "/api/open/reset", sym: "k-ccw", color: "blue", label: T("Sıfırla", "Reset"), title: T("Açık alan adlarını sıfırla", "Reset open names"),
    note: T("Bu ağın açık alan adları unutulur; yeniden tam yoldan geçer.", "This network's open names are forgotten and take the full path again."),
    confirm: T("Bu ağın açık alan adları sıfırlansın mı?", "Reset this network's open names?"),
    done: (r) => T("Açık alan adları sıfırlandı: " + r.removed + " alan adı.", "Open names reset: " + r.removed + " names.") },
  { id: "restart", group: "svc", sym: "i-power", color: "orange", label: T("Yeniden başlat", "Restart"), title: T("Servisi yeniden başlat", "Restart the service"),
    note: T("Yeni ayarlar uygulanır. Servis kapanır ve birkaç saniye içinde geri gelir.", "New settings apply. The service stops and comes back within a few seconds."),
    confirm: T("Servis yeniden başlatılsın mı? Birkaç saniye engelli siteler açılmaz.", "Restart the service? There is no bypass for a few seconds."),
    done: () => T("Yeniden başlatılıyor; sayfa birkaç saniye servise ulaşamayabilir.", "Restarting; the page may not reach the service for a few seconds.") },
  { id: "shutdown", group: "svc", danger: true, sym: "i-power", color: "red", label: T("Kapat", "Shut down"), title: T("Servisi kapat", "Shut the service down"),
    note: T("Servis durur ve yeniden başlatılana kadar kapalı kalır; ağ ayarlarınız eski hâline döner.", "The service stops and stays off until it is started again; your network settings go back to what they were."),
    confirm: T("Servis kapatılsın mı? Yeniden başlatılana kadar engelli siteler açılmaz.", "Shut the service down? Blocked sites do not open until it is started again."),
    done: () => T("Servis kapatıldı.", "The service was shut down.") },
  { id: "reset-list", thisNet: true, group: "reset", danger: true, sym: "i-trash", color: "red", label: T("Sıfırla", "Reset"), title: T("Bu ağın listesini sıfırla", "Reset this network's list"),
    note: T("Otomatik öğrenilenler silinir ve yeniden öğrenilir.", "Automatically learned entries are deleted and learned again."),
    confirm: T("Bu ağın otomatik öğrenilen listesi silinsin mi?", "Delete this network's automatically learned list?"),
    done: (r) => r.removed + T(" kayıt silindi.", " entries deleted.") },
  { id: "reset-all-lists", group: "reset", danger: true, sym: "i-trash", color: "red", label: T("Hepsini sıfırla", "Reset all"), title: T("Tüm listeleri sıfırla", "Reset all lists"),
    note: T("Bilinen bütün ağlardaki otomatik kayıtlar silinir.", "Automatic entries on every known network are deleted."),
    confirm: T("TÜM ağların otomatik öğrenilen listeleri silinsin mi?", "Delete the automatically learned lists of ALL networks?"),
    done: (r) => r.removed + T(" kayıt silindi.", " entries deleted.") },
];

// What the app that serves this page does to the installed service (the
// Windows tray app, or the settings page of an installed service on macOS):
// the power menu of the small windows. Shown once that app says it can
// (showHost); administrator permission is asked.
const HOST = [
  { id: "start-service", group: "svc", path: "/api/tray/start-service", sym: "i-play", color: "mint", label: T("Başlat", "Start"), title: T("Servisi başlat", "Start the service"),
    note: T("Kapatılmış ya da durmuş servisi başlatır.", "Starts a service that was shut down or has stopped."),
    done: () => T("Servis başlatılıyor.", "The service is starting.") },
  { id: "brake", group: "svc", danger: true, path: "/api/tray/brake", sym: "i-shield", color: "red", label: T("Uygula", "Apply"), title: T("Acil fren: ağı eski hâline getir", "Emergency brake: put the network back"),
    note: T("İnternetiniz DPIShield yüzünden çalışmıyorsa bunu kullanın: DPIShield durdurulur ve ağ ayarlarınız (DNS) eski hâline getirilir.", "Use this when your internet does not work because of DPIShield: it is stopped and your network settings (DNS) are put back."),
    confirm: T("Acil fren uygulansın mı? DPIShield durdurulur ve ağ ayarlarınız (DNS) eski hâline getirilir.", "Apply the emergency brake? DPIShield is stopped and your network settings (DNS) are put back."),
    done: () => T("Ağ ayarları eski hâline getirildi; servis durduruldu.", "The network settings were put back; the service was stopped.") },
  { id: "uninstall", group: "svc", danger: true, sym: "i-trash", color: "red", label: T("Kaldır…", "Remove…"), title: T("DPIShield'i kaldır", "Remove DPIShield"),
    note: T("Servis durdurulur ve kaldırılır; ağ ayarlarınız eski hâline döner. Listeler, günlükler ve ayarlar saklanabilir ya da silinebilir.", "The service is stopped and removed; your network settings go back to what they were. The lists, the logs and the settings can be kept or deleted."),
    choices: [["uninstall", T("Listeler kalsın", "Keep the lists")], ["uninstall-purge", T("Her şeyi sil", "Delete everything")]],
    confirm: (how) => how === "uninstall-purge"
      ? T("DPIShield ve bütün verileri (listeler, günlükler, ayarlar) silinsin mi? Bu geri alınamaz.", "Remove DPIShield and all its data (lists, logs, settings)? This cannot be undone.")
      : T("DPIShield kaldırılsın mı? Listeler, günlükler ve ayarlar kalır.", "Remove DPIShield? The lists, the logs and the settings stay."),
    run: async (how) => {
      try { await api("POST", "/api/tray/" + how); }
      catch (e) {
        // The removal can end this page's own server before it answers (the
        // app that serves it is removed too): not an error to show in red.
        if (e.kind !== "gone") throw e;
        return T("DPIShield kaldırılıyor; bu sayfayı kapatabilirsiniz.", "DPIShield is being removed; you can close this page.");
      }
      showHost({}); // nothing left to start, brake or remove
      return how === "uninstall-purge" ? T("DPIShield ve bütün verileri kaldırıldı.", "DPIShield and all its data were removed.") : T("DPIShield kaldırıldı.", "DPIShield was removed.");
    } },
];

// showHost shows the HOST rows the serving app can do now. The tray app
// also says what it may set up (r.setup, r.remove, r.installed: as the small
// window reads them); the settings page of an installed service on macOS
// says nothing of the kind and can do what it lists.
function showHost(r) {
  trayActs = r.actions || [];
  const can = (a) => trayActs.includes(a) && (r.setup === undefined || !!r.setup || (!!r.remove && a.startsWith("uninstall")));
  // Not before an install: the tray app always lists it, and its `sc start`
  // of a service that is not there reports nothing back.
  state.canStart = trayActs.includes("start-service") && (r.setup === undefined || !!r.installed);
  showUp(state.up);
  $("maint-li-brake").hidden = !can("brake");
  $("maint-li-uninstall").hidden = !can("uninstall") || (r.setup !== undefined && !r.installed);
}

// showUp: a service that does not run can be started, one that does shut down;
// the other of the two would ask for the password, or fail, for nothing.
function showUp(up) {
  state.up = up;
  $("maint-li-start-service").hidden = !state.canStart || up !== false;
  $("maint-li-shutdown").hidden = up === false;
}

// The support report: written on this computer (the desktop), sent nowhere.
// Shown where the page's server can write one (loadConfig says).
const REPORT = {
  id: "report", group: "svc", path: "/api/report", sym: "i-text", color: "blue", sticky: true, label: T("Oluştur", "Create"), title: T("Destek raporu oluştur", "Create a support report"),
  note: T("Durum, denetimler, liste ve günlük tek bir zip dosyasında masaüstünüze yazılır; hiçbir yere gönderilmez. Açtığınız sitelerin adlarını içerir: GitHub gibi herkese açık bir yere koymayın, yalnızca yardım istediğiniz kişiye gönderin.", "The state, the checks, the list and the log are written to one zip file on your desktop; nothing is sent anywhere. It holds the names of sites you opened: do not put it anywhere public, such as GitHub, send it only to the person you are asking for help."),
  done: (r) => T("Rapor yazıldı: ", "Report written: ") + r.path + ". " + r.warning,
};

// The checks (what `dpishield doctor` printed): the result is a list of its
// own, shown in a card below.
const DOCTOR = {
  id: "doctor", group: "svc", path: "/api/doctor", sym: "k-pulse", color: "mint", label: T("Çalıştır", "Run"), title: T("Denetimleri çalıştır", "Run the checks"),
  note: T("Kurulum, yardımcı programlar, başka tüneller ve DNS ayarları gözden geçirilir; sonuçlar aşağıda listelenir.", "The install, the helper programs, other tunnels and the DNS settings are looked over; the results are listed below."),
  done: (r) => { showChecks(r.checks || []); return T("Denetimler tamamlandı.", "The checks are done."); },
};

function showChecks(checks) {
  $("doctorcard").hidden = false;
  $("doctorwhen").textContent = new Date().toLocaleTimeString(LOC);
  $("doctorrows").replaceChildren(...checks.map((c) => {
    const li = el("li");
    const cls = c.ok ? "ok" : (c.info ? "info" : "bad");
    li.append(el("span", c.ok ? "✓" : (c.info ? "·" : "✗"), "dmark " + cls), el("span", c.name, "dname"), el("span", c.detail || "", "ddet"));
    return li;
  }));
  $("doctorcard").scrollIntoView({ block: "nearest" });
}

// GoodbyeDPI and zapret (Windows): DPIShield cannot work next to them. Looked
// for now; when one runs, the page offers to stop it (administrator).
const CONFLICT = {
  id: "conflict", group: "svc", path: "/api/conflict", sym: "i-shield", color: "red", label: T("Denetle", "Check"), title: T("GoodbyeDPI ve zapret", "GoodbyeDPI and zapret"),
  note: T("DPIShield bunlardan biri açıkken çalışamaz, kapanmasını bekler. Açık olan varsa buradan durdurulur.", "DPIShield cannot work while one of them runs and waits for it to close. One that runs can be stopped here."),
  // The look and, when one runs, the stop: one action, so the button stays
  // off until the permission prompt has been answered.
  run: async () => {
    const r = await api("POST", "/api/conflict");
    if (!r.name) return T("GoodbyeDPI ya da zapret çalışmıyor.", "Neither GoodbyeDPI nor zapret is running.");
    if (!confirm(T(r.name + " çalışıyor. Durdurulsun mu? Windows hizmeti olarak kuruluysa açılışta da başlamaz. Yönetici izni sorulur.",
      r.name + " is running. Stop it? If it is set up as a Windows service it will not start at boot either. Administrator permission is asked."))) return T(r.name + " çalışıyor.", r.name + " is running.");
    msg(T("Durduruluyor… (yönetici izni penceresini onaylayın)", "Stopping… (approve the permission prompt)"), false, true);
    const s = await api("POST", "/api/conflict/stop");
    return s.name ? T(s.name + " hâlâ çalışıyor; penceresini elle kapatın.", s.name + " is still running; close its window by hand.") : T("Durduruldu. DPIShield birkaç saniye içinde devreye girer.", "Stopped. DPIShield takes over within a few seconds.");
  },
};

// "Try the states": the service reports the chosen state for 20 seconds, so
// the icon, the window and this page can be seen in it. The traffic is not
// touched. An error brings a hidden icon back after about 10 seconds, as a
// real one would.
const SHOW_STATE = {
  id: "show-state", group: "svc", sym: "k-dot", color: "indigo", label: T("Göster", "Show"), title: T("Durumları dene", "Try the states"),
  note: T("Seçilen durum 20 saniye boyunca simgede, pencerede ve bu sayfada görünür; trafik etkilenmez. Hata seçilirse gizli simge yaklaşık 10 saniye sonra geri gelir ve deneme bitince yine gider.",
    "The chosen state shows for 20 seconds on the icon, in the window and on this page; the traffic is not touched. With Error, a hidden icon comes back after about 10 seconds and goes again when the test ends."),
  choices: [["error", T("Hata", "Error")], ["starting", T("Başlıyor", "Starting")], ["standby", T("Beklemede", "Standby")],
    ["paused", T("Duraklatıldı", "Paused")], ["offline", T("Çevrimdışı", "Offline")], ["active", T("Aktif", "Active")]],
  run: async (state) => {
    const r = await api("POST", "/api/show-state", { state });
    return T("Deneme başladı; " + r.seconds + " saniye sürer.", "The test started; it lasts " + r.seconds + " seconds.");
  },
};

// A proxy setting left pointing at this computer (Windows; the macOS app
// shows it itself).
const PROXY = {
  id: "proxy", group: "svc", path: "/api/proxy", sym: "k-globe", color: "orange", label: T("Denetle", "Check"), title: T("Kalmış proxy ayarı", "A proxy setting left behind"),
  note: T("Başka bir araç (Psiphon, Ultrasurf, ByeDPI'ın proxy kipi) kapanırken tarayıcıların proxy ayarını bu bilgisayarda bırakabilir; o zaman hiçbir site açılmaz. Varsa buradan kapatılır.",
    "Another tool (Psiphon, Ultrasurf, ByeDPI's proxy mode) can leave the browsers' proxy setting pointing at this computer when it closes; then no site opens. One that is there is turned off here."),
  run: async () => {
    const r = await api("POST", "/api/proxy");
    if (!r.proxy) return T("Tarayıcıların proxy ayarı bu bilgisayarı göstermiyor.", "The browsers' proxy setting does not point at this computer.");
    const at = r.proxy.host + ":" + r.proxy.port;
    if (!confirm(T("Proxy ayarı " + at + " adresini gösteriyor" + (r.proxy.alive ? " (orada bir program çalışıyor)" : " (orada çalışan bir program yok)") + ". Kapatılsın mı?",
      "The proxy setting points at " + at + (r.proxy.alive ? " (a program runs there)" : " (nothing runs there)") + ". Turn it off?"))) return T("Proxy ayarı açık kaldı.", "The proxy setting stays on.");
    const c = await api("POST", "/api/proxy/clear");
    return c.proxy ? T("Proxy ayarı hâlâ açık.", "The proxy setting is still on.") : T("Proxy ayarı kapatıldı.", "The proxy setting was turned off.");
  },
};

const CLEAR_LOGS = {
  id: "clear-logs", group: "svc", sym: "i-trash", color: "gray", label: T("Temizle", "Clear"), title: T("Günlükleri temizle", "Clear logs"),
  note: T("Servis günlüğü, çökme günlüğü ve olay kaydı silinir.", "The service log, the crash log and the event journal are deleted."),
  confirm: T("Servis günlüğü, çökme günlüğü ve olay kaydı silinsin mi?", "Delete the service log, the crash log and the event journal?"),
  done: (r) => T("Günlükler temizlendi (", "Logs cleared (") + Math.round((r.freed_bytes || 0) / 1024) + " KB).",
};

function runMaint(a, b, sel) {
  return async () => {
    const q = typeof a.confirm === "function" ? a.confirm(sel && sel.value) : a.confirm;
    const on = state.current;
    if (q && !confirm(q)) return;
    b.disabled = true;
    try {
      // The question stood open and the computer moved (as removeDomain): it
      // was about the other network's list.
      if (a.thisNet && ((await api("GET", "/api/status")).network || {}).Key !== on) throw new Error(T("ağ değişti, hiçbir şey silinmedi", "the network changed, nothing was deleted"));
      msg(a.run ? await a.run(sel && sel.value) : a.done(await api("POST", a.path || "/api/maint/" + a.id)), false, a.sticky);
    } catch (e) { msg(a.title + ": " + e.message, true); }
    b.disabled = false;
    refresh();
  };
}
$("logclear").onclick = runMaint(CLEAR_LOGS, $("logclear"));

function renderMaint() {
  for (const a of [...MAINT, ...HOST, DOCTOR, CONFLICT, PROXY, REPORT, SHOW_STATE, CLEAR_LOGS]) {
    const li = el("li"), ic = el("span", null, "ico lg " + a.color), t = el("div", null, "t");
    li.id = "maint-li-" + a.id;
    li.hidden = a === REPORT || a === DOCTOR || a === CONFLICT || a === PROXY || HOST.includes(a); // until loadConfig or showHost says this server can
    ic.append(icon(a.sym));
    t.append(el("b", a.title), el("small", a.note));
    const b = el("button", a.label, "btn" + (a.danger ? " danger" : ""));
    b.type = "button";
    let sel = null;
    if (a.choices) {
      sel = el("select", null, "maintsel");
      sel.setAttribute("aria-label", a.title);
      for (const [v, label] of a.choices) sel.append(new Option(label, v));
    }
    b.onclick = runMaint(a, b, sel);
    li.append(...(sel ? [ic, t, sel, b] : [ic, t, b]));
    $("maint-" + a.group).append(li);
  }
}
renderMaint();

function refresh() { return Promise.all([loadStatus(), loadList(), loadLog()]); }
// The app's window has the same switch.
async function syncHide() {
  try { setHide(((await api("GET", "/api/config")).looks || {}).hide); } catch (e) { /* as it was */ }
}
// One round at a time, the first included: a service that does not answer
// holds every request for ten seconds, and a round started every five piled
// them up for as long as that lasted.
let polling = false;
async function poll() {
  if (polling) return;
  polling = true;
  try { await ready; await refresh(); } finally { polling = false; }
}
const ready = loadConfig(); // says whether the site names are hidden, before any is drawn
poll();
setInterval(() => { if (!document.hidden) poll(); }, 5000);
document.addEventListener("visibilitychange", () => { if (!document.hidden) { poll(); syncHide(); } }); // looked at again: not what was true an hour ago

// Held open while this page is open in any tab: once nobody holds it the page
// server stops (cmd/dpishield/ui.go), so a closed tab leaves nothing behind.
// Opened again after a break (sleep, say); given up when the server is gone.
// One tab holds it for all and the next takes over when it is closed: a
// browser opens six connections to one address, and six tabs with one each
// left none for anything else.
async function hold() {
  for (let fails = 0; fails < 3; ) {
    const t0 = Date.now();
    try {
      const r = await fetch("/api/hold", { headers: { "X-Token": TOKEN } });
      if (!r.ok) throw new Error(r.statusText);
      await r.text();
    } catch { fails++; }
    if (Date.now() - t0 > 10000) { fails = 0; continue; } // at once: a hidden tab's timers may come a minute late
    await new Promise((res) => setTimeout(res, 2000));
  }
}
if (navigator.locks) navigator.locks.request("dpishield-hold", hold);
else hold();
