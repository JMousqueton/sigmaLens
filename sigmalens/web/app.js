(function () {
"use strict";
const $app = document.getElementById("app"), $toasts = document.getElementById("toasts");
const IS_ADMIN_PAGE = location.pathname === "/admin";
let me = null, timers = [];

/* ---------- helpers ---------- */
const cookie = n => (document.cookie.split("; ").find(c => c.startsWith(n + "=")) || "").split("=")[1] || "";
function h(tag, attrs, ...kids) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (k === "class") e.className = v;
    else if (k === "style") e.style.cssText = v;   // CSSOM, not the attribute: the CSP forbids inline style attributes
    else if (k.startsWith("on")) e.addEventListener(k.slice(2), v);
    else if (v != null && v !== false) e.setAttribute(k, v === true ? "" : v);
  }
  for (const c of kids.flat(3)) if (c != null && c !== false) e.append(c.nodeType ? c : document.createTextNode(String(c)));
  return e;
}
const ic = (name, extra) => h("i", { class: `fa-solid fa-${name}${extra ? " " + extra : ""}`, "aria-hidden": "true" });
const btn = (cls, icon, label, onclick, attrs) => h("button", Object.assign({ class: "btn " + cls, onclick, type: "button" }, attrs || {}), icon ? ic(icon) : null, label ? h("span", { class: "lbl" }, label) : null);
async function api(path, opt) {
  opt = opt || {}; opt.headers = Object.assign({ "X-CSRF-Token": cookie("sl_csrf") || cookie("ll_csrf") }, opt.headers || {});
  if (opt.json !== undefined) { opt.body = JSON.stringify(opt.json); opt.headers["Content-Type"] = "application/json"; opt.method = opt.method || "POST"; }
  const r = await fetch("/api/v1" + path, opt);
  if (!r.ok) {
    let m = r.statusText; try { m = (await r.json()).detail || m; } catch (e) {}
    const err = new Error(typeof m === "string" ? m : "Please check your input and try again"); err.status = r.status; throw err;
  }
  return r.status === 204 ? null : r.json();
}
function toast(msg) { const t = h("div", { class: "toast", role: "status" }, msg); $toasts.append(t); setTimeout(() => t.remove(), 3500); }
async function copy(text, what) {
  try { await navigator.clipboard.writeText(text); toast((what || "Link") + " copied"); }
  catch (e) { const i = h("input", { value: text }); document.body.append(i); i.select(); document.execCommand("copy"); i.remove(); toast((what || "Link") + " copied"); }
}
const fmtBytes = n => n == null ? "-" : n >= 1e9 ? (n / 1e9).toFixed(1) + " GB" : n >= 1e6 ? (n / 1e6).toFixed(1) + " MB" : n >= 1e3 ? Math.round(n / 1e3) + " kB" : n + " B";
const fmtDate = iso => iso ? new Date(iso).toLocaleString([], { dateStyle: "medium", timeStyle: "short" }) : "-";
const daysLeft = iso => Math.ceil((new Date(iso) - Date.now()) / 864e5);
function fmtDur(sec) { if (sec == null) return "-"; sec = Math.round(sec); const d = Math.floor(sec / 86400), hh = Math.floor(sec % 86400 / 3600), m = Math.floor(sec % 3600 / 60);
  return d ? `${d}d ${hh}h` : hh ? `${hh}h ${m}m` : m ? `${m}m ${sec % 60}s` : `${sec}s`; }
function clearTimers() { timers.forEach(clearInterval); timers = []; }
const every = (fn, ms) => { const t = setInterval(fn, ms); timers.push(t); };
const THEMES = [["auto", "circle-half-stroke", "Theme: automatic"], ["light", "sun", "Theme: light"], ["dark", "moon", "Theme: dark"]];
function themeNow() { try { return localStorage.getItem("sl_theme") || localStorage.getItem("ll_theme") || "auto"; } catch (e) { return "auto"; } }
function themeNext() {
  const i = (THEMES.findIndex(t => t[0] === themeNow()) + 1) % 3, t = THEMES[i][0];
  try { t === "auto" ? localStorage.removeItem("sl_theme") : localStorage.setItem("sl_theme", t); } catch (e) {}
  t === "auto" ? document.documentElement.removeAttribute("data-theme") : document.documentElement.setAttribute("data-theme", t);
  toast(THEMES[i][2]); renderShell();
}

/* ---------- shell ---------- */
let $view = null;
function renderShell() {
  const t = THEMES.find(x => x[0] === themeNow());
  const themeBtn = btn("ghost icon", t[1], null, themeNext, { title: t[2], "aria-label": t[2] });
  const hash = location.hash || "#/";
  const link = (href, icon, label, on) => h("a", { href, class: on ? "on" : "", "aria-current": on ? "page" : null }, ic(icon), h("span", {}, label));
  const signedIn = me && me.user;
  const nav = signedIn ? h("nav", { class: "main", "aria-label": "Main" },
    link("/#/", "cloud-arrow-up", "Analyse", !IS_ADMIN_PAGE && (hash === "#/" || hash === "")),
    link("/#/reports", "folder-open", "Reports", !IS_ADMIN_PAGE && (hash.startsWith("#/reports") || hash.startsWith("#/report/"))),
    link("/#/rules", "book-open", "Rules", !IS_ADMIN_PAGE && (hash.startsWith("#/rules") || hash.startsWith("#/rule/"))),
    link("/#/account", "user-shield", "Account", !IS_ADMIN_PAGE && hash === "#/account"),
    me.user.role === "admin" ? link("/admin", "gauge-high", "Admin", IS_ADMIN_PAGE) : null) : null;
  const bar = h("header", { class: "topbar" },
    h("a", { class: "brand", href: "/#/" }, h("span", { class: "logo" }, ic("magnifying-glass-chart")), "SigmaLens"), nav, h("div", { class: "spacer" }),
    h("div", { class: "tools" }, signedIn ? h("span", { class: "chip gray who", title: "Your account holds no email address" }, ic("user"), me.user.role) : null, themeBtn,
      signedIn ? btn("ghost", "right-from-bracket", "Sign out", async () => { await api("/auth/logout", { method: "POST" }); me = null; location.href = "/"; }, { title: "Sign out" }) : null));
  $view = h("main", { class: "wrap", id: "view" });
  $app.replaceChildren(bar, $view, h("p", { class: "foot" }, ic("shield-halved"), " Uploaded logs are deleted from the server as soon as the analysis ends."));
}
// Optional blocks are passed as null or false. replaceChildren() would print them as the text "null", so drop them here.
function show(...nodes) { $view.replaceChildren(...nodes.flat().filter(n => n != null && n !== false)); }
const skeleton = () => show(h("div", { class: "skel" }), h("div", { class: "skel", style: "margin-top:16px" }));
const pageHead = (title, sub, ...actions) => h("div", { class: "pagehead" }, h("div", {}, h("h1", {}, title), sub ? h("p", { class: "muted" }, sub) : null), h("div", { class: "row" }, actions));
const notice = (kind, icon, ...kids) => h("div", { class: "notice " + kind, role: kind === "err" ? "alert" : null }, ic(icon), h("div", {}, kids));

/* ---------- login ---------- */
function loginView() {
  clearTimers(); renderShell();
  $view.classList.add("login");
  const err = h("p", { class: "err", role: "alert" });
  const steps = h("div", { class: "steps" }, h("span", { class: "on" }), h("span"));
  const email = h("input", { name: "email", type: "email", autocomplete: "email", required: true, placeholder: "you@company.com", autofocus: true });
  const submitEmail = h("button", { class: "btn primary lg block" }, ic("paper-plane"), "Email me a sign-in code");
  const emailForm = h("form", { onsubmit: async e => { e.preventDefault(); err.textContent = ""; submitEmail.disabled = true;
    try { await api("/auth/code/request", { json: { email: email.value } }); sentTo.textContent = email.value; goCode(); }
    catch (x) { err.textContent = x.message; } finally { submitEmail.disabled = false; } } },
    h("label", { class: "field" }, h("span", {}, "Work email"), email),
    submitEmail,
    h("p", { class: "muted small", style: "margin-top:12px" }, ic("eye-slash"), " Your address is used to send the message and is stored encrypted, only to identify your account."));
  const sentTo = h("b");
  const code = h("input", { class: "code-input", name: "code", inputmode: "numeric", autocomplete: "one-time-code", maxlength: 9, required: true, placeholder: "0000 0000", "aria-label": "Sign-in code" });
  let verifying = false;
  async function verify() {
    if (verifying) return; verifying = true; err.textContent = "";
    try { await api("/auth/code/verify", { json: { code: code.value } }); await boot(); }
    catch (x) { err.textContent = x.message; code.select(); } finally { verifying = false; }
  }
  code.addEventListener("input", () => { if (code.value.replace(/\D/g, "").length === 8) verify(); });
  const resend = btn("ghost sm", "rotate-right", "Send a new code", () => { codeForm.hidden = true; emailForm.hidden = false; steps.children[1].className = ""; err.textContent = ""; email.focus(); });
  const codeForm = h("form", { hidden: true, onsubmit: e => { e.preventDefault(); verify(); } },
    h("div", { class: "icon-badge" }, ic("envelope-open-text")),
    h("h2", {}, "Check your inbox"),
    h("p", { class: "muted" }, "If ", sentTo, " may sign in, we sent a message with an 8-digit code and a sign-in link. Type the code here, or open the link and press Confirm."),
    h("label", { class: "field" }, code),
    h("button", { class: "btn primary lg block" }, ic("right-to-bracket"), "Sign in"),
    h("div", { class: "row between", style: "margin-top:10px" }, resend, h("span", { class: "muted small" }, "Valid for 10 minutes")));
  function goCode() {
    emailForm.hidden = true; codeForm.hidden = false; steps.children[1].className = "on"; code.focus();
    // The link may have been confirmed in another tab of this browser: notice it and move on.
    every(async () => { try { const m = await api("/auth/me"); if (m.user) await boot(); } catch (e) {} }, 3000);
  }
  const pk = window.PublicKeyCredential && pkFlag.get() ? h("div", {}, btn("primary lg block", "fingerprint", "Sign in with a passkey", async () => { err.textContent = "";
    try { const o = await api("/auth/passkey/options", { method: "POST" });
      const cred = await navigator.credentials.get({ publicKey: pkOptions(o.options) });
      await api("/auth/passkey/verify", { json: { state: o.state, credential: pkCredential(cred) } }); await boot(); }
    catch (x) { err.textContent = pkError(x, "Passkey sign-in"); } }, { id: "pk-login" }),
    h("p", { class: "muted small", style: "text-align:center;margin:12px 0" }, "or use an emailed code")) : null;
  const point = (icon, t, d) => h("li", {}, h("span", { class: "pi" }, ic(icon)), h("div", {}, h("b", {}, t), h("span", { class: "muted" }, d)));
  show(h("div", { class: "hero" },
    h("section", { class: "pitch" }, h("h1", {}, "Find threats in your logs in minutes."),
      h("p", { class: "lead" }, "Upload Windows, Linux or application logs. SigmaLens runs Sigma detection rules and gives you a report with an ATT&CK map and a link you can share."),
      h("ul", { class: "points" },
        point("key", "No password", "Sign in with a one-time code or a link sent to your mailbox."),
        point("trash-can", "Your logs are not kept", "Raw files are erased from the server as soon as the report exists."),
        point("link", "One link per report", "Send the report to a colleague, with an optional password."))),
    h("section", { class: "card" }, h("h2", {}, "Sign in"), steps, pk, emailForm, codeForm, err,
      me && me.anon_mode ? h("p", { class: "small" }, h("a", { href: "#/", onclick: () => { me.anon = true; route(); } }, "Continue without an account")) : null)));
}

/* ---------- passkeys ---------- */
const b64u = {
  dec: s => Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/").padEnd(Math.ceil(s.length / 4) * 4, "=")), c => c.charCodeAt(0)).buffer,
  enc: buf => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, ""),
};
function pkOptions(o) {
  o.challenge = b64u.dec(o.challenge);
  if (o.user) o.user.id = b64u.dec(o.user.id);
  for (const k of ["excludeCredentials", "allowCredentials"]) if (o[k]) o[k] = o[k].map(c => Object.assign({}, c, { id: b64u.dec(c.id) }));
  return o;
}
// Browsers raise NotAllowedError for many different reasons (cancelled, timed out, refused by the passkey provider or
// extension, page not allowed), so name the error and say so instead of calling it a cancellation.
function pkError(x, what) {
  console.error("passkey", x);
  if (x && x.name === "NotAllowedError") return `${what} was cancelled, timed out or refused by your passkey provider (${x.message || "NotAllowedError"}). If you use a password manager extension, make sure it is allowed to handle passkeys on ${location.origin}.`;
  return x && x.name && x.name !== "Error" ? `${x.name}: ${x.message}` : (x && x.message) || "Passkey error";
}
function pkCredential(c) {
  const r = c.response, out = { id: c.id, rawId: b64u.enc(c.rawId), type: c.type, clientExtensionResults: {}, response: { clientDataJSON: b64u.enc(r.clientDataJSON) } };
  if (r.attestationObject) { out.response.attestationObject = b64u.enc(r.attestationObject); out.response.transports = r.getTransports ? r.getTransports() : []; }
  else { out.response.authenticatorData = b64u.enc(r.authenticatorData); out.response.signature = b64u.enc(r.signature); if (r.userHandle) out.response.userHandle = b64u.enc(r.userHandle); }
  return out;
}
const pkFlag = { get: () => { try { return (localStorage.getItem("sl_pk") || localStorage.getItem("ll_pk")) === "1"; } catch (e) { return false; } },
  set: on => { try { on ? localStorage.setItem("sl_pk", "1") : localStorage.removeItem("sl_pk"); } catch (e) {} } };

/* ---------- analyse ---------- */
const STAGES = { upload: "Waiting for files", queued: "Waiting for a free analyser", starting: "Starting", extract: "Unpacking archives", flatten: "Reading log files", load: "Loading events",
  match: "Running detection rules", report: "Building the report", purge: "Erasing your uploaded logs" };
const ENDED = ["done", "cancelled", "failed", "timed_out", "purge_failed"];
function stepper(n) { return h("div", { class: "stepper" }, ["Upload logs", "Analysis", "Report"].map((t, i) => h("div", { class: i + 1 === n ? "on" : i + 1 < n ? "done" : "" }, h("b", {}, i + 1 < n ? ic("check") : i + 1), t))); }

async function analyseView() {
  clearTimers(); renderShell(); skeleton();
  if (me.user && me.user.role === "viewer") return show(pageHead("Analyse logs"), notice("warn", "triangle-exclamation", h("b", {}, "Your account is read-only. "), "Viewers can open reports shared with them but cannot upload logs. Ask an administrator to change your role."));
  const rulesets = await api("/rulesets").catch(() => []);
  const nMine = (await api("/my-rules").catch(() => [])).filter(r => r.enabled).length;   // personal rules that will run
  const state = { sid: null, files: [], busy: 0, cancelled: false, bytes: 0, count: 0 };
  const lim = me.limits || {};
  const usage = h("div", { class: "usage", hidden: true }), usageBar = h("i");
  function drawUsage() {
    if (!lim.max_upload_bytes) return;
    const pct = Math.min(100, Math.round(100 * state.bytes / lim.max_upload_bytes));
    usage.hidden = !state.count; usageBar.style.setProperty("width", pct + "%");
    usage.className = "usage" + (pct >= 100 ? " full" : pct >= 80 ? " near" : "");
    usage.replaceChildren(h("div", { class: "row between" }, h("span", {}, ic(pct >= 80 ? "triangle-exclamation" : "gauge"), ` ${fmtBytes(state.bytes)} of ${fmtBytes(lim.max_upload_bytes)} used`, ` · ${state.count} of ${lim.max_files} files`),
      h("b", {}, pct >= 100 ? "Limit reached" : pct >= 80 ? `${pct}%: close to the limit` : pct + "%")), h("div", { class: "bar" }, usageBar));
  }
  const filesUl = h("ul", { class: "files" });
  const startBtn = h("button", { class: "btn primary lg", disabled: true, onclick: start }, ic("play"), "Start analysis");
  const msg = h("p", { class: "err", role: "alert" });
  const withMine = h("input", { type: "checkbox", checked: nMine > 0 }), mineRow = h("label", { class: "check", hidden: !nMine }, withMine, h("span", {}, `Also run my own rules (${nMine} enabled)`));
  const rs = h("select", { onchange: () => { mineRow.hidden = !nMine || rs.value === "mine"; } }, (new Set(rulesets.map(r => r.name)).size > 1 ? [h("option", { value: "all" }, "All rulesets (newest of each)")] : []).concat(rulesets.map(r => h("option", { value: r.id, selected: !!r.current }, `${r.name} ${String(r.version).slice(0, 10)} (${r.rule_count} rules)${r.current ? " - current" : ""}`))),
    nMine ? h("option", { value: "mine" }, `My rules only (${nMine})`) : null);
  const lvl = h("select", {}, ["informational", "low", "medium", "high", "critical"].map(l => h("option", { value: l }, l[0].toUpperCase() + l.slice(1))));
  const hasMail = !!(me.user && me.user.has_email), notify = h("input", { type: "checkbox", checked: hasMail && !!me.user.notify_done, disabled: !hasMail });
  const noPar = h("input", { type: "checkbox" }), allSrc = h("input", { type: "checkbox" }), custom = h("input", { type: "file", accept: ".yml,.yaml" });
  const refresh = () => { startBtn.disabled = !state.files.length || state.busy > 0; };
  async function ensure() {
    if (!state.sid) { const s = await api("/sessions", { method: "POST" }); Object.assign(state, { sid: s.session_id, link: s.report_link_token, chunk: s.limits.chunk_bytes }); }
    return state.sid;
  }
  async function upload(file) {
    const tooMany = lim.max_files && state.count + 1 > lim.max_files, tooBig = lim.max_upload_bytes && state.bytes + file.size > lim.max_upload_bytes;
    if (tooMany || tooBig) {   // refuse here, with the numbers, instead of failing half-way through the upload
      filesUl.append(h("li", { class: "file" }, ic("ban"), h("div", {}, h("div", { class: "nm" }, file.name), h("div", { class: "muted small" }, fmtBytes(file.size))),
        h("span", { class: "chip err" }, ic("xmark"), tooMany ? `Not added: the limit is ${lim.max_files} files` : `Not added: it would pass the ${fmtBytes(lim.max_upload_bytes)} limit (${fmtBytes(Math.max(0, lim.max_upload_bytes - state.bytes))} left)`)));
      return;
    }
    state.bytes += file.size; state.count++; drawUsage();
    const li = h("li", { class: "file" }, ic("file-lines"), h("div", {}, h("div", { class: "nm" }, file.name), h("div", { class: "muted small" }, fmtBytes(file.size)), h("div", { class: "bar" }, h("i"))), h("span", { class: "chip" }, "Uploading"));
    const bar = li.querySelector(".bar i"), chip = li.querySelector(".chip"); filesUl.append(li); state.busy++; refresh();
    try {
      const sid = await ensure();
      const u = await api(`/sessions/${sid}/uploads`, { json: { name: file.name, size: file.size } });
      const have = new Set((await api(`/sessions/${sid}/uploads/${u.upload_id}`)).received);
      for (let i = 0; i < u.chunks; i++) {
        if (!have.has(i)) await api(`/sessions/${sid}/uploads/${u.upload_id}/chunks/${i}`, { method: "PUT", body: file.slice(i * u.chunk_size, (i + 1) * u.chunk_size) });
        bar.style.width = Math.round(100 * (i + 1) / u.chunks) + "%";
      }
      const info = await api(`/sessions/${sid}/uploads/${u.upload_id}/complete`, { method: "POST" });
      chip.className = "chip ok"; chip.replaceChildren(ic("check"), info.archive ? `Archive (${info.archive})` : (info.format || "Unrecognised format") + (info.estimated_events ? `, ~${info.estimated_events.toLocaleString()} events` : ""));
      state.files.push(file.name);
    } catch (e) { chip.className = "chip err"; chip.replaceChildren(ic("xmark"), e.message); bar.style.background = "var(--err)"; state.bytes -= file.size; state.count--; drawUsage(); }
    state.busy--; refresh();
  }
  const input = h("input", { type: "file", multiple: true, hidden: true, onchange: e => { [...e.target.files].forEach(upload); e.target.value = ""; } });
  const drop = h("div", { class: "drop", tabindex: "0", role: "button", "aria-label": "Choose log files", onclick: () => input.click(), onkeydown: e => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); input.click(); } } },
    ic("cloud-arrow-up", "big"), h("h2", { style: "margin-bottom:6px" }, "Drop your logs here"), h("p", { class: "muted" }, "EVTX, JSON, CSV, XML, auditd or an archive (zip, 7z, tar, gz). Or click to browse."),
    lim.max_upload_bytes ? h("p", { class: "muted small" }, `Up to ${fmtBytes(lim.max_upload_bytes)} and ${lim.max_files} files per analysis. Archives may unpack to at most ${fmtBytes(lim.max_uncompressed_bytes)}.`) : null, input);
  ["dragover", "dragenter"].forEach(t => drop.addEventListener(t, e => { e.preventDefault(); drop.classList.add("over"); }));
  ["dragleave", "drop"].forEach(t => drop.addEventListener(t, e => { e.preventDefault(); drop.classList.remove("over"); }));
  drop.addEventListener("drop", e => [...e.dataTransfer.files].forEach(upload));

  async function start() {
    msg.textContent = ""; startBtn.disabled = true;
    try {
      if (custom.files[0]) await api(`/sessions/${state.sid}/rules`, { method: "POST", body: await custom.files[0].text(), headers: { "Content-Type": "text/plain" } });
      await api(`/sessions/${state.sid}/start`, { json: { ruleset_id: rs.value, min_level: lvl.value, no_parallel: noPar.checked, logsource_filter: !allSrc.checked, my_rules: withMine.checked && rs.value !== "mine" && nMine > 0, notify: me.user.has_email ? notify.checked : null } });
      progressView(state);
    } catch (e) { msg.textContent = e.message; refresh(); }
  }
  show(pageHead("Analyse logs", "Upload one or more files. Nothing is analysed until you press start."), stepper(1),
    me.user && me.user.passkeys === 0 && window.PublicKeyCredential ? h("div", { class: "notice tip" }, ic("fingerprint"), h("div", {}, "Faster sign-in next time: ", h("a", { href: "#/account" }, "add a passkey"), ".")) : null,
    notice("", "shield-halved", h("b", {}, "Your logs are not kept. "), `The raw files and the event database are erased when the analysis ends. Only the report stays, for ${rulesets.length ? "the retention period shown on it" : "a limited time"}.`),
    h("div", { class: "card" }, drop, usage, filesUl),
    h("div", { class: "card" }, h("details", { class: "opts" }, h("summary", {}, ic("chevron-right"), "Detection options", h("span", { class: "chip gray" }, "optional")),
      h("div", { class: "body grid g2" },
        h("label", { class: "field" }, h("span", {}, "Ruleset"), rs), h("label", { class: "field" }, h("span", {}, "Minimum rule level"), lvl),
        h("label", { class: "field" }, h("span", {}, "Extra Sigma rule (this analysis only)"), custom),
        h("div", {}, mineRow, nMine ? null : h("p", { class: "muted small" }, "You can also ", h("a", { href: "#/rules/new" }, "write your own rules"), " and run them here."), h("label", { class: "check" }, noPar, h("span", {}, "Disable parallel matching")),
          h("label", { class: "check" }, allSrc, h("span", {}, "Run rules for every platform, not only the one detected in your logs")))))),
    h("div", { class: "row" }, startBtn, h("label", { class: "check", style: "margin:0" }, notify, h("span", {}, hasMail ? "Email me when it is done" : "Email me when it is done (needs a code sign-in first, we do not have your address yet)"))), msg);
}

function progressView(state) {
  clearTimers(); renderShell();
  const bar = h("i"), stage = h("h2", {}, "Starting"), pct = h("span", { class: "chip" }, "0%"), extra = h("p", { class: "muted" });
  const cancel = btn("danger", "ban", "Cancel and erase", async () => { cancel.disabled = true; await api(`/sessions/${state.sid}/cancel`, { method: "POST" }).catch(() => {}); });
  show(pageHead("Analysing", "You can leave this page open. It updates by itself."), stepper(2),
    h("div", { class: "card" }, h("div", { class: "row between" }, stage, pct), h("div", { class: "bar big" }, bar), extra, h("div", { class: "row", style: "margin-top:14px" }, cancel)));
  const ev = new EventSource(`/api/v1/sessions/${state.sid}/events`);
  ev.onmessage = m => {
    const v = JSON.parse(m.data); stage.replaceChildren(ic("circle-notch", "fa-spin"), " ", STAGES[v.stage] || v.stage);
    bar.style.width = v.pct + "%"; pct.textContent = v.pct + "%";
    extra.textContent = [v.info && v.info.events ? `${v.info.events.toLocaleString()} events` : "", v.info && v.info.rules ? `${v.info.rules.toLocaleString()} rules` : "", v.info && v.info.detections != null ? `${v.info.detections} detections so far` : ""].filter(Boolean).join(" · ");
    if (ENDED.includes(v.status)) { ev.close(); doneView(state, v); }
  };
  ev.onerror = () => { extra.textContent = "Connection lost, retrying…"; };
}

function doneView(state, v) {
  renderShell();
  if (v.status !== "done" && v.status !== "purge_failed") {
    return show(pageHead("Analysis ended"), stepper(2), notice("err", "circle-xmark", h("b", {}, v.status === "cancelled" ? "Cancelled. " : "The analysis did not finish. "), "Your uploaded logs were erased. ", v.error ? `(${v.error})` : ""), h("a", { class: "btn primary", href: "/#/" }, ic("rotate-right"), "Start over"));
  }
  const rid = v.report_id, privateUrl = `${location.origin}/#/report/${rid}`;
  const linkArea = h("div");
  const mk = async pw => {
    try { const r = await api(`/reports/${rid}/share`, { json: pw ? { password: pw } : {} }); showLink(location.origin + r.path, r.password_protected); }
    catch (e) { toast(e.message); }
  };
  function showLink(url, locked) {
    linkArea.replaceChildren(h("p", { class: "muted small" }, "Anyone with this link can read the report", locked ? " (after entering the password)" : "", ". It is shown only now, so copy it."),
      h("div", { class: "linkbox" }, h("input", { value: url, readonly: true, "aria-label": "Share link", onfocus: e => e.target.select() }), btn("primary sm", "copy", "Copy", () => copy(url))));
  }
  const pw = h("input", { type: "password", placeholder: "Optional password (8+ characters)", minlength: 8, autocomplete: "new-password" });
  const shareBtn = btn("primary", "link", "Create a share link", () => { if (pw.value && pw.value.length < 8) return toast("Password needs 8 characters"); mk(pw.value); });
  if (state.link) showLink(`${location.origin}/s/${state.link}`, false);
  show(pageHead("Your report is ready"), stepper(3),
    h("div", { class: "card bigsuccess" }, h("div", { class: "icon-badge ok" }, ic("check")), h("h2", {}, "Analysis finished"),
      h("p", { class: "muted" }, v.status === "purge_failed" ? "Your logs could not be fully erased yet. The server retries automatically." : "Your uploaded logs and the event database have been erased from the server."),
      h("div", { class: "row", style: "justify-content:center" }, h("a", { class: "btn primary lg", href: "#/report/" + rid }, ic("file-shield"), "Open the report"), h("a", { class: "btn lg", href: "/#/" }, ic("plus"), "Analyse more"))),
    h("div", { class: "card" }, h("h2", {}, ic("link"), "Share this report"),
      h("p", { class: "muted small" }, "Only you can open the report from your account. Create a link to give access to someone else."),
      state.link ? null : h("div", { class: "row" }, h("div", { style: "flex:1;min-width:220px" }, pw), shareBtn),
      linkArea, h("p", { class: "small muted", style: "margin-top:12px" }, "Your own link (needs sign-in): ", h("a", { href: "#/report/" + rid }, privateUrl))));
}

/* ---------- reports ---------- */
async function reportsView() {
  clearTimers(); renderShell(); skeleton();
  const rows = await api("/reports");
  const status = r => r.status === "completed" ? h("span", { class: "chip ok" }, ic("check"), "Ready") : h("span", { class: "chip warn" }, ic("hourglass-half"), "Finishing");
  const exp = r => { const d = daysLeft(r.expires_at); return h("span", { class: "chip " + (d <= 7 ? "warn" : "gray") }, ic("clock"), d + " days left"); };
  const vis = r => r.visibility === "link" ? h("span", { class: "chip" }, ic("link"), "Link") : r.visibility === "org" ? h("span", { class: "chip" }, ic("users"), "Team") : h("span", { class: "chip gray" }, ic("lock"), "Private");
  const del = r => btn("danger sm", "trash", "Delete", async () => { if (confirm("Delete this report now? This cannot be undone.")) { await api("/reports/" + r.id, { method: "DELETE" }); reportsView(); } });
  const open = r => h("a", { class: "btn sm", href: "#/report/" + r.id }, ic("eye"), h("span", { class: "lbl" }, "Open"));
  const det = r => r.summary && r.summary.detections != null ? r.summary.detections : "-";
  const table = h("div", { class: "tablewrap rtable" }, h("table", {}, h("thead", {}, h("tr", {}, ["Created", "Detections", "Access", "Expires", "Status", ""].map(x => h("th", {}, x)))),
    h("tbody", {}, rows.map(r => h("tr", {}, h("td", {}, fmtDate(r.created_at)), h("td", {}, h("b", {}, det(r))), h("td", {}, vis(r)), h("td", {}, exp(r)), h("td", {}, status(r)), h("td", { class: "row", style: "justify-content:flex-end" }, open(r), del(r)))))));
  const cards = h("div", { class: "rcards" }, rows.map(r => h("div", { class: "card flat", style: "margin:0" }, h("div", { class: "row between" }, h("b", {}, fmtDate(r.created_at)), status(r)),
    h("p", { class: "muted", style: "margin:6px 0 10px" }, `${det(r)} detections`), h("div", { class: "row" }, vis(r), exp(r)), h("div", { class: "row", style: "margin-top:12px" }, open(r), del(r)))));
  show(pageHead("Reports", `Kept for ${rows.length ? "a limited time, then deleted automatically" : "a limited time after each analysis"}.`, h("a", { class: "btn primary", href: "/#/" }, ic("plus"), "New analysis")),
    h("div", { class: "card" }, rows.length ? [table, cards] : h("div", { class: "empty" }, ic("folder-open"), h("p", {}, "No reports yet."), h("a", { class: "btn primary", href: "/#/" }, "Analyse your first logs"))));
}

async function reportView(id) {
  clearTimers(); renderShell(); skeleton();
  const r = await api("/reports/" + id), base = `/api/v1/reports/${id}/files/`;
  const linkArea = h("span");
  const shareBtn = btn("", "link", "Share link", async () => {
    const pw = prompt("Optional password for the link (8+ characters, leave empty for none):", "");
    if (pw === null) return; if (pw && pw.length < 8) return toast("Password needs 8 characters");
    try { const s = await api(`/reports/${id}/share`, { json: pw ? { password: pw } : {} }); const url = location.origin + s.path; await copy(url, "Share link");
      linkArea.replaceChildren(h("span", { class: "chip ok" }, ic("link"), "Link created and copied")); } catch (e) { toast(e.message); }
  });
  const dl = h("div", { class: "menu" });
  const pop = h("div", { class: "pop", hidden: true }, [["report.html", "file-code", "HTML report"], ["report.json", "file-lines", "JSON"], ["detections.csv", "file-csv", "Detections (CSV)"], ["timeline.csv", "timeline", "Timeline (CSV)"], ["report.sarif", "bug", "SARIF"], ["attack-navigator-layer.json", "table-cells", "ATT&CK Navigator layer"]].map(([n, i, l]) => h("a", { href: base + n }, ic(i), l)));
  dl.append(btn("", "download", "Download", () => { pop.hidden = !pop.hidden; }, { "aria-haspopup": "true" }), pop);
  document.addEventListener("click", e => { if (!dl.contains(e.target)) pop.hidden = true; });
  show(pageHead("Report", `Created ${fmtDate(r.created_at)}`, h("span", { class: "chip " + (daysLeft(r.expires_at) <= 7 ? "warn" : "gray") }, ic("clock"), `Deleted on ${r.expires_at.slice(0, 10)}`), linkArea, shareBtn, dl, h("a", { class: "btn ghost", href: "#/reports" }, ic("arrow-left"), h("span", { class: "lbl" }, "All reports"))),
    h("iframe", { class: "rep", sandbox: "allow-scripts allow-downloads", src: `/api/v1/reports/${id}/view`, title: "Detection report" }));
}

/* ---------- account ---------- */
async function accountView() {
  clearTimers(); renderShell(); skeleton();
  const list = await api("/auth/passkeys"), tokens = await api("/auth/tokens"), err = h("p", { class: "err", role: "alert" });
  const name = h("input", { value: "This device", maxlength: 60, required: true });
  const add = h("form", { class: "row", onsubmit: async e => { e.preventDefault(); err.textContent = "";
    try { const o = await api("/auth/passkeys/register/options", { method: "POST" });
      const cred = await navigator.credentials.create({ publicKey: pkOptions(o.options) });
      await api("/auth/passkeys/register/verify", { json: { state: o.state, credential: pkCredential(cred), name: name.value } });
      pkFlag.set(true); me = await api("/auth/me"); toast("Passkey added"); accountView(); }
    catch (x) { err.textContent = pkError(x, "Passkey creation"); } } },
    h("div", { style: "flex:1;min-width:200px" }, name), h("button", { class: "btn primary" }, ic("plus"), "Add a passkey"));
  const pkRows = list.map(k => h("div", { class: "file", style: "grid-template-columns:auto 1fr auto" }, ic("fingerprint"), h("div", {}, h("div", { class: "nm" }, k.name), h("div", { class: "muted small" }, `Added ${k.created_at.slice(0, 10)} · last used ${k.last_used_at ? k.last_used_at.slice(0, 10) : "never"}`)),
    btn("danger sm", "trash", "Remove", async () => { if (confirm("Remove this passkey?")) { await api("/auth/passkeys/" + encodeURIComponent(k.id), { method: "DELETE" }); me = await api("/auth/me"); if (!me.user.passkeys) pkFlag.set(false); accountView(); } })));
  const tokName = h("input", { placeholder: "Token name, e.g. CI pipeline", maxlength: 80, required: true }), shown = h("div");
  const tokForm = h("form", { class: "row", onsubmit: async e => { e.preventDefault(); try { const t = await api("/auth/tokens", { json: { name: tokName.value } });
    shown.replaceChildren(notice("ok", "key", h("b", {}, "Copy it now, it is shown once."), h("div", { class: "linkbox", style: "margin-top:8px" }, h("input", { value: t.token, readonly: true }), btn("primary sm", "copy", "Copy", () => copy(t.token, "Token"))))); tokName.value = ""; } catch (x) { toast(x.message); } } },
    h("div", { style: "flex:1;min-width:200px" }, tokName), h("button", { class: "btn" }, ic("plus"), "Create token"));
  const tokRows = tokens.map(t => h("div", { class: "file", style: "grid-template-columns:auto 1fr auto" }, ic("key"), h("div", {}, h("div", { class: "nm" }, t.name), h("div", { class: "muted small" }, `Created ${t.created_at.slice(0, 10)} · last used ${t.last_used ? t.last_used.slice(0, 10) : "never"}`)),
    btn("danger sm", "trash", "Revoke", async () => { await api("/auth/tokens/" + t.id, { method: "DELETE" }); accountView(); })));
  show(pageHead("Account", "Your email address is stored encrypted and is visible only to administrators."),
    h("div", { class: "card" }, h("h2", {}, ic("fingerprint"), "Passkeys"), h("p", { class: "muted" }, "Sign in with your fingerprint, face or device PIN. A passkey holds no personal data."),
      list.length ? h("ul", { class: "files", style: "margin:0 0 16px" }, pkRows.map(r => h("li", {}, r))) : null,
      window.PublicKeyCredential ? add : h("p", { class: "muted" }, "This browser does not support passkeys."), err),
    h("div", { class: "card" }, h("h2", {}, ic("bell"), "Email notifications"),
      me.user.has_email ? null : notice("warn", "triangle-exclamation", "We do not have your email address yet. Sign out and sign in again with an emailed code, then these settings can be used."),
      ...[["notify_done", "Tell me when an analysis finishes", "A short message with a link to the report. It never contains your log data."],
          ["notify_expiry", `Remind me before a report is deleted${me.limits && me.limits.expiry_reminder_days ? ` (${me.limits.expiry_reminder_days} days ahead)` : ""}`, `Reports are removed automatically after ${me.limits ? me.limits.retention_days : 90} days.`]].map(([key, label, hint]) => {
        const c = h("input", { type: "checkbox", checked: !!me.user[key], disabled: !me.user.has_email, onchange: async () => { try { await api("/auth/prefs", { method: "PATCH", json: { [key]: c.checked } }); me.user[key] = c.checked; toast("Saved"); } catch (e) { c.checked = !c.checked; toast(e.message); } } });
        return h("div", { class: "row between", style: "padding:10px 0;border-top:1px solid var(--line)" }, h("div", {}, h("b", {}, label), h("div", { class: "muted small" }, hint)), h("label", { class: "switch" }, c, h("span")));
      })),
    me.user.api_tokens ? h("div", { class: "card" }, h("h2", {}, ic("terminal"), "API tokens"), h("p", { class: "muted" }, "For scripts and the command line client. See ", h("a", { href: "/api/v1/docs" }, "the API docs"), "."),
      tokRows.length ? h("ul", { class: "files", style: "margin:0 0 16px" }, tokRows.map(r => h("li", {}, r))) : null, tokForm, shown) : null);
}

/* ---------- rule catalogue ---------- */
const catState = { dataset: "sigmahq", q: "", level: "", tactic: "", product: "", status: "", technique: "" };
const LEVEL_CHIP = { critical: "err", high: "err", medium: "warn", low: "", informational: "gray" };
const nice = s => (s || "").replace(/[_-]/g, " ").replace(/^./, c => c.toUpperCase());
const levelChip = l => h("span", { class: "chip " + (LEVEL_CHIP[l] ?? "gray") }, nice(l));
const mitreUrl = t => "https://attack.mitre.org/techniques/" + t.replace(".", "/") + "/";
const techChip = t => h("a", { class: "chip", href: mitreUrl(t), target: "_blank", rel: "noopener noreferrer", title: "Open in MITRE ATT&CK" }, t);
const canWrite = () => me && me.user && me.user.role !== "viewer";
const kindChip = r => r.kind === "correlation" ? h("span", { class: "chip", title: "Counts or sequences matches of other rules over time" }, ic("diagram-project"), "Correlation") : null;
const srcChip = r => r.src === "mine" ? h("span", { class: "chip ok" }, ic("user"), "Mine") : r.src === "hayabusa" ? h("span", { class: "chip gray" }, ic("feather"), "Hayabusa") : h("span", { class: "chip gray" }, ic("book"), "SigmaHQ");
const ruleHref = r => `#/rule/${r.src}/${r.rs || "-"}/${encodeURIComponent(r.id)}`;

async function rulesView() {
  clearTimers(); renderShell(); skeleton();
  const holder = h("div"), summary = h("p", { class: "muted small" }), seg = h("div", { class: "seg", role: "tablist", "aria-label": "Rule dataset" });
  let items = [], total = 0, facets = null, loading = 0, meta = null;
  const q = h("input", { type: "search", placeholder: "Search title, description, technique (T1059), tag, author…", value: catState.q, "aria-label": "Search rules" });
  const sel = (key, label, opts) => { const s = h("select", { "aria-label": label, onchange: () => { catState[key] = s.value; fetchPage(0); } },
    h("option", { value: "" }, label), opts.map(([v, n]) => h("option", { value: v, selected: catState[key] === v }, `${nice(v)} (${n})`))); return s; };
  const filters = h("div", { class: "row", style: "margin-top:12px" });
  const more = btn("", "angles-down", "Show more", () => fetchPage(items.length), { hidden: true });
  function drawSeg() {
    const tabs = [["sigmahq", "book", "Latest SigmaHQ", meta && meta.sigmahq ? meta.sigmahq.rule_count.toLocaleString() : "-"], ["hayabusa", "feather", "Hayabusa", meta && meta.hayabusa ? meta.hayabusa.rule_count.toLocaleString() : "-"], ["mine", "user", "My rules", meta ? meta.mine : 0], ["all", "layer-group", "All", ""]];
    seg.replaceChildren(...tabs.map(([k, i, l, n]) => h("button", { type: "button", role: "tab", class: catState.dataset === k ? "on" : "", "aria-selected": catState.dataset === k ? "true" : "false",
      onclick: () => { if (catState.dataset !== k) { catState.dataset = k; facets = null; fetchPage(0); } } }, ic(i), l, n !== "" ? h("span", { class: "count" }, n) : null)));
  }
  async function fetchPage(offset) {
    const mine = ++loading, p = new URLSearchParams({ offset, limit: 50, dataset: catState.dataset });
    for (const k of ["q", "level", "tactic", "product", "status", "technique"]) if (catState[k]) p.set(k, catState[k]);
    let r; try { r = await api("/catalogue?" + p); } catch (e) { holder.replaceChildren(notice("err", "circle-xmark", e.message)); return; }
    if (mine !== loading) return;   // a newer search superseded this one
    items = offset ? items.concat(r.items) : r.items; total = r.total; meta = r;
    if (!facets) { facets = r.facets; buildFilters(); }
    drawSeg(); draw(r);
  }
  function buildFilters() {
    filters.replaceChildren(sel("level", "Any level", Object.entries(facets.level)), sel("tactic", "Any tactic", Object.entries(facets.tactic)), sel("product", "Any platform", Object.entries(facets.product)), sel("status", "Any status", Object.entries(facets.status)),
      btn("ghost sm", "xmark", "Reset", () => { Object.assign(catState, { q: "", level: "", tactic: "", product: "", status: "", technique: "" }); q.value = ""; buildFilters(); fetchPage(0); }));
  }
  const where = r => [r.product, r.category || r.service].filter(Boolean).join(" / ") || "-";
  const toggle = r => { const c = h("input", { type: "checkbox", checked: r.enabled, "aria-label": "Run this rule in my analyses", title: "Run this rule in my analyses",
    onchange: async () => { try { await api("/my-rules/" + r.id, { method: "PATCH", json: { enabled: c.checked } }); r.enabled = c.checked; } catch (e) { c.checked = !c.checked; toast(e.message); } } }); return h("label", { class: "switch" }, c, h("span")); };
  function draw(r) {
    const filtered = catState.q || catState.level || catState.tactic || catState.product || catState.status;
    summary.textContent = total ? `${total.toLocaleString()} of ${r.all.toLocaleString()} rules` + (filtered ? " match" : "") : "";
    more.hidden = items.length >= total;
    if (!items.length) {
      const none = catState.dataset === "mine" && !filtered;
      return holder.replaceChildren(h("div", { class: "empty card" }, ic(none ? "pen-to-square" : "magnifying-glass"),
        h("p", {}, none ? "You have not written any rule yet." : catState.dataset === "sigmahq" && !r.sigmahq ? "No SigmaHQ ruleset is installed." : catState.dataset === "hayabusa" && !r.hayabusa ? "No Hayabusa ruleset is installed." : "No rule matches these filters."),
        none && canWrite() ? h("a", { class: "btn primary", href: "#/rules/new" }, ic("plus"), "Write your first rule") : null));
    }
    const techs = r2 => h("span", { class: "row", style: "gap:6px" }, r2.techniques.slice(0, 4).map(techChip), r2.techniques.length > 4 ? h("span", { class: "muted small" }, "+" + (r2.techniques.length - 4)) : null);
    holder.replaceChildren(
      h("div", { class: "tablewrap rtable" }, h("table", {}, h("thead", {}, h("tr", {}, ["Level", "Rule", "ATT&CK", "Log source", "Source", ""].map(x => h("th", {}, x)))),
        h("tbody", {}, items.map(r2 => h("tr", {}, h("td", {}, levelChip(r2.level)), h("td", { style: "min-width:260px;max-width:480px" }, h("a", { href: ruleHref(r2) }, h("b", {}, r2.title)), " ", kindChip(r2), h("div", { class: "muted small" }, r2.description.slice(0, 140))),
          h("td", {}, techs(r2), r2.tactics.length ? h("div", { class: "muted small" }, r2.tactics.map(nice).join(", ")) : null), h("td", {}, where(r2)), h("td", {}, srcChip(r2)),
          h("td", {}, r2.src === "mine" ? h("div", { class: "row", style: "justify-content:flex-end;flex-wrap:nowrap" }, toggle(r2), h("a", { class: "btn sm", href: "#/rules/edit/" + r2.id }, ic("pen"))) : null)))))),
      h("div", { class: "rcards" }, items.map(r2 => h("div", { class: "card flat", style: "margin:0" }, h("div", { class: "row between" }, h("span", { class: "row" }, levelChip(r2.level), srcChip(r2)), r2.src === "mine" ? toggle(r2) : null),
        h("a", { href: ruleHref(r2), style: "display:block;margin:8px 0 4px;color:inherit;text-decoration:none" }, h("b", {}, r2.title)), h("div", { class: "muted small" }, where(r2), " ", kindChip(r2)), h("div", { style: "margin-top:8px" }, techs(r2))))));
  }
  let t; q.addEventListener("input", () => { clearTimeout(t); t = setTimeout(() => { catState.q = q.value.trim(); fetchPage(0); }, 250); });
  show(pageHead("Rule catalogue", "The detection rules the analyser can run: the latest SigmaHQ and Hayabusa rules and the rules you wrote yourself.", canWrite() ? h("a", { class: "btn primary", href: "#/rules/new" }, ic("plus"), "New rule") : null),
    seg, h("div", { class: "card" }, q, filters), summary, holder, h("div", { class: "row", style: "justify-content:center;margin-top:16px" }, more));
  fetchPage(0);
}

async function ruleView(src, rs, id) {
  clearTimers(); renderShell(); skeleton();
  const r = await api(`/catalogue/item?src=${encodeURIComponent(src)}&id=${encodeURIComponent(id)}` + (rs && rs !== "-" ? `&rs=${encodeURIComponent(rs)}` : ""));
  const mine = r.src === "mine";
  const del = btn("danger", "trash", "Delete", async () => { if (confirm("Delete this rule? It will no longer run in your analyses.")) { await api("/my-rules/" + r.id, { method: "DELETE" }); catState.dataset = "mine"; location.hash = "#/rules"; } });
  show(pageHead(r.title, `${r.ruleset} ${String(r.ruleset_version).slice(0, 10)}`, mine ? [h("a", { class: "btn", href: "#/rules/edit/" + r.id }, ic("pen"), "Edit"), del] : null, h("a", { class: "btn", href: "#/rules" }, ic("arrow-left"), "Catalogue")),
    h("div", { class: "row", style: "margin-bottom:16px" }, levelChip(r.level), h("span", { class: "chip gray" }, r.status), kindChip(r), mine ? h("span", { class: "chip ok" }, ic("user"), "Mine") : null, r.product ? h("span", { class: "chip gray" }, ic("desktop"), r.product) : null,
      r.category || r.service ? h("span", { class: "chip gray" }, r.category || r.service) : null, r.techniques.map(techChip), r.tactics.map(t => h("span", { class: "chip gray" }, nice(t)))),
    h("div", { class: "grid g2" },
      h("div", { class: "card" }, h("h2", {}, ic("circle-info"), "About"), h("p", {}, r.description || "No description."),
        kv([["Rule id", h("span", { class: "mono small" }, r.id)], ["Author", r.author || "-"], ["Created", r.date || "-"], ["Modified", r.modified || "-"]])),
      h("div", { class: "card" }, h("h2", {}, ic("triangle-exclamation"), "Known false positives"), r.falsepositives.length ? h("ul", {}, r.falsepositives.map(f => h("li", {}, f))) : h("p", { class: "muted" }, "None listed."),
        h("h2", { style: "margin-top:18px" }, ic("link"), "References"), r.references.length ? h("ul", {}, r.references.map(u => h("li", { style: "word-break:break-all" }, h("a", { href: u, target: "_blank", rel: "noopener noreferrer" }, u)))) : h("p", { class: "muted" }, "None listed."))),
    h("div", { class: "card" }, h("div", { class: "row between" }, h("h2", { style: "margin:0" }, ic("code"), "Rule (Sigma YAML)"), btn("sm", "copy", "Copy", () => copy(r.yaml, "Rule"))), h("pre", { class: "code" }, r.yaml)));
}

/* ---------- rule editor: a form that writes Sigma YAML, or the YAML itself ---------- */
const OPS = [["equals", "is exactly", ""], ["contains", "contains", "|contains"], ["startswith", "starts with", "|startswith"], ["endswith", "ends with", "|endswith"], ["re", "matches regex", "|re"]];
const FIELD_HINTS = ["Image", "CommandLine", "ParentImage", "ParentCommandLine", "OriginalFileName", "User", "EventID", "Channel", "TargetFilename", "TargetObject", "Details", "ImageLoaded", "DestinationIp", "DestinationPort", "QueryName", "CurrentDirectory", "Hashes", "Computer"];
const yq = s => "'" + String(s).replace(/[\r\n]+/g, " ").replace(/'/g, "''") + "'";   // YAML single-quoted scalar
function tagList(s) {
  return [...new Set(s.split(/[\s,]+/).filter(Boolean).map(t => t.toLowerCase()).map(t => t.startsWith("attack.") ? t : /^t\d{4}(\.\d{3})?$/.test(t) ? "attack." + t : "attack." + t.replace(/[\s_]/g, "-")))];
}
function formToYaml(f) {
  const L = [`title: ${yq(f.title.trim())}`];
  if (f.description.trim()) L.push(`description: ${yq(f.description.trim())}`);
  L.push(`status: ${f.status}`, `level: ${f.level}`);
  const tags = tagList(f.tags); if (tags.length) L.push("tags:", ...tags.map(t => `    - ${t}`));
  L.push("logsource:"); for (const k of ["product", "category", "service"]) if (f[k].trim()) L.push(`    ${k}: ${yq(f[k].trim())}`);
  const conds = f.conds.filter(c => c.field.trim() && c.values.trim());
  L.push("detection:");
  conds.forEach((c, i) => {
    const vals = c.values.split(/\r?\n/).map(v => v.trim()).filter(Boolean), op = OPS.find(o => o[0] === c.op)[2];
    L.push(`    sel${i + 1}:`, vals.length === 1 ? `        ${c.field.trim()}${op}: ${yq(vals[0])}` : [`        ${c.field.trim()}${op}:`, ...vals.map(v => `            - ${yq(v)}`)].join("\n"));
  });
  L.push(`    condition: ${conds.length <= 1 ? "sel1" : f.logic === "all" ? "all of sel*" : "1 of sel*"}`);
  if (f.fp.trim()) L.push("falsepositives:", ...f.fp.split(/\r?\n/).map(v => v.trim()).filter(Boolean).map(v => `    - ${yq(v)}`));
  return L.join("\n") + "\n";
}

async function ruleEditor(id) {
  clearTimers(); renderShell(); skeleton();
  if (!canWrite()) return show(pageHead("New rule"), notice("warn", "triangle-exclamation", "Viewers cannot write rules."));
  const f = { title: "", description: "", level: "medium", status: "experimental", tags: "", product: "windows", category: "process_creation", service: "", logic: "any", fp: "",
    conds: [{ field: "Image", op: "endswith", values: "" }] };
  let mode = "form", yamlText = "";
  if (id) { const row = await api("/my-rules/" + id); yamlText = row.yaml; mode = "yaml"; }
  const out = h("div"), sample = h("textarea", { rows: 6, placeholder: "Optional: paste one or more events as JSON to see whether the rule matches them", spellcheck: "false", class: "mono" });
  const ta = h("textarea", { rows: 22, spellcheck: "false", class: "mono", "aria-label": "Sigma rule YAML", oninput: () => { yamlText = ta.value; } });
  const formBox = h("div"), yamlBox = h("div");
  const input = (key, label, attrs) => { const i = h("input", Object.assign({ value: f[key], oninput: () => { f[key] = i.value; } }, attrs || {})); return h("label", { class: "field" }, h("span", {}, label), i); };
  const select = (key, label, opts) => { const s = h("select", { onchange: () => { f[key] = s.value; } }, opts.map(o => h("option", { value: o, selected: f[key] === o }, o))); return h("label", { class: "field" }, h("span", {}, label), s); };
  const dl = h("datalist", { id: "fields" }, FIELD_HINTS.map(x => h("option", { value: x })));
  const condBox = h("div", { class: "conds" });
  function drawConds() {
    condBox.replaceChildren(...f.conds.map((c, i) => {
      const field = h("input", { list: "fields", value: c.field, placeholder: "Field, e.g. CommandLine", "aria-label": "Field", oninput: () => { c.field = field.value; } });
      const op = h("select", { "aria-label": "Operator", onchange: () => { c.op = op.value; } }, OPS.map(o => h("option", { value: o[0], selected: c.op === o[0] }, o[1])));
      const vals = h("textarea", { rows: 2, placeholder: "Value (one per line, any of them matches)", "aria-label": "Values", oninput: () => { c.values = vals.value; } }, c.values);
      return h("div", { class: "cond" }, field, op, vals, f.conds.length > 1 ? btn("ghost sm danger", "trash", null, () => { f.conds.splice(i, 1); drawConds(); }, { "aria-label": "Remove condition" }) : h("span"));
    }));
  }
  drawConds();
  const logic = h("select", { "aria-label": "How conditions combine", onchange: () => { f.logic = logic.value; } }, [["any", "Match when ANY condition is true"], ["all", "Match when ALL conditions are true"]].map(([v, l]) => h("option", { value: v, selected: f.logic === v }, l)));
  formBox.append(dl, h("div", { class: "grid g2" }, input("title", "Title", { placeholder: "Suspicious mshta launch", maxlength: 200 }), select("level", "Level", ["informational", "low", "medium", "high", "critical"])),
    h("label", { class: "field" }, h("span", {}, "Description"), (() => { const t = h("textarea", { rows: 2, placeholder: "What does it detect and why does it matter?", oninput: () => { f.description = t.value; } }, f.description); return t; })()),
    h("div", { class: "grid g2" }, input("tags", "ATT&CK tags", { placeholder: "T1218.005, defense-evasion" }), select("status", "Status", ["experimental", "test", "stable"])),
    h("h3", { style: "margin-top:8px" }, "Log source"), h("div", { class: "grid g4" }, input("product", "Product", { placeholder: "windows" }), input("category", "Category", { placeholder: "process_creation" }), input("service", "Service (optional)", { placeholder: "security" })),
    h("h3", {}, "Detection"), condBox, h("div", { class: "row", style: "margin:6px 0 14px" }, btn("sm", "plus", "Add condition", () => { f.conds.push({ field: "", op: "contains", values: "" }); drawConds(); }), logic),
    h("label", { class: "field" }, h("span", {}, "Known false positives (one per line, optional)"), (() => { const t = h("textarea", { rows: 2, oninput: () => { f.fp = t.value; } }, f.fp); return t; })()));
  const modeBar = h("div", { class: "seg" });
  function drawMode() {
    formBox.hidden = mode !== "form"; yamlBox.hidden = mode !== "yaml"; ta.value = yamlText;
    modeBar.replaceChildren(h("button", { type: "button", class: mode === "form" ? "on" : "", disabled: !!id, onclick: () => { if (!id && mode !== "form") { if (!confirm("Go back to the form? Changes made in the YAML are discarded.")) return; mode = "form"; drawMode(); } } }, ic("list-check"), "Form"),
      h("button", { type: "button", class: mode === "yaml" ? "on" : "", onclick: () => { if (mode !== "yaml") { yamlText = formToYaml(f); mode = "yaml"; drawMode(); } } }, ic("code"), "YAML"));
  }
  const TEMPLATES = { detection: formToYaml(f), correlation: `title: Failed logins\nname: failed_logins\nlogsource:\n    product: windows\n    service: security\ndetection:\n    sel:\n        EventID: '4625'\n    condition: sel\n---\ntitle: Many failed logins for one account\ndescription: Five or more failed logins for the same account within ten minutes.\nstatus: experimental\nlevel: high\ntags:\n    - attack.credential-access\n    - attack.t1110\ncorrelation:\n    type: event_count\n    rules:\n        - failed_logins\n    group-by:\n        - TargetUserName\n    timespan: 10m\n    condition:\n        gte: 5\n` };
  yamlBox.append(!id ? h("div", { class: "row", style: "margin-bottom:10px" }, h("span", { class: "muted small" }, "Start from:"), btn("sm", "bullseye", "Detection", () => { yamlText = formToYaml(f); drawMode(); }), btn("sm", "diagram-project", "Correlation (count events over time)", () => { yamlText = TEMPLATES.correlation; drawMode(); })) : null,
    h("p", { class: "muted small" }, "Sigma rule in YAML. ", h("a", { href: "https://sigmahq.io/docs/basics/rules.html", target: "_blank", rel: "noopener noreferrer" }, "Rule format"), "."), ta);
  const current = () => mode === "form" ? formToYaml(f) : yamlText;
  async function check() {
    out.replaceChildren(h("div", { class: "skel", style: "height:60px" }));
    let r; try { r = await api("/my-rules/check", { json: { yaml: current(), sample: sample.value } }); } catch (e) { return out.replaceChildren(notice("err", "circle-xmark", e.message)); }
    const parts = [];
    if (r.errors.length) parts.push(notice("err", "circle-xmark", h("b", {}, "This rule cannot be used yet"), h("ul", {}, r.errors.map(e => h("li", {}, e)))));
    if (r.ok) {
      parts.push(notice("ok", "circle-check", h("b", {}, "The rule is valid. "), `It is converted to SQL and can run in an analysis. Level: ${r.level}.`, r.techniques.length ? h("span", {}, " ATT&CK: ", r.techniques.map(techChip)) : null));
      if (r.test && r.test.error) parts.push(notice("err", "circle-xmark", r.test.error));
      else if (r.test && r.test.kind === "correlation") parts.push(notice(r.test.alert_count ? "ok" : "warn", r.test.alert_count ? "bullseye" : "circle-question", r.test.alert_count
        ? h("span", {}, h("b", {}, `${r.test.alert_count} alert${r.test.alert_count > 1 ? "s" : ""} in ${r.test.events} sample events`), ": ", r.test.alerts.map(a => `${Object.values(a.group).join(", ") || "all events"} (${a.events} events)`).join("; "), ".")
        : h("span", {}, h("b", {}, `No alert in ${r.test.events} sample events.`), " The sample needs enough matching events, close enough in time, with a time field such as SystemTime.")));
      else if (r.test) parts.push(notice(r.test.matched.length ? "ok" : "warn", r.test.matched.length ? "bullseye" : "circle-question", r.test.matched.length
        ? h("span", {}, h("b", {}, `Matched ${r.test.matched.length} of ${r.test.events} sample events`), ` (event ${r.test.matched.join(", ")}).`) : h("span", {}, h("b", {}, `Matched 0 of ${r.test.events} sample events.`), " Check the values and the fields listed below.")));
      else if (!sample.value.trim()) { sample.value = JSON.stringify(Object.fromEntries(r.fields.map(k => [k, k === "EventID" ? "1" : k === "Channel" ? "Microsoft-Windows-Sysmon/Operational" : ""])), null, 1);
        parts.push(notice("", "vial", "To test it, edit the template event we put in the sample box below so it looks like a real event, then check again.")); }
      parts.push(h("details", { class: "opts" }, h("summary", {}, ic("chevron-right"), "Generated SQL and fields"), h("div", { class: "body" }, kv([["Fields used", r.fields.join(", ") || "none"], ["Log source", Object.entries(r.logsource).map(([k, v]) => `${k}: ${v}`).join(", ")]]), h("pre", { class: "code" }, r.sql))));
    }
    if (r.warnings.length) parts.push(notice("warn", "triangle-exclamation", h("ul", { style: "margin:0;padding-left:18px" }, r.warnings.map(w => h("li", {}, w)))));
    out.replaceChildren(...parts);
  }
  const save = h("button", { class: "btn primary", type: "button", onclick: async () => {
    save.disabled = true;
    try { if (id) await api("/my-rules/" + id, { method: "PUT", json: { yaml: current() } }); else await api("/my-rules", { json: { yaml: current() } });
      toast("Rule saved"); catState.dataset = "mine"; location.hash = "#/rules"; }
    catch (e) { out.replaceChildren(notice("err", "circle-xmark", e.message)); } finally { save.disabled = false; } } }, ic("floppy-disk"), "Save rule");
  show(pageHead(id ? "Edit rule" : "New rule", "Your rules are private. Once saved they can run in your analyses.", h("a", { class: "btn", href: "#/rules" }, ic("arrow-left"), "Cancel")),
    h("div", { class: "card" }, modeBar, formBox, yamlBox),
    h("div", { class: "card" }, h("h2", {}, ic("vial"), "Test it"), h("p", { class: "muted small" }, "Optional. Paste events as JSON (one object, an array, or one per line) to check that the rule matches what you expect. Sample events are not stored."), sample,
      h("div", { class: "row", style: "margin-top:12px" }, btn("", "list-check", "Check rule", check), save), h("div", { style: "margin-top:14px" }, out)));
  drawMode();
}

/* ---------- admin ---------- */
const TABS = [["overview", "gauge-high", "Overview"], ["users", "users", "Users"], ["jobs", "list-check", "Jobs"], ["rulesets", "book", "Rulesets"], ["system", "server", "System"], ["audit", "clipboard-list", "Audit log"]];
async function adminView() {
  clearTimers(); renderShell();
  if (!me.user || me.user.role !== "admin") { location.href = "/"; return; }
  const [tab, sub] = (location.hash.slice(1) || "overview").split("/"), body = h("div");
  show(pageHead("Administration", "Application, database and queue health. Log content is never shown. Account email addresses appear on the Users tab only.", btn("", "rotate", "Refresh", () => adminView())),
    h("div", { class: "tabs", role: "tablist" }, TABS.map(([k, i, l]) => h("button", { class: tab === k ? "on" : "", role: "tab", onclick: () => { location.hash = k; } }, ic(i), l))), body);
  body.append(h("div", { class: "skel" }));
  try {
    if (tab === "users") return body.replaceChildren(...await adminUsers());
    if (tab === "audit") return body.replaceChildren(...await adminAudit());
    if (tab === "rulesets") return body.replaceChildren(...await adminRulesets(sub ? decodeURIComponent(sub) : ""));
    const o = await api("/admin/overview");
    body.replaceChildren(...(tab === "jobs" ? adminJobs(o) : tab === "system" ? adminSystem(o) : adminOverview(o)));
    if (tab === "overview" || tab === "jobs") every(async () => { try { const n = await api("/admin/overview"); body.replaceChildren(...(tab === "jobs" ? adminJobs(n) : adminOverview(n))); } catch (e) {} }, 15000);
  } catch (e) { body.replaceChildren(notice("err", "circle-xmark", e.message)); }
}
const stat = (icon, v, l, chip) => h("div", { class: "stat" }, h("div", { class: "ic" }, ic(icon)), h("div", { class: "v" }, v), h("div", { class: "l" }, l, chip ? [" ", chip] : null));
const kv = pairs => h("dl", { class: "kv" }, pairs.filter(Boolean).flatMap(([k, v]) => [h("dt", {}, k), h("dd", {}, v)]));
const yn = (b, y, n) => h("span", {}, h("span", { class: "dot " + (b ? "ok" : "err") }), b ? y : n);
function adminOverview(o) {
  const max = Math.max(1, ...o.reports.per_day.map(d => d.count));
  return [
    o.warnings.length ? h("div", {}, o.warnings.map(w => notice("warn", "triangle-exclamation", w))) : notice("ok", "circle-check", "Everything looks healthy."),
    h("div", { class: "grid g4", style: "margin-bottom:18px" },
      stat("heart-pulse", o.worker.alive ? "Alive" : "Down", "Worker", o.worker.heartbeat_age_seconds != null ? h("span", { class: "muted small" }, fmtDur(o.worker.heartbeat_age_seconds) + " ago") : null),
      stat("hourglass-half", o.jobs.queue_depth, "Queued analyses", o.jobs.oldest_queued_seconds ? h("span", { class: "muted small" }, "oldest " + fmtDur(o.jobs.oldest_queued_seconds)) : null),
      stat("file-shield", (o.reports.by_status.completed || 0).toLocaleString(), "Reports stored", h("span", { class: "muted small" }, fmtBytes(o.reports.bytes))),
      stat("users", Object.values(o.users.by_role).reduce((a, b) => a + b, 0), "Accounts", h("span", { class: "muted small" }, o.users.active_logins + " signed in")),
      stat("database", fmtBytes(o.database.size_bytes), "Metadata database"),
      stat("hard-drive", fmtBytes(o.storage.disk_free), "Disk free", h("span", { class: "muted small" }, "of " + fmtBytes(o.storage.disk_total))),
      stat("broom", o.storage.sessions_dirs, "Upload folders on disk", o.storage.sessions_dirs ? h("span", { class: "chip warn" }, "should be 0 when idle") : h("span", { class: "chip ok" }, "clean")),
      stat("clock", fmtDur(o.app.uptime_seconds), "Web uptime")),
    h("div", { class: "grid g2" },
      h("div", { class: "card" }, h("h2", {}, ic("chart-column"), "Reports per day (14 days)"),
        h("div", { class: "spark", role: "img", "aria-label": "Reports per day" }, o.reports.per_day.map(d => h("div", { style: `height:${Math.max(3, 100 * d.count / max)}%`, title: `${d.day}: ${d.count}` }))),
        h("div", { class: "sparklabels" }, h("span", {}, o.reports.per_day[0].day.slice(5)), h("span", {}, "today"))),
      h("div", { class: "card" }, h("h2", {}, ic("traffic-light"), "Status"), kv([
        ["Mail", yn(o.mail.configured, o.mail.backend === "dev" ? "dev outbox" : `${o.mail.host}:${o.mail.port}`, "not configured")],
        ["Encryption", yn(o.app.encryption, "reports encrypted at rest", "OFF")], ["Secure cookies", yn(o.app.secure_cookies, "yes", "no")],
        ["Purge failures", yn(!o.jobs.purge_failed, "none", o.jobs.purge_failed + " sessions")], ["Reports expiring in 7 days", o.reports.expiring_7d], ["Shared by link", o.reports.shared],
        ["Last janitor run", o.worker.janitor ? `${fmtDate(o.worker.janitor.at)} (${o.worker.janitor.expired} expired, ${o.worker.janitor.orphans} orphans)` : "not yet"]]))),
  ];
}
function jobChip(s) { const k = s === "done" ? "ok" : s === "running" || s === "queued" ? "" : "err"; return h("span", { class: "chip " + k }, s); }
function adminJobs(o) {
  return [h("div", { class: "grid g4", style: "margin-bottom:18px" }, ["queued", "running", "done", "failed", "cancelled", "timed_out", "purge_failed"].map(k => stat("list-check", o.jobs.by_status[k] || 0, k.replace("_", " ")))),
    h("div", { class: "card" }, h("h2", {}, ic("clock-rotate-left"), "Recent analyses"), o.jobs.recent.length ? h("div", { class: "tablewrap" }, h("table", {}, h("thead", {}, h("tr", {}, ["Job", "Status", "Stage", "Started", "Finished", "Error"].map(x => h("th", {}, x)))),
      h("tbody", {}, o.jobs.recent.map(j => h("tr", {}, h("td", { class: "mono" }, j.id), h("td", {}, jobChip(j.status)), h("td", {}, (STAGES[j.stage] || j.stage) + (j.status === "running" ? ` (${j.pct}%)` : "")), h("td", {}, fmtDate(j.created_at)), h("td", {}, fmtDate(j.finished_at)), h("td", { class: "err" }, j.error || "")))))) : h("div", { class: "empty" }, "No analyses yet."))];
}
function adminSystem(o) {
  const t = o.database.tables, a = o.app, L = a.limits;
  return [h("div", { class: "grid g2" },
    h("div", { class: "card" }, h("h2", {}, ic("cube"), "Application"), kv([["Version", a.version], ["Python", a.python], ["Platform", a.platform], ["SQLite", a.sqlite], ["Started", fmtDate(a.started_at)], ["Public URL", a.public_url],
      ["Anonymous mode", a.anon_mode ? "on" : "off"], ["API tokens", ({ on: "available to every user", admin: "admins only", off: "not available" })[a.api_tokens] + (a.api_tokens !== "on" && a.api_tokens_existing ? ` (${a.api_tokens_existing} existing tokens are inactive)` : "")], ["Default role", a.default_role], ["Allowed domains", a.allowed_domains.length ? a.allowed_domains.join(", ") : "none (invited accounts only)"], ["Admin accounts (.env)", a.admin_accounts],
      ["Report retention", a.retention_days + " days"], ["Expiry reminder", o.scheduler.expiry_reminder_days ? o.scheduler.expiry_reminder_days + " days ahead" : "off"], ["Audit log kept", o.scheduler.audit_retention_days ? o.scheduler.audit_retention_days + " days" : "forever"], ["People with emails on", `${o.scheduler.notify_enabled.done} when done, ${o.scheduler.notify_enabled.expiry} before expiry`], ["Matched events in reports", a.matched_events], ["Behind proxy", a.trust_proxy ? "yes" : "no"]])),
    h("div", { class: "card" }, h("h2", {}, ic("envelope"), "Mail (sign-in codes)"), kv([["Backend", o.mail.backend], ["Server", o.mail.host ? `${o.mail.host}:${o.mail.port}` : "-"], ["From", o.mail.from || "-"], ["STARTTLS", o.mail.starttls ? "yes" : "no"], ["Authenticated", o.mail.auth ? "yes" : "no"]]),
      h("h2", { style: "margin-top:22px" }, ic("gauge"), "Limits"), kv([["Upload per analysis", fmtBytes(L.upload_bytes)], ["Files", L.files], ["Events", L.events.toLocaleString()], ["Analysis time", fmtDur(L.duration_seconds)], ["Analyses per user per day", L.sessions_per_day], ["Stored reports per user", fmtBytes(L.storage_bytes_per_user)]])),
    h("div", { class: "card" }, h("h2", {}, ic("database"), "Database"), kv([["File", h("span", { class: "mono small" }, o.database.path)], ["Size", fmtBytes(o.database.size_bytes)], ["Write-ahead log", fmtBytes(o.database.wal_bytes)]].concat(Object.entries(t).map(([k, v]) => [k, v.toLocaleString()])))),
    h("div", { class: "card" }, h("h2", {}, ic("hard-drive"), "Storage"), kv([["Disk free", `${fmtBytes(o.storage.disk_free)} of ${fmtBytes(o.storage.disk_total)}`], ["Reports on disk", `${fmtBytes(o.storage.reports_bytes)} in ${o.storage.reports_files} files`], ["Upload folders", o.storage.sessions_dirs], ["Upload bytes on disk", fmtBytes(o.storage.sessions_bytes)]]),
      h("h2", { style: "margin-top:22px" }, ic("book"), "Rulesets"), o.rulesets.length ? kv(o.rulesets.map(r => [r.name + " " + r.version, `${r.rule_count.toLocaleString()} rules · ${r.hash}`])) : h("p", { class: "muted" }, "None registered.")))];
}
async function adminUsers() {
  const rows = await api("/admin/users"), err = h("p", { class: "err", role: "alert" });
  const email = h("input", { type: "email", placeholder: "person@company.com", required: true }), role = h("select", {}, ["analyst", "viewer", "admin"].map(r => h("option", {}, r)));
  const invite = h("form", { class: "row", onsubmit: async e => { e.preventDefault(); err.textContent = ""; try { await api("/admin/users", { json: { email: email.value, role: role.value } }); toast("Account created. They sign in with an emailed code."); adminView(); } catch (x) { err.textContent = x.message; } } },
    h("div", { style: "flex:2;min-width:220px" }, email), h("div", { style: "flex:1;min-width:120px" }, role), h("button", { class: "btn primary" }, ic("user-plus"), "Invite"));
  const setRole = (u, r) => api("/admin/users/" + u.id, { method: "PATCH", json: { role: r } }).then(() => { toast("Role updated"); adminView(); }).catch(x => toast(x.message));
  const toggle = u => api("/admin/users/" + u.id, { method: "PATCH", json: { disabled: !u.disabled } }).then(() => adminView()).catch(x => toast(x.message));
  return [h("div", { class: "card" }, h("h2", {}, ic("user-plus"), "Pre-create an account"), h("p", { class: "muted small" }, "Admins listed in SL_ADMIN_EMAILS exist automatically. The address is stored encrypted."), invite, err),
    h("div", { class: "card" }, h("h2", {}, ic("users"), `Accounts (${rows.length})`), h("div", { class: "tablewrap" }, h("table", {}, h("thead", {}, h("tr", {}, ["Email", "Role", "Created", "Last sign-in", "Passkeys", "State", ""].map(x => h("th", {}, x)))),
      h("tbody", {}, rows.map(u => { const self = u.id === me.user.id; const sel = h("select", { disabled: self, onchange: () => setRole(u, sel.value), "aria-label": "Role" }, ["admin", "analyst", "viewer"].map(r => h("option", { selected: r === u.role }, r)));
        return h("tr", {}, h("td", {}, u.email ? h("b", {}, u.email) : h("span", { class: "muted", title: "Filled in at this account's next sign-in" }, "not stored yet"), " ", h("span", { class: "mono small muted" }, u.id.slice(0, 8)), self ? h("span", { class: "chip", style: "margin-left:8px" }, "you") : null), h("td", { style: "min-width:120px" }, sel), h("td", {}, fmtDate(u.created_at)), h("td", {}, fmtDate(u.last_login_at)), h("td", {}, u.passkeys),
          h("td", {}, u.disabled ? h("span", { class: "chip err" }, "Disabled") : h("span", { class: "chip ok" }, "Active")), h("td", {}, self ? null : btn("sm " + (u.disabled ? "" : "danger"), u.disabled ? "user-check" : "user-slash", u.disabled ? "Enable" : "Disable", () => toggle(u)))); })))))];
}
async function adminRulesets(sel = "") {
  const [o, log] = await Promise.all([api("/admin/overview"), api("/admin/rulesets/log?limit=100")]);
  const ref = h("input", { placeholder: "SigmaHQ tag or commit, e.g. r2026-11-01", pattern: "[A-Za-z0-9._\\-/]{1,100}", maxlength: 100, required: true });
  const msg = h("p", { class: "err", role: "alert" }), go = h("button", { class: "btn primary" }, ic("cloud-arrow-down"), "Fetch and register");
  const form = h("form", { class: "row", onsubmit: async e => { e.preventDefault(); msg.textContent = ""; go.disabled = true; go.replaceChildren(ic("circle-notch", "fa-spin"), "Downloading…");
    try { await api("/admin/rulesets/fetch", { json: { ref: ref.value } }); toast("Ruleset updated"); } catch (x) { msg.textContent = x.message + ". Details are in the log below."; }
    const [n, l] = await Promise.all([api("/admin/overview"), api("/admin/rulesets/log?limit=100")]); render(n, l); } },
    h("div", { style: "flex:1;min-width:240px" }, ref), go);
  const chip = s => h("span", { class: "chip " + (s === "ok" ? "ok" : s === "failed" ? "err" : "gray") }, ic(s === "ok" ? "check" : s === "failed" ? "xmark" : "equals"), s === "unchanged" ? "no change" : s);
  const delta = d => d == null ? "-" : h("span", { class: d > 0 ? "" : "muted" }, d > 0 ? "+" + d : String(d));
  const holder = h("div");
  const logCard = l2 => h("div", { class: "card" }, h("h2", {}, ic("list"), "Update log"), l2.length ? h("div", { class: "tablewrap" }, h("table", {}, h("thead", {}, h("tr", {}, ["When", "Action", "Source", "Ref", "Result", "Rules", "Change", "Time", "Error"].map(x => h("th", {}, x)))),
        h("tbody", {}, l2.map(r => h("tr", {}, h("td", {}, fmtDate(r.ts)), h("td", {}, r.action), h("td", {}, h("span", { class: "chip gray" }, r.via)), h("td", { class: "mono small" }, r.ref ? r.ref.slice(0, 14) : "-"), h("td", {}, chip(r.status)),
          h("td", {}, r.rule_count != null ? r.rule_count.toLocaleString() : "-"), h("td", {}, delta(r.rule_delta)), h("td", {}, r.duration_ms != null ? (r.duration_ms / 1000).toFixed(1) + " s" : "-"), h("td", { class: "err small" }, r.error || "")))))) : h("div", { class: "empty" }, "Nothing logged yet."));
  function render(o2, l2) {
    const last = l2.find(r => r.status === "ok" || r.status === "unchanged");
    holder.replaceChildren(
      h("div", { class: "grid g2" },
        h("div", { class: "card" }, h("h2", {}, ic("book"), "Installed rulesets"), o2.rulesets.length ? kv(o2.rulesets.map(r => [r.name + " " + r.version.slice(0, 12), `${r.rule_count.toLocaleString()} rules · added ${fmtDate(r.created_at)}`])) : h("p", { class: "muted" }, "None installed.")),
        h("div", { class: "card" }, h("h2", {}, ic("clock-rotate-left"), "Last successful check"), last ? kv([["When", fmtDate(last.ts)], ["Ref", last.ref || "-"], ["Result", last.status === "unchanged" ? "already up to date" : "registered"], ["Rules", last.rule_count != null ? last.rule_count.toLocaleString() : "-"]]) : h("p", { class: "muted" }, "No update recorded yet."))),
      logCard(l2));
  }
  render(o, log);
  const sch = o.scheduler || {}, up = sch.ruleset_update;
  const next = !sch.ruleset_update_days ? "automatic updates are off (SL_RULESET_UPDATE_DAYS=0)" : !up ? "at the next check, within a few minutes" : fmtDate(new Date(new Date(up.at).getTime() + (up.ok ? sch.ruleset_update_days : 1) * 864e5).toISOString());
  const mkSched = all => h("div", { class: "card" }, h("h2", {}, ic("calendar-check"), "Scheduled updates"), kv([["Follows", sch.ruleset_channel === "release" ? "the latest SigmaHQ release (tested snapshots)" : "the newest SigmaHQ commit (newest rules)" + (all && (sch.auto_sources || []).includes("hayabusa") ? ", plus the newest Hayabusa commit" : "")], ["Every", sch.ruleset_update_days ? sch.ruleset_update_days + " days" : "off"], ["Last check", up ? `${fmtDate(up.at)}: ${up.result}` : "not yet"], ["Next check", next], ["Loop running here", sch.background ? "yes" : "no (SL_BACKGROUND=0)"]]),
      h("div", { class: "row", style: "margin-top:14px" }, (() => { const b = h("button", { class: "btn primary", type: "button" }, ic("cloud-arrow-down"), "Update to the newest now");
        b.addEventListener("click", async () => { b.disabled = true; b.replaceChildren(ic("circle-notch", "fa-spin"), "Downloading…");
          try { const rs = []; for (const src of (all ? (sch.auto_sources || ["sigmahq"]) : ["sigmahq"])) rs.push((await api("/admin/rulesets/update?source=" + src, { method: "POST" })).result); toast(rs.every(x => x === "up to date") ? "Already on the newest" : "Rules updated"); } catch (e) { toast(e.message); }
          adminView(); });
        return b; })()));
  const full = [mkSched(true), holder];
  const fetchCard = h("div", { class: "card" }, h("h2", {}, ic("cloud-arrow-down"), "Update from SigmaHQ"),
    h("p", { class: "muted small" }, "Downloads the pinned release from GitHub on the server, checks it and adds it as a new ruleset. Existing reports keep the version they used. Behind Zscaler set SL_ZSCALER=1."), form, msg);
  const names = [...new Set(o.rulesets.map(r => r.name))];
  const go2 = n => { location.hash = "rulesets" + (n ? "/" + encodeURIComponent(n) : ""); };
  const strip = h("div", { class: "tabs", role: "tablist", style: "margin-bottom:14px" }, [["", "All rulesets"], ...names.map(n => [n, n])].map(([k, l]) => h("button", { class: sel === k ? "on" : "", role: "tab", onclick: () => go2(k) }, k ? ic("book") : ic("layer-group"), l)));
  if (!sel || !names.includes(sel)) return [strip, ...full];
  const rows = o.rulesets.filter(r => r.name === sel), cur = rows[0], ids = new Set(rows.map(r => r.id));
  const auto = sel !== "sigmahq" && (sch.auto_sources || []).includes(sel), st = (sch.ruleset_updates || {})[sel];
  const nextAt = !sch.ruleset_update_days ? "automatic updates are off (SL_RULESET_UPDATE_DAYS=0)" : !st ? "at the next check, within a few minutes" : fmtDate(new Date(new Date(st.at).getTime() + (st.ok ? sch.ruleset_update_days : 1) * 864e5).toISOString());
  const schedCard = () => h("div", { class: "card" }, h("h2", {}, ic("calendar-check"), "Scheduled updates"),
    kv([["Follows", "the newest commit of the repository"], ["Every", sch.ruleset_update_days ? sch.ruleset_update_days + " days" : "off"], ["Last check", st ? `${fmtDate(st.at)}: ${st.result}` : "not yet"], ["Next check", nextAt]]),
    h("div", { class: "row", style: "margin-top:14px" }, (() => { const b = h("button", { class: "btn primary", type: "button" }, ic("cloud-arrow-down"), "Update to the newest now");
      b.addEventListener("click", async () => { b.disabled = true; b.replaceChildren(ic("circle-notch", "fa-spin"), "Downloading…");
        try { const r = await api("/admin/rulesets/update?source=" + encodeURIComponent(sel), { method: "POST" }); toast(r.result === "up to date" ? "Already on the newest" : "Rules updated"); } catch (e) { toast(e.message); }
        adminView(); });
      return b; })()),
    h("p", { class: "muted small" }, "Set SL_HAYABUSA_RULES=0 to stop following this repository. Existing reports keep the version they used."));
  return [strip, ...(sel === "sigmahq" ? [mkSched(false), fetchCard] : auto ? [schedCard()] : []),
    h("div", { class: "card" }, h("h2", {}, ic("book"), sel), kv([["Source", cur.source], ["Newest version", cur.version], ["Rules", cur.rule_count.toLocaleString()], ["Added", fmtDate(cur.created_at)], ["Content hash", cur.hash], ["Versions installed", String(rows.length)]]),
      sel === "sigmahq" || auto ? null : h("p", { class: "muted small" }, "This ruleset is not updated automatically. To refresh it, put the new rules in a folder under <data>/rulesets and register that folder.")),
    rows.length > 1 ? h("div", { class: "card" }, h("h2", {}, ic("layer-group"), "Installed versions"), kv(rows.map(r => [r.version.slice(0, 12), `${r.rule_count.toLocaleString()} rules · added ${fmtDate(r.created_at)}`]))) : null,
    logCard(log.filter(r => ids.has(r.ruleset_id)))].filter(Boolean);
}
async function adminAudit() {
  const q = h("input", { type: "search", placeholder: "Filter by action prefix, e.g. login or report_deleted" });
  const holder = h("div");
  const load = async () => { const rows = await api("/admin/audit?limit=200&action=" + encodeURIComponent(q.value));
    holder.replaceChildren(rows.length ? h("div", { class: "tablewrap" }, h("table", {}, h("thead", {}, h("tr", {}, ["When", "Actor", "Action", "Object", "Result"].map(x => h("th", {}, x)))),
      h("tbody", {}, rows.map(r => h("tr", {}, h("td", {}, fmtDate(r.ts)), h("td", { class: "mono small" }, r.actor.slice(0, 12)), h("td", {}, r.action), h("td", { class: "mono small" }, r.object_id.slice(0, 12)), h("td", {}, h("span", { class: "chip " + (r.result === "ok" || r.result === "code" || r.result === "link" ? "ok" : r.result === "denied" ? "err" : "gray") }, r.result))))))) : h("div", { class: "empty" }, "Nothing logged.")); };
  q.addEventListener("input", () => { clearTimeout(q._t); q._t = setTimeout(load, 300); }); await load();
  return [h("div", { class: "card" }, h("h2", {}, ic("clipboard-list"), "Audit log"), h("label", { class: "field" }, q), holder)];
}

/* ---------- routing ---------- */
async function route() {
  if (IS_ADMIN_PAGE) return adminView();
  if (!me || (!me.user && !me.anon)) return loginView();
  const hh = location.hash || "#/";
  try {
    if (hh.startsWith("#/report/")) return await reportView(hh.slice(9));
    if (hh === "#/reports") return await reportsView();
    if (hh === "#/rules") return await rulesView();
    if (hh === "#/rules/new") return await ruleEditor(null);
    if (hh.startsWith("#/rules/edit/")) return await ruleEditor(decodeURIComponent(hh.slice(13)));
    if (hh.startsWith("#/rule/")) { const [src, rs, id] = hh.slice(7).split("/"); return await ruleView(src, rs, decodeURIComponent(id || "")); }
    if (hh === "#/account") return await accountView();
    return await analyseView();
  } catch (e) {
    if (e.status === 401) { me = null; return boot(); }
    renderShell(); show(notice("err", "circle-xmark", e.message));
  }
}
async function boot() {
  try { me = await api("/auth/me"); } catch (e) { me = { user: null }; }
  if (me.user && me.user.passkeys > 0) pkFlag.set(true);
  if (!me.user && !me.anon) return loginView();
  return route();
}
addEventListener("hashchange", route);
boot();
})();
