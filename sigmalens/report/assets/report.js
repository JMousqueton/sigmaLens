(function () {
"use strict";
const R = JSON.parse(document.getElementById("sl-data").textContent);
const A = JSON.parse(document.getElementById("sl-attack").textContent);
const SEV = ["critical", "high", "medium", "low", "informational"];
const NOTABLE = new Set(["Image", "CommandLine", "ParentImage", "ParentCommandLine", "User", "Computer", "EventID", "TargetFilename", "DestinationIp", "SourceIp", "exe"]);
const $ = (s, r) => (r || document).querySelector(s);

// Safe DOM builder: data only ever enters through text nodes and a fixed set of attributes.
function h(tag, attrs, ...kids) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (k === "class") e.className = v;
    else if (k.startsWith("on")) e.addEventListener(k.slice(2), v);
    else if (v !== false && v != null) e.setAttribute(k, v === true ? "" : v);
  }
  for (const c of kids.flat(2)) { if (c == null || c === false) continue; e.append(c.nodeType ? c : document.createTextNode(String(c))); }
  return e;
}
const fmt = n => Number(n).toLocaleString("en-US");
function sevBadge(s) { const e = h("span", { class: "sev" }, s); e.style.setProperty("background", `var(--sev-${s}-bg)`); e.style.setProperty("color", `var(--sev-${s}-fg)`); return e; }
function hl(text, q) {
  text = String(text);
  if (!q) return [text];
  const out = []; const lo = text.toLowerCase(), ql = q.toLowerCase(); let i = 0, j;
  while ((j = lo.indexOf(ql, i)) >= 0) { out.push(text.slice(i, j), h("mark", {}, text.slice(j, j + q.length))); i = j + q.length; }
  out.push(text.slice(i)); return out;
}
function download(name, data, type) {
  const url = URL.createObjectURL(new Blob([data], { type }));
  const a = h("a", { href: url, download: name }); document.body.append(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 2000);
}
const rid = R.metadata.report_id;

// ---- state -------------------------------------------------------------
const S = { sev: new Set(SEV), tactic: "", technique: "", host: "", rule: "", q: "", range: null,
  only: false, hideSub: false, heat: "count", mapq: "", sort: { k: "level", dir: 1 }, open: new Set(), expanded: new Map() };
const techHit = new Map(R.attack_techniques.map(t => [t.id, t]));
const ruleTactics = new Map(R.detections.map(d => [d.rule_id, d.tactics]));
const sevIdx = s => SEV.indexOf(s);


// ---- header ------------------------------------------------------------
function renderHeader() {
  const m = R.metadata, exp = new Date(m.expires_at), days = Math.ceil((exp - Date.now()) / 864e5);
  const dayStr = d => d.toISOString().slice(0, 10);
  $("#h-title").textContent = "SigmaLens detection report";
  $("#h-meta").replaceChildren(
    h("span", {}, "Report ", h("b", { class: "mono" }, m.report_id)),
    h("span", {}, "Analysed ", h("b", {}, m.created_at.replace("T", " ").slice(0, 16) + " UTC")),
    h("span", {}, "SigmaLens ", h("b", {}, m.tool_version), " · ruleset ", h("b", {}, `${m.ruleset.name} ${m.ruleset.version}`), " ", h("span", { class: "mono", title: m.ruleset.hash }, m.ruleset.hash.slice(0, 10))),
    h("span", {}, "ATT&CK ", h("b", {}, "v" + m.attack_version), " · pipelines ", h("b", {}, m.pipelines.join(", ") || "none")));
  $("#h-expiry").replaceChildren(
    h("span", { class: "badge exp" + (days <= 7 ? " soon" : "") }, `Deleted on ${dayStr(exp)}`),
    " ", h("span", { class: "badge exp" + (days <= 7 ? " soon" : ""), "aria-label": "Retention countdown" }, days > 0 ? `${days} day${days === 1 ? "" : "s"} left` : "expired"));
  $("#inputs").replaceChildren(...m.inputs.map(i => h("tr", {}, h("td", {}, i.name), h("td", { class: "hide-sm" }, i.format), h("td", {}, fmt(i.events)), h("td", { class: "hide-sm" }, fmt(i.size_bytes) + " B"), h("td", { class: "mono hide-sm", title: i.sha256 }, i.sha256.slice(0, 16) + "…"))));
  $("#notice").textContent = m.retention_notice || "";
}

// ---- summary -----------------------------------------------------------
function renderSummary() {
  const s = R.summary, span = s.time_start ? `${s.time_start.slice(0, 10)} → ${(s.time_end || "").slice(0, 10)}` : "n/a";
  const stat = (n, l, extra, sm) => h("div", { class: "stat" }, h("div", { class: "n" + (sm ? " sm" : "") }, n), h("div", { class: "l" }, l), extra);
  const sevs = h("div", { class: "sevbar" }, SEV.map(x => { const c = h("span", { class: "sev" }, `${s.by_severity[x]} ${x}`); c.style.setProperty("background", `var(--sev-${x}-bg)`); c.style.setProperty("color", `var(--sev-${x}-fg)`); return c; }));
  $("#cards").replaceChildren(
    stat(fmt(s.events_analyzed), "Events analysed"), stat(fmt(s.rules_evaluated), "Rules evaluated", h("div", { class: "sub" }, `${fmt(s.rules_total)} loaded, ${fmt(s.rules_not_applicable)} with absent fields`)),
    stat(fmt(s.rules_triggered), "Rules triggered"), stat(fmt(s.detections_total), "Detections", sevs),
    stat(span, "Time span", null, true), stat(fmt(s.hosts_affected), "Hosts affected"));
}

// ---- ATT&CK map --------------------------------------------------------
const tByTactic = new Map(), subsOf = new Map(), techById = new Map();
for (const t of A.techniques) { techById.set(t.id, t); if (t.parent) { (subsOf.get(t.parent) || subsOf.set(t.parent, []).get(t.parent)).push(t); } }
for (const ta of A.tactics) tByTactic.set(ta.short, A.techniques.filter(t => !t.parent && t.tactics.includes(ta.short)));
const rollup = id => { const own = techHit.get(id); let c = own ? own.count : 0, lv = own ? own.max_level : null;
  for (const s of subsOf.get(id) || []) { const x = techHit.get(s.id); if (x) { c += x.count; if (!lv || sevIdx(x.max_level) < sevIdx(lv)) lv = x.max_level; } } return { count: c, level: lv }; };
const maxCount = Math.max(1, ...A.techniques.map(t => rollup(t.id).count));
// sub-technique display: hits (only triggered), all, none. Default is hits when any sub triggered.
const subDefault = subs => subs.some(x => techHit.has(x.id)) ? "hits" : "none";
const subMode = (p, ta, subs) => S.expanded.get(p.id + ta.short) || subDefault(subs);
function cellList(ta) {
  const out = [];
  for (const p of tByTactic.get(ta.short)) {
    const r = rollup(p.id), hit = r.count > 0, subs = subsOf.get(p.id) || [];
    if (S.only && !hit) continue;
    if (hit) { const lv = [techHit.get(p.id), ...subs.map(x => techHit.get(x.id))].filter(Boolean).map(x => x.max_level); if (!lv.some(l => S.sev.has(l))) continue; }
    out.push({ t: p, r, sub: false, subs });
    const mode = subMode(p, ta, subs);
    if (!S.hideSub && mode !== "none") {
      for (const x of subs) { const q = techHit.get(x.id); if (mode === "hits" && !q) continue; if (S.only && !q) continue; out.push({ t: x, r: { count: q ? q.count : 0, level: q ? q.max_level : null }, sub: true }); }
    }
  }
  return out;
}
const tip = h("div", { id: "tip", role: "tooltip" }); document.body.append(tip);
function showTip(el, c) {
  const x = techHit.get(c.t.id); tip.replaceChildren(h("b", {}, `${c.t.id} ${c.t.name}`), c.r.count ? `${fmt(c.r.count)} detection${c.r.count === 1 ? "" : "s"}${c.r.level ? ", highest " + c.r.level : ""}` : "No detections",
    ...(x ? [h("br"), "Rules: " + x.rules.map(r => r.title).slice(0, 5).join("; ")] : []));
  tip.style.display = "block"; const b = el.getBoundingClientRect();
  tip.style.left = Math.min(innerWidth - 330, Math.max(8, b.left)) + "px"; tip.style.top = (b.bottom + 6 + 120 > innerHeight ? b.top - tip.offsetHeight - 6 : b.bottom + 6) + "px";
}
const hideTip = () => { tip.style.display = "none"; };
function renderMap() {
  const q = S.mapq.toLowerCase(), m = $("#matrix"); m.replaceChildren();
  for (const ta of A.tactics) {
    const cells = cellList(ta), hits = cells.filter(c => !c.sub && c.r.count > 0).length, all = tByTactic.get(ta.short).length;
    const col = h("div", { class: "tcol" }, h("div", { class: "thead" }, h("b", {}, ta.name), h("span", {}, `${hits} / ${all} techniques`)));
    for (const c of cells) {
      const hit = c.r.count > 0, match = !q || c.t.id.toLowerCase().includes(q) || c.t.name.toLowerCase().includes(q);
      const b = h("button", { class: "cell" + (c.sub ? " sub" : "") + (hit ? " hit" : "") + (match ? "" : " dim"), type: "button", "data-heat": S.heat,
        "aria-pressed": String(S.technique === c.t.id), "aria-label": `${c.t.id} ${c.t.name}, ${c.r.count} detections${c.r.level ? ", highest severity " + c.r.level : ""}`,
        onclick: () => { S.technique = S.technique === c.t.id ? "" : c.t.id; renderAll(); if (S.technique) $("#detections").scrollIntoView({ behavior: "smooth" }); },
        onmouseenter: e => showTip(e.currentTarget, c), onfocus: e => showTip(e.currentTarget, c), onmouseleave: hideTip, onblur: hideTip }, h("span", { class: "tid" }, c.t.id), c.t.name);
      if (hit) { const heat = Math.round(15 + 70 * Math.log1p(c.r.count) / Math.log1p(maxCount)); b.style.setProperty("--h", heat); b.setAttribute("data-hot", heat > 55 ? "y" : "n");
        b.style.setProperty("--sev", `var(--sev-${c.r.level})`); b.style.setProperty("--sev-bg", `var(--sev-${c.r.level}-bg)`); b.style.setProperty("--sev-fg", `var(--sev-${c.r.level}-fg)`); }
      const wrap = h("div", { class: "cw" }, b);
      if (!c.sub && c.subs && c.subs.length && !S.hideSub) {
        const mode = subMode(c.t, ta, c.subs), open = mode === "all";
        wrap.append(h("button", { class: "xbtn", type: "button", "aria-expanded": String(mode !== "none"), "aria-label": `${open ? "Collapse" : "Show all"} sub-techniques of ${c.t.id}`,
          onclick: () => { S.expanded.set(c.t.id + ta.short, open ? subDefault(c.subs) : "all"); renderMap(); } }, open ? "−" : "+"));
      }
      col.append(wrap);
    }
    m.append(col);
  }
  const alt = $("#textalt"); alt.replaceChildren(h("summary", {}, "Text alternative: triggered techniques by tactic"),
    h("ul", {}, A.tactics.map(ta => { const l = R.attack_techniques.filter(t => t.tactics.includes(ta.short)); return l.length ? h("li", {}, h("b", {}, ta.name + ": "), l.map(t => `${t.id} ${t.name} (${t.count})`).join("; ")) : null; })));
}
function mapSvg() {
  const cs = n => getComputedStyle(document.documentElement).getPropertyValue(n).trim(), W = 170, CH = 30;
  const cols = A.tactics.map(ta => ({ ta, cells: cellList(ta) })), H = 50 + CH * Math.max(...cols.map(c => c.cells.length), 1) + 10;
  const esc = s => String(s).replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  let o = `<svg xmlns="http://www.w3.org/2000/svg" width="${W * cols.length}" height="${H}" font-family="sans-serif"><rect width="100%" height="100%" fill="${cs("--panel")}"/>`;
  cols.forEach((c, i) => { const x = i * W + 4; o += `<text x="${x}" y="16" font-size="12" font-weight="700" fill="${cs("--text")}">${esc(c.ta.name)}</text>`;
    c.cells.forEach((k, j) => { const y = 30 + j * CH, hit = k.r.count > 0, ind = k.sub ? 8 : 0;
      const bg = hit ? cs(`--sev-${k.r.level}-bg`) : cs("--cell"), fg = hit ? cs(`--sev-${k.r.level}-fg`) : cs("--cell-text");
      o += `<rect x="${x + ind}" y="${y}" width="${W - 10 - ind}" height="${CH - 3}" rx="4" fill="${bg}"/>` + (hit ? `<rect x="${x + ind}" y="${y}" width="4" height="${CH - 3}" fill="${cs(`--sev-${k.r.level}`)}"/>` : "") +
        `<text x="${x + ind + 8}" y="${y + 11}" font-size="9" font-weight="700" fill="${fg}">${esc(k.t.id)}${hit ? " · " + k.r.count : ""}</text><text x="${x + ind + 8}" y="${y + 22}" font-size="9" fill="${fg}">${esc(k.t.name.slice(0, 26))}</text>`; }); });
  return o + "</svg>";
}
function exportSvg() { download(`sigmalens-attack-map-${rid}.svg`, mapSvg(), "image/svg+xml"); }
function exportPng() {
  const svg = mapSvg(), url = URL.createObjectURL(new Blob([svg], { type: "image/svg+xml" })), img = new Image();
  img.onload = () => { const c = document.createElement("canvas"); c.width = img.width * 2; c.height = img.height * 2; const x = c.getContext("2d"); x.scale(2, 2); x.drawImage(img, 0, 0);
    c.toBlob(b => download(`sigmalens-attack-map-${rid}.png`, b, "image/png")); URL.revokeObjectURL(url); };
  img.src = url;
}

// ---- timeline ----------------------------------------------------------
function renderTimeline() {
  const el = $("#tl"); el.replaceChildren();
  let rows = R.timeline.filter(t => S.sev.has(t.level) && (!S.tactic || (ruleTactics.get(t.rule_id) || []).includes(S.tactic)));
  const ts = rows.map(t => Date.parse(t.bucket + ":00:00Z")), iso = ts.length && ts.every(x => !isNaN(x));
  const keys = [...new Set(rows.map(t => t.bucket))].sort(), pos = new Map(keys.map((k, i) => [k, i]));
  const X = t => iso ? Date.parse(t.bucket + ":00:00Z") : pos.get(t.bucket), step = iso ? 36e5 : 1;
  if (!rows.length) { el.setAttribute("viewBox", "0 0 1000 60"); el.append(svgEl("text", { x: 500, y: 34, "text-anchor": "middle" }, "No detections with time information for the current filters")); return; }
  let lo = Math.min(...rows.map(X)), hi = Math.max(...rows.map(X)) + step;
  if (S.range) { lo = S.range[0]; hi = S.range[1]; rows = rows.filter(t => X(t) + step > lo && X(t) < hi); }
  const L = 46, Rr = 990, T = 10, B = 190, bw = Math.max(2, (Rr - L) * step / (hi - lo) - 1), sx = v => L + (v - lo) / (hi - lo) * (Rr - L);
  const agg = new Map(); for (const t of rows) { const k = X(t); (agg.get(k) || agg.set(k, {}).get(k))[t.level] = ((agg.get(k) || {})[t.level] || 0) + t.count; }
  const mx = Math.max(1, ...[...agg.values()].map(o => Object.values(o).reduce((a, b) => a + b, 0)));
  el.setAttribute("viewBox", "0 0 1000 220"); el.setAttribute("role", "img"); el.setAttribute("aria-label", "Detections over time, stacked by severity");
  for (let i = 0; i <= 4; i++) { const y = B - (B - T) * i / 4; el.append(svgEl("line", { x1: L, x2: Rr, y1: y, y2: y, stroke: "var(--line)" }), svgEl("text", { x: L - 6, y: y + 4, "text-anchor": "end" }, fmt(Math.round(mx * i / 4)))); }
  for (const [k, o] of agg) { let y = B; for (const s of [...SEV].reverse()) { if (!o[s]) continue; const hh = (B - T) * o[s] / mx; y -= hh; el.append(svgEl("rect", { x: sx(k), y, width: bw, height: hh, fill: `var(--sev-${s})` }, null, `${o[s]} ${s}`)); } }
  for (let i = 0; i <= 5; i++) { const v = lo + (hi - lo) * i / 5, lab = iso ? new Date(v).toISOString().slice(0, 13).replace("T", " ") + "h" : keys[Math.min(keys.length - 1, Math.floor(i / 5 * keys.length))]; el.append(svgEl("text", { x: sx(v), y: 208, "text-anchor": i === 0 ? "start" : i === 5 ? "end" : "middle" }, lab)); }
  const sel = svgEl("rect", { y: T, height: B - T, fill: "var(--accent)", opacity: .2, visibility: "hidden" });
  const ov = svgEl("rect", { x: L, y: T, width: Rr - L, height: B - T, fill: "transparent", class: "xhair" }); el.append(sel, ov);
  let x0 = null; const px = e => { const r = el.getBoundingClientRect(); return Math.min(Rr, Math.max(L, (e.clientX - r.left) / r.width * 1000)); };
  ov.addEventListener("pointerdown", e => { x0 = px(e); ov.setPointerCapture(e.pointerId); sel.setAttribute("visibility", "visible"); });
  ov.addEventListener("pointermove", e => { if (x0 == null) return; const a = Math.min(x0, px(e)), b = Math.max(x0, px(e)); sel.setAttribute("x", a); sel.setAttribute("width", b - a); });
  ov.addEventListener("pointerup", e => { if (x0 == null) return; const a = Math.min(x0, px(e)), b = Math.max(x0, px(e)); x0 = null;
    if (b - a > 6) { S.range = [lo + (a - L) / (Rr - L) * (hi - lo), lo + (b - L) / (Rr - L) * (hi - lo)]; renderAll(); } else sel.setAttribute("visibility", "hidden"); });
  $("#tl-reset").hidden = !S.range;
}
function svgEl(tag, attrs, text, title) { const e = document.createElementNS("http://www.w3.org/2000/svg", tag); for (const [k, v] of Object.entries(attrs || {})) e.setAttribute(k, v); if (text) e.textContent = text; if (title) e.append(Object.assign(document.createElementNS("http://www.w3.org/2000/svg", "title"), { textContent: title })); return e; }

// ---- top lists ---------------------------------------------------------
function renderOverview() {
  const o = R.overview || {}, s = R.summary, el = $("#overview");
  if (!o.events) return;
  const none = s.rules_triggered === 0;
  const lists = [["channels", "Channels"], ["event_ids", "Event IDs"], ["providers", "Providers"], ["sources", "Files"]].filter(([k]) => o[k] && o[k].length);
  const applicable = Math.max(0, s.rules_evaluated - s.rules_not_applicable);
  el.hidden = false;
  el.replaceChildren(h("h2", { id: "ov-h" }, none ? "What we saw: no rule triggered" : "What we saw"),
    h("p", { class: none ? "" : "sub" }, none
      ? `No detection rule matched. That does not mean the log is clean: ${fmt(o.events)} events were checked against ${fmt(applicable)} applicable rules. ` +
        `${fmt(s.rules_not_applicable)} rules were not applicable to these fields and ${fmt(s.rules_skipped_logsource || 0)} were for another platform. ` +
        "If your log comes from a channel no loaded rule covers, there is simply nothing to match, so add rules of your own for it."
      : `${fmt(o.events)} events with ${fmt(o.fields)} distinct fields were analysed.`),
    h("div", { class: "grid5" }, lists.map(([k, name]) => { const mx = o[k][0][1];
      return h("div", { class: "card top" }, h("h2", {}, name), h("ul", {}, o[k].map(([v, c]) => h("li", {}, h("span", { class: "v", title: v }, v), h("span", { class: "mono" }, fmt(c)), h("div", { class: "bar" }, (() => { const b = h("i"); b.style.setProperty("width", Math.max(2, 100 * c / mx) + "%"); return b; })())))));
    })));
}
function renderTop() {
  const names = { rules: "Top rules", hosts: "Top hosts", users: "Top users", processes: "Top processes", ips: "Top source / destination IPs" };
  $("#top").replaceChildren(...Object.keys(names).filter(k => R.top[k] && R.top[k].length).map(k => { const mx = R.top[k][0].count;
    return h("div", { class: "card top" }, h("h2", {}, names[k]), h("ul", {}, R.top[k].map(i => h("li", {}, h("span", { class: "v", title: i.value }, i.value), h("span", { class: "mono" }, fmt(i.count)), h("div", { class: "bar" }, (() => { const b = h("i"); b.style.setProperty("width", (100 * i.count / mx) + "%"); return b; })())))));
  }));
}

// ---- detections --------------------------------------------------------
function matches(d) {
  if (!S.sev.has(d.level)) return false;
  if (S.tactic && !d.tactics.includes(S.tactic)) return false;
  if (S.technique && !d.techniques.some(t => t === S.technique || t.startsWith(S.technique + "."))) return false;
  if (S.rule && d.rule_id !== S.rule) return false;
  if (S.host && !((d.facets.hosts || []).some(x => x[0] === S.host))) return false;
  if (S.range) { const lo = S.range[0], hi = S.range[1]; if (!R.timeline.some(t => t.rule_id === d.rule_id && Date.parse(t.bucket + ":00:00Z") + 36e5 > lo && Date.parse(t.bucket + ":00:00Z") < hi)) return false; }
  if (S.q) { const q = S.q.toLowerCase(); const hay = [d.title, d.rule_id, d.description, d.techniques.join(" "), d.tags.join(" "), ...(d.events || []).map(e => Object.values(e).join(" "))].join("\n").toLowerCase(); if (!hay.includes(q)) return false; }
  return true;
}
function renderDetections() {
  const list = R.detections.filter(matches), k = S.sort.k, dir = S.sort.dir;
  list.sort((a, b) => { let r = k === "level" ? sevIdx(a.level) - sevIdx(b.level) : k === "count" ? a.count - b.count : String(a[k] || "").localeCompare(String(b[k] || "")); return (r || b.count - a.count) * dir; });
  $("#count").textContent = `${list.length} of ${R.detections.length} detections`;
  const th = (key, label, cls) => h("th", { class: cls || "", "aria-sort": S.sort.k === key ? (S.sort.dir > 0 ? "ascending" : "descending") : "none" }, h("button", { type: "button", onclick: () => { S.sort = { k: key, dir: S.sort.k === key ? -S.sort.dir : 1 }; renderDetections(); } }, label + (S.sort.k === key ? (S.sort.dir > 0 ? " ▲" : " ▼") : "")));
  const body = h("tbody");
  for (const d of list) {
    const open = S.open.has(d.rule_id);
    body.append(h("tr", { class: "row", tabindex: "0", "aria-expanded": String(open), onclick: () => { open ? S.open.delete(d.rule_id) : S.open.add(d.rule_id); renderDetections(); }, onkeydown: e => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); e.currentTarget.click(); } } },
      h("td", {}, sevBadge(d.level)), h("td", {}, hl(d.title, S.q)), h("td", { class: "mono" }, fmt(d.count)), h("td", { class: "hide-sm mono" }, (d.first_seen || "").slice(0, 19)), h("td", { class: "hide-sm mono" }, (d.last_seen || "").slice(0, 19)), h("td", { class: "hide-sm" }, d.techniques.map(t => h("span", { class: "tag" }, t)))));
    if (open) body.append(h("tr", { class: "detail" }, h("td", { colspan: 6 }, detail(d))));
  }
  $("#dtable").replaceChildren(h("thead", {}, h("tr", {}, th("level", "Severity"), th("title", "Rule"), th("count", "Events"), th("first_seen", "First seen", "hide-sm"), th("last_seen", "Last seen", "hide-sm"), h("th", { class: "hide-sm" }, "Techniques"))), body);
  $("#dempty").hidden = list.length > 0;
  const f = []; if (S.technique) f.push(["Technique " + S.technique, () => S.technique = ""]); if (S.tactic) f.push(["Tactic " + S.tactic, () => S.tactic = ""]); if (S.host) f.push(["Host " + S.host, () => S.host = ""]); if (S.rule) f.push(["Rule", () => S.rule = ""]); if (S.range) f.push(["Time range", () => S.range = null]);
  $("#active").replaceChildren(...f.map(([l, fn]) => h("button", { class: "chip", type: "button", onclick: () => { fn(); renderAll(); } }, l + " ✕")));
}
function detail(d) {
  const ev = d.events;
  return h("div", {},
    d.description && h("p", {}, hl(d.description, S.q)), h("p", {}, d.tags.map(t => h("span", { class: "tag" }, t))),
    d.falsepositives.length ? h("p", { class: "sub" }, "False positives: " + d.falsepositives.join("; ")) : null,
    d.references.length ? h("p", { class: "sub" }, "References: ", d.references.map(r => /^https:\/\//.test(r) ? [h("a", { href: r, target: "_blank", rel: "noopener noreferrer" }, r), " "] : [r + " "])) : null,
    h("h2", {}, ev === null ? "Matched events (not included in this report)" : `Matched events (${ev.length} of ${fmt(d.count)}${d.events_truncated ? ", truncated" : ""})`),
    ev && ev.map((e, i) => h("dl", { class: "kv" }, Object.entries(e).sort((a, b) => (NOTABLE.has(b[0]) - NOTABLE.has(a[0]))).flatMap(([k, v]) => [h("dt", { class: NOTABLE.has(k) ? "key" : "" }, k), h("dd", {}, hl(v, S.q))]))),
    h("details", {}, h("summary", {}, "Sigma rule"), h("pre", {}, d.rule_yaml)));
}

// ---- filters & chrome --------------------------------------------------
function renderFilters() {
  $("#sevchips").replaceChildren(...SEV.map(s => { const c = h("button", { class: "chip", type: "button", "aria-pressed": String(S.sev.has(s)), onclick: () => { S.sev.has(s) ? S.sev.delete(s) : S.sev.add(s); renderAll(); } }, s);
    c.style.setProperty("--sev", `var(--sev-${s})`); c.style.setProperty("--sev-bg", `var(--sev-${s}-bg)`); c.style.setProperty("--sev-fg", `var(--sev-${s}-fg)`); return c; }));
  const opt = (sel, items, cur, all) => { sel.replaceChildren(h("option", { value: "" }, all), ...items.map(([v, l]) => h("option", { value: v, selected: v === cur }, l))); };
  opt($("#f-tactic"), A.tactics.filter(t => R.detections.some(d => d.tactics.includes(t.short))).map(t => [t.short, t.name]), S.tactic, "All tactics");
  opt($("#f-host"), [...new Set(R.detections.flatMap(d => (d.facets.hosts || []).map(x => x[0])))].map(x => [x, x]), S.host, "All hosts");
  opt($("#f-rule"), R.detections.map(d => [d.rule_id, d.title]), S.rule, "All rules");
}
function renderAll() { renderFilters(); renderMap(); renderTimeline(); renderDetections(); }
function wire() {
  $("#dl-json").addEventListener("click", () => download(`sigmalens-report-${rid}.json`, JSON.stringify(R, null, 2), "application/json"));
  $("#dl-json-lite").addEventListener("click", () => { const c = JSON.parse(JSON.stringify(R)); c.detections.forEach(d => { d.events = null; d.events_truncated = false; }); c.metadata.matched_events_mode = "none"; download(`sigmalens-report-${rid}-no-events.json`, JSON.stringify(c, null, 2), "application/json"); });
  $("#dl-csv").addEventListener("click", () => { const q = v => { v = v == null ? "" : String(v); if (/^[=+\-@\t\r]/.test(v)) v = "'" + v; return '"' + v.replace(/"/g, '""') + '"'; };
    download(`sigmalens-detections-${rid}.csv`, ["rule_id,title,level,count,first_seen,last_seen,techniques,tactics"].concat(R.detections.map(d => [d.rule_id, d.title, d.level, d.count, d.first_seen, d.last_seen, d.techniques.join(";"), d.tactics.join(";")].map(q).join(","))).join("\n"), "text/csv"); });
  $("#dl-nav").addEventListener("click", () => { const sc = { informational: 1, low: 2, medium: 3, high: 4, critical: 5 };
    download(`sigmalens-navigator-layer-${rid}.json`, JSON.stringify({ name: "SigmaLens " + rid.slice(0, 8), domain: "enterprise-attack", versions: { attack: R.metadata.attack_version.split(".")[0], navigator: "5.1.0", layer: "4.5" }, gradient: { colors: ["#ffe9a8", "#e0301e"], minValue: 1, maxValue: 5 }, techniques: R.attack_techniques.map(t => ({ techniqueID: t.id, score: sc[t.max_level], comment: `${t.count} detections` })) }, null, 2), "application/json"); });
  $("#dl-svg").addEventListener("click", exportSvg); $("#dl-png").addEventListener("click", exportPng);
  $("#f-tactic").addEventListener("change", e => { S.tactic = e.target.value; renderAll(); });
  $("#f-host").addEventListener("change", e => { S.host = e.target.value; renderAll(); });
  $("#f-rule").addEventListener("change", e => { S.rule = e.target.value; renderAll(); });
  $("#q").addEventListener("input", e => { S.q = e.target.value; renderDetections(); });
  $("#mapq").addEventListener("input", e => { S.mapq = e.target.value; renderMap(); });
  $("#only").addEventListener("change", e => { S.only = e.target.checked; renderMap(); });
  $("#hidesub").addEventListener("change", e => { S.hideSub = e.target.checked; renderMap(); });
  $("#heat").addEventListener("change", e => { S.heat = e.target.value; renderMap(); });
  $("#tl-reset").addEventListener("click", () => { S.range = null; renderAll(); });
  document.addEventListener("keydown", e => { if (e.key === "Escape") hideTip(); });
}
renderHeader(); renderSummary(); renderOverview(); renderTop(); wire(); renderAll();
document.documentElement.setAttribute("data-ready", "1");
})();
