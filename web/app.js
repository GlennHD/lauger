// The hunt page. It only talks to the lauger server that serves it.
// Log data is untrusted: it is always added as text, never as HTML.
"use strict";

const $ = (id) => document.getElementById(id);
const TIERS = ["hot", "warm", "cold", "frozen"];

/// Make an element: el("a", { href: "#/" }, "text", child, ...)
function el(tag, props = {}, ...children) {
  const { data, ...rest } = props;
  const node = Object.assign(document.createElement(tag), rest);
  Object.assign(node.dataset, data);
  node.append(...children.flat().filter((child) => child !== null && child !== undefined && child !== false));
  return node;
}

function table(headings, rows) {
  const cell = (tag) => (value) => {
    if (value instanceof Node && /^T[DH]$/.test(value.nodeName)) return value;
    return el(tag, {}, value);
  };
  return el("div", { className: "scroll" },
    el("table", {},
      el("thead", {}, el("tr", {}, headings.map(cell("th")))),
      el("tbody", {}, rows.map((row) => el("tr", {}, row.map(cell("td")))))));
}
const num = (text, tag = "td") => el(tag, { className: "num" }, text);
const mono = (text) => el("td", { className: "mono" }, text);
const time = (text) => el("td", { className: "time" }, text ? utc(text) : "");

const count = (n) => n.toLocaleString("en-US");
const plural = (n, one, many = one + "s") => `${count(n)} ${n === 1 ? one : many}`;
const utc = (text) => new Date(text).toISOString().slice(0, 19).replace("T", " ");
const day = (text) => new Date(text).toISOString().slice(0, 10);

function size(bytes) {
  const units = ["B", "KB", "MB", "GB", "TB", "PB"];
  let i = 0;
  while (bytes >= 1024 && i < units.length - 1) { bytes /= 1024; i += 1; }
  return `${i === 0 ? bytes : bytes.toFixed(1)} ${units[i]}`;
}

/// A hunt can cover hundreds of data streams, so name only the first few.
function targetName(target) {
  const names = target.split(",");
  return names.length > 4 ? `${names.slice(0, 3).join(", ")} and ${names.length - 3} more` : names.join(", ");
}

async function api(path, body) {
  const options = body === undefined ? {} : {
    method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body),
  };
  let reply;
  try {
    reply = await fetch("/api/" + path, options);
  } catch {
    throw new Error("Can't reach the lauger server. Hunts carry on while it is running.");
  }
  const json = await reply.json().catch(() => ({}));
  if (reply.status === 401 && path !== "sign-in") {
    showSignIn();
    throw new Error("Sign in to go on. Running hunts carry on.");
  }
  if (!reply.ok) throw Object.assign(new Error(json.error || `The server replied ${reply.status}`), json);
  return json;
}

function showError(error) {
  $("error").textContent = error ? error.message : "";
  $("error").hidden = !error;
}

/// Run something a button started, showing any error and blocking double clicks.
async function act(button, work) {
  button.disabled = true;
  showError(null);
  try { await work(); } catch (error) { showError(error); }
  button.disabled = false;
}

// ---- Signing in ----

let user = null; // stays null on a server without sign-in

function showSignIn() {
  clearTimeout(pollTimer);
  visit += 1;
  for (const id of ["nav", "user", "new", "hunts", "hunt"]) $(id).hidden = true;
  $("sign-in").hidden = false;
}

function showUser(name) {
  // Nothing of the hunter before may stay on the page
  if (user && name !== user) return location.reload();
  user = name;
  $("user-name").textContent = name ?? "";
  $("user").hidden = !name;
  $("nav").hidden = false;
  $("sign-in").hidden = true;
  route();
}

const drawWay = () => {
  const byKey = $("sign-in-form").elements.way.value === "key";
  $("way-key").hidden = !byKey;
  $("way-password").hidden = byKey;
};

async function signIn() {
  const byKey = $("sign-in-form").elements.way.value === "key";
  const session = await api("sign-in", byKey
    ? { api_key: $("api-key").value }
    : { username: $("username").value, password: $("password").value });
  $("password").value = $("api-key").value = "";
  showUser(session.user);
}

async function signOut() {
  await api("sign-out", {});
  location.reload();
}

async function begin() {
  const session = await api("session");
  if (session.sign_in && !session.user) showSignIn(); else showUser(session.user);
}

// ---- New hunt ----

let targets = [];
const picked = new Set();
let checkTimer;
let checkNumber = 0;

async function loadTargets() {
  const found = await api("targets");
  targets = [
    ...found.data_streams.map((name) => ({ name, note: "" })),
    ...found.patterns.map(({ pattern, indices }) => ({ name: pattern, note: plural(indices, "index", "indices") })),
  ];
  drawTargets();
}

function shownTargets() {
  const find = $("find").value.trim().toLowerCase();
  // With a * it is a pattern, otherwise any part of the name matches
  const parts = find.split("*").map((part) => part.replace(/[.+?^${}()|[\]\\]/g, "\\$&"));
  const pattern = new RegExp(find.includes("*") ? `^${parts.join(".*")}$` : parts[0]);
  return targets.filter((target) => pattern.test(target.name.toLowerCase()));
}

function drawTargets() {
  const find = $("find").value.trim();
  const shown = shownTargets();
  const toggle = (name) => (event) => {
    if (event.target.checked) picked.add(name); else picked.delete(name);
    drawTargets();
  };
  const rows = shown.map(({ name, note }) => el("label", {},
    el("input", { type: "checkbox", checked: picked.has(name), onchange: toggle(name) }),
    el("span", {}, name), note && el("span", { className: "hint" }, note)));
  const top = $("targets").scrollTop;
  $("targets").replaceChildren(...(rows.length ? rows : [el("p", {}, "Nothing in the list matches.")]));
  $("targets").scrollTop = top;

  const chips = [...picked].map((name) => el("button", {
    type: "button", title: "Remove", onclick: () => { picked.delete(name); drawTargets(); },
  }, `${name} ×`));
  if (find && !picked.has(find)) {
    chips.push(el("button", { type: "button", onclick: addTyped }, `Add ${find}`));
  }
  $("picked").replaceChildren(...chips);
  $("target-count").textContent = picked.size ? `${picked.size} chosen` : "";
}

function addTyped() {
  for (const name of $("find").value.split(/[\s,]+/).filter(Boolean)) picked.add(name);
  $("find").value = "";
  drawTargets();
}

// The IOC table. The server works out and checks the types, so that the page
// and the command line always agree.

const TYPES = {
  ip: "IP", cidr: "IP range", domain: "Domain", "domain+subdomains": "Domain + subdomains",
  md5: "MD5", sha1: "SHA-1", sha256: "SHA-256",
};
// Other names for the types in people's spreadsheets, without spaces and dashes
const TYPE_WORDS = {
  ip: "ip", ipv4: "ip", ipv6: "ip", ipaddress: "ip", ipaddr: "ip", cidr: "cidr", iprange: "cidr", subnet: "cidr",
  domain: "domain", domainname: "domain", hostname: "domain", fqdn: "domain", md5: "md5", sha1: "sha1", sha256: "sha256",
};
const typeNamed = (text) => TYPE_WORDS[text.toLowerCase().replace(/[^a-z0-9]/g, "")] ?? "";

const iocRows = () => [...$("iocs").rows];
const iocInput = (row) => row.querySelector("input");
const iocType = (row) => row.querySelector("select");
const iocValue = (row) => iocInput(row).value.trim();

function iocRow(value = "", type = "") {
  const row = el("tr", {},
    num(""),
    el("td", {}, el("input", { type: "text", value, ariaLabel: "IOC", autocomplete: "off", spellcheck: false })),
    el("td", {}, el("select", { ariaLabel: "Type" },
      el("option", { value: "" }, "Auto"),
      Object.entries(TYPES).map(([name, label]) => el("option", { value: name }, label)))),
    el("td"),
    el("td", {}, el("button", { type: "button", title: "Remove row", ariaLabel: "Remove row" }, "×")));
  iocType(row).value = type;
  return row;
}

/// Call after any change. There is always an empty row at the end to type in.
function iocsChanged() {
  const last = iocRows().at(-1);
  if (!last || iocValue(last)) $("iocs").append(iocRow());
  iocRows().forEach((row, i) => { row.cells[0].textContent = i + 1; });
  clearTimeout(checkTimer);
  checkTimer = setTimeout(() => checkIocs().catch(showError), 300);
}

/// One line for each row, so line numbers are row numbers.
function iocText() {
  return iocRows().map((row) => {
    const type = iocType(row).value;
    return iocValue(row) && iocValue(row) + (type && `\t${type}`);
  }).join("\n");
}

function searched({ ioc, ioc_type }) {
  if (ioc_type === "domain") return `${ioc} only, not its subdomains`;
  if (ioc_type === "domain+subdomains") return `${ioc.slice(2)} and all its subdomains`;
  if (ioc_type === "cidr") return `Every address in ${ioc}`;
  return ioc_type === "ip" ? ioc : `Files with this ${TYPES[ioc_type]} hash`;
}

/// Check the table and show the outcome on each row. Returns the number of
/// rows with problems.
async function checkIocs() {
  const number = ++checkNumber;
  const rows = iocRows();
  const text = iocText();
  const { iocs, lines } = text.trim() ? await api("iocs", { iocs: text }) : { iocs: [], lines: [] };
  if (number !== checkNumber) return 0; // the table has changed, and a newer check is on its way
  const found = new Map(lines.map((line) => [line.line, line]));
  const first = new Map(); // IOC -> the row it is first on
  let problems = 0;
  let same = 0;
  let domains = 0;
  rows.forEach((row, i) => {
    const line = found.get(i + 1);
    const filled = iocValue(row) !== "";
    const bad = filled && !line?.ioc;
    const key = line?.ioc && `${line.ioc_type} ${line.ioc}`;
    const earlier = key && first.get(key);
    let note = "";
    if (bad) note = line?.reason ?? "Starts with #, so it would be ignored";
    else if (earlier) note = `Same as row ${earlier}, so searched once`;
    else if (key) { note = searched(line); first.set(key, i + 1); }
    problems += bad;
    same += Boolean(earlier);
    domains += line?.ioc_type === "domain";
    row.className = bad ? "bad" : earlier ? "same" : "";
    row.dataset.type = line?.ioc_type ?? "";
    row.cells[3].textContent = note;
    iocInput(row).ariaInvalid = String(bad);
    iocType(row).options[0].textContent = line?.ioc_type ? `${TYPES[line.ioc_type]} (auto)` : "Auto";
  });
  $("ioc-count").textContent = [
    plural(iocs.length, "IOC"), same && plural(same, "duplicate"), problems && plural(problems, "problem"),
  ].filter(Boolean).join(", ");
  $("add-subdomains").hidden = !domains;
  $("remove-problems").hidden = !problems;
  $("clear-iocs").hidden = !text.trim();
  return problems;
}

function removeRows(rows) {
  rows.forEach((row) => row.remove());
  iocsChanged();
}

/// Split copied spreadsheet cells or CSV text into rows of cells.
function readCells(text) {
  const separator = ["\t", ",", ";"].find((c) => text.includes(c));
  const rows = [[""]];
  let quoted = false;
  for (let i = 0; i < text.length; i += 1) {
    const c = text[i];
    const row = rows.at(-1);
    const end = row.length - 1;
    if (quoted) {
      if (c !== '"') row[end] += /\s/.test(c) ? " " : c;
      else if (text[i + 1] === '"') { row[end] += c; i += 1; } else quoted = false;
    } else if (c === '"' && row[end] === "") quoted = true;
    else if (c === separator) row.push("");
    else if (c === "\n") rows.push([""]);
    else if (c !== "\r") row[end] += c;
  }
  const cells = rows.map((row) => row.map((cell) => cell.trim())).filter((row) => row.some(Boolean));
  // A single line such as "a.example, b.example" is a list
  return cells.length === 1 && separator !== "\t" ? cells[0].filter(Boolean).map((cell) => [cell]) : cells;
}

/// Add pasted cells at a row. Columns that hold IOCs are used, and one with
/// their types if there is one. Says which columns were left out.
async function pasteCells(cells, row) {
  const columns = Array.from({ length: Math.max(...cells.map((line) => line.length)) }, (_, i) => cells.map((line) => line[i] ?? ""));
  const checks = await Promise.all(columns.map((column) => api("iocs", { iocs: column.join("\n") })));
  const known = checks.map(({ lines }) => new Set(lines.filter((line) => line.ioc).map((line) => line.line - 1)));
  // Headings are words. Anything else on the first line could be a mistyped IOC.
  const heading = cells.length > 1 && cells[0].every((cell) => /^[\p{L}\p{N} _#()/-]*$/u.test(cell))
    && known.every((lines) => !lines.has(0)) && known.some((lines) => lines.size)
    && cells[0].some((cell) => /^\p{L}/u.test(cell) && !/^[0-9a-f]+$/i.test(cell));
  const body = heading ? 1 : 0;
  const filled = columns.map((column) => column.slice(body).filter(Boolean).length);
  const all = columns.map((_, i) => i);
  const used = all.length === 1 ? all : all.filter((i) => known[i].size && known[i].size * 2 >= filled[i]);
  if (!used.length) {
    $("pasted").textContent = "No column of IOCs was found in what you pasted, so nothing was added.";
    return;
  }
  const types = used.length === 1
    ? all.find((i) => i !== used[0] && columns[i].slice(body).filter(typeNamed).length * 2 >= Math.max(1, filled[i])) : undefined;
  const added = [];
  for (const line of cells.slice(body)) {
    for (const i of used) {
      if (line[i]) added.push(iocRow(line[i], types === undefined ? "" : typeNamed(line[types] ?? "")));
    }
  }
  if (iocValue(row)) row.after(...added); else row.before(...added);
  iocsChanged();
  added.at(-1).scrollIntoView({ block: "nearest" });

  const name = (i) => (heading && cells[0][i] ? `"${cells[0][i]}"` : `column ${i + 1}`);
  const names = (list) => new Intl.ListFormat("en").format(list.map(name));
  const left = all.filter((i) => !used.includes(i) && i !== types && filled[i]);
  $("pasted").textContent = [
    `Added ${plural(added.length, "row")}${all.length > 1 ? ` from ${names(used)}` : ""}.`,
    types !== undefined && `Types came from ${name(types)}.`,
    left.length && `Left out ${names(left)}.`,
    heading && all.length === 1 && `Left out the heading ${name(0)}.`,
  ].filter(Boolean).join(" ");
}

$("iocs").addEventListener("input", (event) => {
  const row = event.target.closest("tr");
  row.className = "";
  row.cells[3].textContent = "";
  iocsChanged();
});
$("iocs").addEventListener("click", (event) => {
  if (!event.target.closest("button")) return;
  const row = event.target.closest("tr");
  const next = row.nextElementSibling ?? row.previousElementSibling;
  removeRows([row]);
  iocInput(next ?? iocRows()[0]).focus();
});
$("iocs").addEventListener("keydown", (event) => {
  if (event.target.tagName !== "INPUT" || event.isComposing) return;
  const step = { Enter: 1, ArrowDown: 1, ArrowUp: -1 }[event.key];
  if (!step) return;
  event.preventDefault();
  const row = event.target.closest("tr");
  const next = step > 0 ? row.nextElementSibling : row.previousElementSibling;
  if (next) iocInput(next).focus();
});
$("iocs").addEventListener("paste", (event) => {
  if (event.target.tagName !== "INPUT") return;
  const cells = readCells(event.clipboardData.getData("text/plain"));
  if (cells.length < 2 && (cells[0] ?? []).length < 2) return; // one value, so an ordinary paste
  event.preventDefault();
  showError(null);
  pasteCells(cells, event.target.closest("tr")).catch(showError);
});
$("add-subdomains").addEventListener("click", () => {
  for (const row of iocRows()) if (row.dataset.type === "domain") iocType(row).value = "domain+subdomains";
  iocsChanged();
});
$("remove-problems").addEventListener("click", () => removeRows(iocRows().filter((row) => row.className === "bad")));
$("clear-iocs").addEventListener("click", () => {
  removeRows(iocRows());
  $("pasted").textContent = "";
  iocInput(iocRows()[0]).focus();
});
iocsChanged();

function drawRange() {
  $("days").hidden = $("range").value !== "days";
  $("dates").hidden = $("range").value !== "dates";
}

function readRange() {
  const choice = $("range").value;
  if (choice !== "dates") return { last: `${choice === "days" ? $("days").value : choice}d` };
  if (!$("from").value) throw new Error("Choose a start date.");
  const range = { from: `${$("from").value}T00:00:00Z` };
  // The end day is included, so stop at the start of the next one
  if ($("to").value) {
    const end = new Date(Date.parse(`${$("to").value}T00:00:00Z`) + 86_400_000);
    if (end < new Date()) range.to = end.toISOString();
  }
  return range;
}

async function createHunt() {
  if ($("find").value.trim()) addTyped();
  if (!iocText().trim()) throw new Error("Add at least one IOC.");
  clearTimeout(checkTimer);
  if (await checkIocs()) {
    iocRows().find((row) => row.className === "bad")?.scrollIntoView({ block: "nearest" });
    throw new Error("Fix or remove the IOC rows marked in red.");
  }
  if (!picked.size) throw new Error("Choose at least one data stream or index.");
  const hunt = await api("hunts", {
    target: [...picked].join(","), iocs: iocText(), search_message: $("message").checked, ...readRange(),
  });
  location.hash = `#/hunt/${hunt.id}`;
}

// ---- List of hunts ----

async function drawHunts() {
  const { hunts } = await api("hunts");
  const rows = hunts.map((hunt) => [
    el("td", {}, el("a", { href: `#/hunt/${hunt.id}`, className: "mono", title: hunt.target }, targetName(hunt.target))),
    el("td", { className: "time" }, `${day(hunt.from)} to ${day(hunt.to)}`),
    num(count(hunt.ioc_count)),
    el("td", { className: hunt.matches ? "num r-match" : "num" }, count(hunt.matches)),
    hunt.state,
  ]);
  $("hunts").replaceChildren(el("h1", {}, "Hunts"), rows.length
    ? table(["Searched", "Range (UTC)", num("IOCs", "th"), num("Matched", "th"), "State"], rows)
    : el("p", {}, "No hunts yet. ", el("a", { href: "#/" }, "Start one.")));
}

// ---- One hunt ----

let hunt = null;
let drawn = "";
let choices = {}; // tier -> true to search it
let gapsOpen = false;

const parts = { head: el("div"), notes: el("div"), choose: el("div"), report: el("div"), events: el("div") };

function drawHunt(latest) {
  // Leave the page alone when nothing changed, so it can be read and clicked
  const text = JSON.stringify(latest);
  if (text === drawn) return;
  const newState = !hunt || hunt.id !== latest.id || hunt.state !== latest.state || !hunt.plan !== !latest.plan;
  drawn = text;
  hunt = latest;
  if (newState) {
    drawHead();
    drawChoices();
  }
  drawReport();
}

const startable = () => ["ready", "stopped", "partial", "failed"].includes(hunt.state);

function drawHead() {
  const link = (path, text) => el("a", { href: `/api/hunts/${hunt.id}/${path}`, download: "" }, text);
  const stop = el("button", {
    onclick: () => act(stop, async () => {
      await api(`hunts/${hunt.id}/stop`, {});
      stop.textContent = "Stopping";
      await refresh();
    }),
  }, "Stop");
  parts.head.replaceChildren(
    el("div", { className: "head" },
      el("div", {},
        el("h1", { title: hunt.target }, targetName(hunt.target)),
        el("p", { className: "sub" },
          `${plural(hunt.ioc_count, "IOC")}, ${utc(hunt.from)} to ${utc(hunt.to)} UTC. `,
          el("strong", {}, `${hunt.state[0].toUpperCase()}${hunt.state.slice(1)}`))),
      el("div", { className: "buttons" },
        hunt.report && link("events.csv", "Matching events (CSV)"),
        hunt.report && link("file", "Results file"),
        ["planning", "searching"].includes(hunt.state) && stop)));
}

/// The tiers in this hunt. An index can be spread over two, such as cold+frozen.
function planTiers() {
  const names = new Set((hunt.plan?.tiers ?? []).flatMap(({ tier }) => tier.split("+")));
  return TIERS.filter((tier) => names.has(tier));
}

const isOut = (tier) => tier.split("+").some((name) => choices[name] === false);

function tierClass(tier) {
  const names = tier.split("+").filter((name) => TIERS.includes(name));
  return names.at(-1) ?? "other";
}
const tierName = (tier) => el("span", { className: `tier ${tierClass(tier)}` }, tier);

/// One band per tier, as wide as its share of the data (or of the indices, if
/// sizes are not known any more). Each band is split into
/// what was searched, what was not, and what is still to do.
function core(tiers, split) {
  const all = tiers.reduce((sum, tier) => sum + tier.bytes, 0) || 1;
  return el("div", { className: "core", ariaHidden: "true" }, tiers.map((tier) => {
    const band = el("span", { className: tierClass(tier.tier) }, split(tier).map(([className, share]) => {
      const part = el("i", { className });
      part.style.flex = `${share} 1 0`;
      return part;
    }));
    band.style.flex = `${tier.bytes / all} 1 0`;
    return band;
  }));
}

function drawChoices() {
  const { plan, state } = hunt;
  parts.choose.replaceChildren();
  if (!startable()) return;
  const before = hunt.report?.tiers ?? [];
  const asked = new Set(before.flatMap((t) => t.tier.split("+")));
  const excluded = new Set(before.filter((t) => t.excluded).flatMap((t) => t.tier.split("+")));
  const ask = plan?.needs_choice ?? [];
  // Heavy tiers are left out until the hunter ticks them once. After that, keep the last choice.
  choices = Object.fromEntries(planTiers().map((tier) =>
    [tier, asked.has(tier) ? !excluded.has(tier) : !ask.includes(tier)]));

  const start = el("button", {
    className: "primary",
    onclick: () => act(start, async () => {
      const tiers = Object.fromEntries(
        Object.entries(choices).map(([tier, search]) => [tier, search ? "search" : "exclude"]));
      await api(`hunts/${hunt.id}/start`, { tiers });
      await refresh();
    }),
  }, state === "ready" ? "Start hunt" : "Search what is missing");
  const picture = el("div");
  const warning = el("p");
  const draw = () => {
    const out = plan.tiers.filter(({ tier }) => isOut(tier));
    const sum = (tiers) => size(tiers.reduce((total, { bytes }) => total + bytes, 0));
    picture.replaceChildren(core(plan.tiers, ({ tier }) => [[isOut(tier) ? "out" : "", 1]]));
    warning.textContent = out.length
      ? `${sum(out)} on ${out.map(({ tier }) => tier).join(", ")} will be excluded. IOCs without matches will show as partial.`
      : "Everything in scope will be searched.";
    start.disabled = plan.total.indices === 0 || out.length === plan.tiers.length;
  };
  const box = (tier) => el("label", { className: "check" },
    el("input", {
      type: "checkbox", checked: choices[tier],
      onchange: (event) => { choices[tier] = event.target.checked; draw(); },
    }),
    el("span", {}, `Search ${tier}`, ask.includes(tier) && el("span", { className: "hint" }, " (slow and heavy)")));

  if (plan) {
    draw();
    const { total } = plan;
    const row = (name, t) => [name, num(count(t.indices)), num(count(t.events)), num(size(t.bytes))];
    if (state === "ready") parts.choose.append(
      el("h2", {}, "What this hunt covers"),
      picture,
      table(["Tier", num("Indices", "th"), num("Events in range", "th"), num("Size", "th")],
        [...plan.tiers.map((t) => row(tierName(t.tier), t)), row("Total", total)]));
    parts.choose.append(
      el("div", { className: "notice buttons" }, planTiers().map(box), start),
      warning);
  } else {
    parts.choose.append(el("p", { className: "buttons" }, start));
  }
}

function resultCell({ result }) {
  const kind = { match: "r-match", "no match": "r-none" }[result];
  // Still running, so "partial" is no cause for concern yet
  return el("td", { className: kind ?? (hunt.state === "searching" ? "r-wait" : "r-partial") }, result);
}

function drawReport() {
  const { plan, report, state, message } = hunt;
  const focus = parts.report.contains(document.activeElement) ? document.activeElement.dataset.ioc : null;
  const noDataBefore = plan?.no_data_before ?? report?.no_data_before;
  const out = [];
  const add = (...nodes) => out.push(...nodes);

  if (message) add(el("div", { className: "notice warn" }, el("p", {}, message)));
  if (state === "planning") add(el("p", {}, "Looking up indices, tiers and sizes."), el("progress"));
  if (plan && plan.total.indices === 0) {
    add(el("div", { className: "notice warn" }, el("p", {}, "No data in this time range, so there is nothing to search.")));
  } else if (noDataBefore) {
    add(el("div", { className: "notice warn" },
      el("p", {}, `No data before ${utc(noDataBefore)} UTC. This hunt says nothing about earlier times.`)));
  }
  parts.notes.replaceChildren(...out.splice(0));
  if (report) {
    if (state === "searching") {
      const { done, total } = report.progress;
      add(el("progress", { max: total || 1, value: done }),
        el("p", { className: "sub" }, `${count(done)} of ${plural(total, "index", "indices")} done. You can close this page; the hunt carries on.`));
    }
    add(...results(report), ...coverage(report));
  }
  parts.report.replaceChildren(...out);
  if (focus) [...parts.report.querySelectorAll("button")].find((b) => b.dataset.ioc === focus)?.focus();
}

function results(report) {
  const order = { match: 0, partial: 1, "no match": 2 };
  const rows = [...report.results].sort((a, b) => order[a.result] - order[b.result]);
  const tally = Object.keys(order)
    .map((name) => [rows.filter((row) => row.result === name).length, name])
    .filter(([n]) => n).map(([n, name]) => `${n} ${name}`).join(", ");
  return [
    el("h2", {}, `Results: ${tally}`),
    table(["Result", "IOC", "Type", num("Events", "th"), "First match (UTC)", "Last match (UTC)", ""], rows.map((row) => [
      resultCell(row), mono(row.ioc), TYPES[row.ioc_type],
      num(row.events ? count(row.events) + (row.events_minimum ? "+" : "") : ""),
      time(row.first_match), time(row.last_match),
      el("td", {}, row.events_saved > 0 && el("button", { data: { ioc: row.ioc }, onclick: () => openEvents(row) }, "Events")),
    ])),
  ];
}

function coverage(report) {
  const out = [el("h2", {}, `Coverage: ${report.coverage}`)];
  if (report.problem && hunt.state !== "searching") out.push(el("p", {}, `${report.problem[0].toUpperCase()}${report.problem.slice(1)}.`));
  if (report.tiers.length) {
    const bytes = Object.fromEntries((hunt.plan?.tiers ?? []).map((t) => [t.tier, t.bytes]));
    const tiers = report.tiers.map((t) => ({
      ...t, bytes: hunt.plan ? bytes[t.tier] ?? 0 : t.indices, left: Math.max(0, t.indices - t.searched - t.partial - t.excluded),
    }));
    out.push(
      core(tiers, (t) => [["", t.searched], ["out", t.partial + t.excluded], ["todo", t.left]].filter(([, n]) => n)),
      table(["Tier", num("Indices", "th"), num("Searched", "th"), num("Partial", "th"), num("Excluded", "th"), num("Not reached", "th")],
        tiers.map((t) => [tierName(t.tier), ...[t.indices, t.searched, t.partial, t.excluded, t.left].map((n) => num(count(n)))])));
  }
  // One line for all the types that are missing from the same number of indices
  const missing = Map.groupBy(report.unmapped, ({ indices }) => indices);
  for (const [indices, group] of missing) {
    const fields = new Intl.ListFormat("en", { type: "disjunction" }).format(group.map((g) => g.fields));
    out.push(el("p", { className: "sub" }, `${plural(indices, "index has", "indices have")} no ${fields} fields.`));
  }
  if (user) out.push(el("p", { className: "sub" }, `Covers only the data that ${user} can read in Elasticsearch.`));
  if (!hunt.search_message) out.push(el("p", { className: "sub" }, "Raw message text was not searched."));
  if (report.undated_events) {
    out.push(el("p", { className: "r-partial" }, `${plural(report.undated_events, "matching event has", "matching events have")} no @timestamp and ${report.undated_events === 1 ? "is" : "are"} not in the results.`));
  }
  if (report.not_searched_count) {
    const gaps = report.not_searched;
    const details = el("details", { open: gapsOpen, ontoggle: () => { gapsOpen = details.open; } },
      el("summary", {}, `Not searched: ${plural(report.not_searched_count, "part")}`),
      table(["Reason", "Index", "From (UTC)", "To (UTC)", "IOC types", "Detail"], gaps.map((gap) =>
        [gap.reason, mono(gap.index), time(gap.from), time(gap.to), gap.ioc_types.map((type) => TYPES[type]).join(", "), gap.detail])),
      gaps.length < report.not_searched_count
        && el("p", { className: "sub" }, `Showing the first ${count(gaps.length)}. The results file has all of them.`));
    out.push(details);
  }
  return out;
}

/// A field of an event, whether it was logged as a.b or as { a: { b } }
function field(event, path) {
  const value = event[path] ?? path.split(".").reduce((node, key) => node?.[key], event);
  return Array.isArray(value) ? value.join(", ") : value;
}

const SUMMARY = ["event.action", "host.name", "user.name", "process.name", "source.ip", "destination.ip", "dns.question.name", "url.domain", "file.name"];

function openEvents({ ioc, events, events_saved }) {
  const id = hunt.id;
  const query = `ioc=${encodeURIComponent(ioc)}`;
  const list = el("tbody");
  let after = null;
  const more = el("button", {
    onclick: () => act(more, async () => {
      const page = await api(`hunts/${id}/events?${query}&limit=100${after === null ? "" : `&after=${after}`}`);
      list.append(...page.events.map(({ index, event }) => {
        const summary = SUMMARY.map((path) => [path, field(event, path)]).filter(([, value]) => value !== undefined && value !== null)
          .map(([path, value]) => `${path}: ${value}`).join("  ");
        const stamp = field(event, "@timestamp");
        const when = Number.isNaN(Date.parse(stamp)) ? String(stamp ?? "") : utc(stamp);
        return el("tr", {}, el("td", { className: "time" }, when), mono(index),
          el("td", {}, el("details", {}, el("summary", { className: "mono" }, summary || "Event"),
            el("pre", {}, JSON.stringify(event, null, 2)))));
      }));
      after = page.next;
      more.hidden = after === null;
    }),
  }, "Load more");
  const heading = el("h2", { tabIndex: -1 }, `Events matching ${ioc}`);
  parts.events.replaceChildren(
    heading,
    el("p", { className: "buttons" },
      el("a", { href: `/api/hunts/${id}/events.csv?${query}`, download: "" }, "Download as CSV"),
      el("button", { onclick: () => parts.events.replaceChildren() }, "Close"),
      events_saved < events && el("span", { className: "sub" }, `${count(events_saved)} of ${count(events)} matching events were saved.`)),
    el("div", { className: "scroll" }, el("table", {},
      el("thead", {}, el("tr", {}, ["Time (UTC)", "Index", "Event"].map((text) => el("th", {}, text)))), list)),
    el("p", {}, more));
  more.click();
  heading.focus();
  heading.scrollIntoView();
}

// ---- Moving between views ----

let pollTimer;
let visit = 0;

/// Fetch the open hunt, and keep doing so while it is running.
async function refresh() {
  clearTimeout(pollTimer);
  const mine = ++visit;
  const id = location.hash.split("/")[2];
  let wait = 5000;
  try {
    const latest = await api(`hunts/${id}`);
    if (mine !== visit) return; // the hunter moved on
    if (lost) { lost = false; showError(null); }
    drawHunt(latest);
    if (!["planning", "searching"].includes(latest.state)) return;
    wait = latest.state === "planning" ? 700 : 1500;
  } catch (error) {
    if (mine !== visit) return;
    lost = true;
    showError(error);
  }
  pollTimer = setTimeout(refresh, wait);
}
let lost = false;

function route() {
  clearTimeout(pollTimer);
  visit += 1;
  lost = false;
  showError(null);
  const [, page = ""] = location.hash.split("/");
  for (const id of ["new", "hunts", "hunt"]) $(id).hidden = id !== (page || "new");
  document.querySelectorAll("nav a").forEach((link) => {
    if (link.hash === `#/${page}`) link.ariaCurrent = "page"; else link.removeAttribute("aria-current");
  });
  if (page === "hunts") {
    drawHunts().catch(showError);
  } else if (page === "hunt") {
    hunt = null;
    drawn = "";
    gapsOpen = false;
    Object.values(parts).forEach((part) => part.replaceChildren());
    refresh();
  } else if (!targets.length) {
    loadTargets().catch(showError);
  }
}

$("hunt").append(parts.head, parts.notes, parts.choose, parts.report, parts.events);
$("form").addEventListener("submit", (event) => {
  event.preventDefault();
  act($("check"), createHunt);
});
$("find").addEventListener("input", drawTargets);
$("find").addEventListener("keydown", (event) => {
  if (event.key === "Enter") { event.preventDefault(); if ($("find").value.trim()) addTyped(); }
});
$("range").addEventListener("change", drawRange);
window.addEventListener("hashchange", () => { if ($("sign-in").hidden) route(); });
$("sign-in-form").addEventListener("submit", (event) => {
  event.preventDefault();
  act($("sign-in-button"), signIn);
});
$("sign-in-form").addEventListener("change", drawWay);
$("sign-out").addEventListener("click", () => act($("sign-out"), signOut));
drawRange();
drawTargets();
drawWay();
begin().catch(showError);
