// Search templates: which data a kind of log is in, and which of its fields hold IOCs.
// Here are the choice of them in a new search, their list, the page of each one with what
// it covers, and the editor. Uses the helpers in app.js, once both have loaded.
"use strict";

let templates = []; // all of them, by name
const used = new Set(); // ids of those in the new search
let templateDraft = null; // what the editor opens with, such as the data chosen in the form

const splitNames = (target) => target.split(",").filter(Boolean);
const unique = (list) => [...new Set(list)];
const sameList = (a, b) => a.length === b.length && a.every((one) => b.includes(one));
const leavesOut = ({ target }) => splitNames(target).find((name) => name.startsWith("-"));

/// The data and fields of some templates together, with what the analyst adds. It must do
/// the same as `combine` in src/templates.rs: search more rather than less.
function combineTemplates(parts, extra, own) {
  const fields = noRules();
  for (const [name, rule] of Object.entries(fields)) {
    rule.add = unique([...parts.flatMap((part) => part.fields[name].add), ...own[name].add]);
    const shared = parts.length && !extra.length ? parts[0].fields[name].leave_out : [];
    rule.leave_out = unique([
      ...shared.filter((field) => parts.every((part) => part.fields[name].leave_out.includes(field)) && !own[name].add.includes(field)),
      ...own[name].leave_out]);
  }
  return { names: unique([...parts.flatMap(({ target }) => splitNames(target)), ...extra]), fields };
}

const usedTemplates = () => templates.filter(({ id }) => used.has(id));
/// Everything that the new search is going to cover
const wholeChoice = () => combineTemplates(usedTemplates(), [...picked], rules);

/// The rules that turn `base` into `all`, or null if something was taken back
function ownRules(all, parts, extra) {
  const base = combineTemplates(parts, extra, noRules()).fields;
  const own = noRules();
  for (const name of Object.keys(own)) {
    for (const list of ["add", "leave_out"]) own[name][list] = all[name][list].filter((field) => !base[name][list].includes(field));
  }
  const again = combineTemplates(parts, extra, own).fields;
  const same = Object.keys(own).every((name) => ["add", "leave_out"].every((list) => sameList(again[name][list], all[name][list])));
  return same ? own : null;
}

/// Replace the templates in the form with their data and fields, to change those.
function takeApart() {
  const { names, fields } = wholeChoice();
  used.clear();
  picked.clear();
  names.forEach((name) => picked.add(name));
  rules = fields;
}

/// Choose the data and fields of an earlier search. If a template has changed since, its
/// data is listed as it was, and the analyst can switch to how it is now.
function chooseAs({ target, fields, templates: from = [] }) {
  used.clear();
  picked.clear();
  const names = splitNames(target);
  const parts = from.map(({ id, version }) => templates.find((one) => one.id === id && one.version === version));
  if (parts.length && parts.every(Boolean)) {
    const theirs = parts.flatMap((part) => splitNames(part.target));
    const extra = names.filter((name) => !theirs.includes(name));
    const own = ownRules(fields, parts, extra);
    if (own && theirs.every((name) => names.includes(name))) {
      parts.forEach(({ id }) => used.add(id));
      extra.forEach((name) => picked.add(name));
      rules = own;
      return;
    }
  }
  names.forEach((name) => picked.add(name));
  rules = structuredClone(fields);
  const there = from.filter(({ id }) => templates.some((one) => one.id === id));
  if (there.length && there.length === from.length) changedSince = { from, names, fields };
}
let changedSince = null;

/// The same choice with the templates as they are now
async function useTemplatesNow({ from, names, fields }) {
  const all = await Promise.all(from.map(({ id }) => api(`templates/${id}`)));
  const then = all.map(({ versions }, i) => versions.find(({ version }) => version === from[i].version));
  const theirs = then.flatMap(({ target }) => splitNames(target));
  const extra = names.filter((name) => !theirs.includes(name));
  await loadTemplates();
  used.clear();
  from.forEach(({ id }) => used.add(id));
  picked.clear();
  extra.forEach((name) => picked.add(name));
  rules = ownRules(fields, then, extra) ?? noRules();
  changedSince = null;
  drawTargets();
}

async function loadTemplates() {
  const before = usedTemplates();
  ({ templates } = await api("templates"));
  for (const old of before.filter(({ id }) => !templates.some((one) => one.id === id))) {
    // Deleted just now. The search in the form must not get smaller without a word.
    used.delete(old.id);
    splitNames(old.target).forEach((name) => picked.add(name));
  }
}

/// Your own last ones first, then what the team uses most
const byUse = (a, b) => (b.last_used_by_you ?? "").localeCompare(a.last_used_by_you ?? "") || b.searches - a.searches || a.name.localeCompare(b.name);
const fitsTemplate = ({ name, description, target, owner }, text) =>
  [name, description, target, owner ?? ""].some((part) => part.toLowerCase().includes(text.toLowerCase().replaceAll("*", "")));

// ---- Templates in a new search ----

const FEW_TEMPLATES = 5;
let allTemplates = false;

/// The first rows in the list of data
function templateRows(text) {
  const fitting = templates.filter((one) => fitsTemplate(one, text)).sort(byUse);
  if (!fitting.length) return [];
  const shown = text || allTemplates ? fitting : fitting.filter((one, i) => i < FEW_TEMPLATES || used.has(one.id));
  return [
    el("p", { className: "group" }, "Templates"),
    ...shown.map((one) => el("label", { className: "template", data: { tip: [one.description, ...splitNames(one.target).slice(0, 12)].filter(Boolean).join("\n") } },
      el("input", { type: "checkbox", checked: used.has(one.id), onchange: (event) => {
        if (event.target.checked) used.add(one.id); else used.delete(one.id);
        drawTargets();
      } }), icon("bookmark"), el("span", { className: "strong" }, one.name), one.description && el("span", { className: "hint" }, one.description))),
    shown.length < fitting.length && el("button", { type: "button", className: "more", onclick: () => { allTemplates = true; drawTargets(); } }, `Show all ${count(fitting.length)} templates`),
    el("p", { className: "group" }, "Data streams and indices"),
  ].filter(Boolean);
}

const templateChips = () => usedTemplates().map((one) => el("span", { className: "pill", role: "group", ariaLabel: `Template ${one.name}` },
  el("a", { href: `#/template/${one.id}`, data: { tip: "See what this template covers" } }, icon("bookmark"), one.name),
  iconButton("ungroup", "List its data and fields one by one, to change them for this search", () => { takeApart(); drawTargets(); }, { label: `List the data of ${one.name} one by one` }),
  iconButton("x", "Remove", () => { used.delete(one.id); drawTargets(); }, { label: `Remove ${one.name}` })));

/// What to know about the templates in the form
function templateNotes() {
  const parts = usedTemplates();
  const notes = [];
  if (changedSince) {
    const button = el("button", { type: "button", className: "link", onclick: () => act(button, () => useTemplatesNow(changedSince)) }, `Use ${changedSince.from.length > 1 ? "them" : "it"} as now`);
    notes.push(el("p", { className: "hint" }, `This is the data from then. ${changedSince.from.map(({ name }) => name).join(", ")} may have changed since. `, button));
  }
  const out = parts.find(leavesOut);
  if (parts.length + (picked.size ? 1 : 0) > 1 && (out || [...picked].some((name) => name.startsWith("-")))) {
    notes.push(el("p", { className: "hint warn" }, out ? `${out.name} leaves out data (${leavesOut(out)}), so it can only be used on its own.` : "To leave out data of a template, list its data one by one first."));
  }
  const { fields } = wholeChoice();
  const back = parts.flatMap((part) => Object.keys(CLASSES).flatMap((name) => part.fields[name].leave_out.filter((field) => !fields[name].leave_out.includes(field) && !rules[name].add.includes(field)).map((field) => [name, field])));
  if (back.length) {
    const [it, those] = new Set(back.map(([, field]) => field)).size > 1 ? ["them", "these"] : ["it", "this"];
    notes.push(el("p", { className: "hint" }, `Also searched: ${unique(back.map(([, field]) => field)).join(", ")}. A template leaves ${those} out, but the other data may need ${it}. `,
      el("button", { type: "button", className: "link", onclick: () => {
        for (const [name, field] of back) rules[name].leave_out = unique([...rules[name].leave_out, field]);
        drawTargets();
      } }, `Leave ${it} out everywhere`)));
  }
  return notes;
}

function saveAsTemplate() {
  const { names, fields } = wholeChoice();
  templateDraft = { target: names.join(","), fields, forSearch: true };
  location.hash = "#/template/new";
}

function searchWith(id) {
  used.clear();
  picked.clear();
  rules = noRules();
  used.add(id);
  changedSince = null;
  chosenFor = true;
  location.hash = "#/";
}
let chosenFor = false; // whether a template was chosen before the form opened

// ---- What a template covers ----

const COVERAGE_LIFETIME = 10 * 60_000;
const COVERAGE_ROWS = 50;
const coverages = new Map(); // what was checked -> { when, found }

/// The columns: the types of IOC in each, by what to call them
const IOC_COLUMNS = { IPs: { ip: "IPs" }, Domains: { "domain+subdomains": "Domains" }, Hashes: { md5: "MD5", sha1: "SHA-1", sha256: "SHA-256" } };

/// How one kind of data can be searched for the IOCs in a column
function coverageOf(source, column) {
  const all = Object.entries(IOC_COLUMNS[column]).map(([type, label]) => ({ label, ...source.types[type] }));
  const read = source.indices - source.unread;
  if (!read) return { state: "unknown", fields: [], notes: [] };
  const covered = all.filter((one) => one.covered);
  const fields = unique((covered.length ? covered : all).flatMap((one) => one.fields.map(({ field }) => field)));
  const problems = unique(all.flatMap((one) => one.not_searchable.map(({ detail }) => detail)));
  const least = Math.min(...covered.map((one) => one.covered));
  const notes = [
    covered.length && covered.length < all.length && `Only ${covered.map(({ label }) => label).join(" and ")}`,
    covered.length && least < read && `In ${count(least)} of ${plural(read, "index", "indices")}`,
    ...problems,
  ].filter(Boolean);
  if (problems.length) return { state: "problem", fields, notes };
  if (covered.length) return { state: least < read ? "some" : "yes", fields, notes };
  return all.some((one) => one.perhaps) ? { state: "perhaps", fields, notes: ["Can hold anything, so maybe these too"] } : { state: "no", fields, notes };
}

const COVERAGE_ICONS = { yes: "circle-check", some: "circle-alert", problem: "circle-alert", perhaps: "circle-help", unknown: "circle-help", no: "circle-minus" };
const COVERAGE_WORDS = { yes: "Searched", some: "Searched in part", problem: "Partly not searchable", perhaps: "Perhaps", unknown: "Could not be checked", no: "No field for these" };

function coverageCell(source, column) {
  const { state, fields, notes } = coverageOf(source, column);
  const shown = fields.slice(0, fields.length > 3 ? 2 : 3);
  const more = fields.length - shown.length;
  return el("td", { className: `covers ${state}`, data: { tip: [`${COVERAGE_WORDS[state]}${fields.length ? ":" : ""}`, ...fields].join("\n") } },
    el("div", {}, icon(COVERAGE_ICONS[state]), el("span", { className: "unseen" }, `${COVERAGE_WORDS[state]}. `),
      fields.length ? el("span", { className: "mono" }, shown.join(", "), more > 0 && ` and ${more} more`) : el("span", {}, state === "no" ? "none" : "not known")),
    notes.map((note) => el("p", {}, note)));
}

/// Standalone indices that the list of data shows as one pattern are one row here too.
function asListed(sources) {
  const patterns = targets.filter(({ name }) => name.includes("*")).map(({ name }) => ({ name, fits: wildcard(name) }));
  const rows = new Map();
  for (const source of sources) {
    const name = patterns.find(({ fits }) => fits.test(source.name))?.name ?? source.name;
    const row = rows.get(name);
    if (!row) { rows.set(name, { ...structuredClone(source), name }); continue; }
    row.indices += source.indices;
    row.unread += source.unread;
    for (const [type, more] of Object.entries(source.types)) {
      const all = row.types[type];
      all.covered += more.covered;
      all.perhaps += more.perhaps;
      all.fields.push(...more.fields);
      all.not_searchable.push(...more.not_searchable);
    }
  }
  return [...rows.values()];
}

function coverageTable({ sources: each, empty: nothing }) {
  const sources = asListed(each);
  const warnings = [
    nothing.length && `${nothing.join(", ")} ${nothing.length > 1 ? "find" : "finds"} nothing that you can read. A search with ${nothing.length > 1 ? "them" : "it"} does not start.`,
    sources.some(({ unread }) => unread) && `The fields of ${plural(sources.reduce((sum, { unread }) => sum + unread, 0), "index", "indices")} could not be read, so nothing is said about them.`,
  ].filter(Boolean).map((text) => el("p", { className: "notice warn" }, text));
  if (!sources.length) return el("div", {}, ...warnings);
  const has = Object.keys(IOC_COLUMNS).map((column) => {
    const n = sources.filter((source) => ["yes", "some"].includes(coverageOf(source, column).state)).length;
    return `for ${column === "IPs" ? column : column.toLowerCase()} in ${n === sources.length ? "all of them" : n ? count(n) : "none"}`;
  });
  const list = el("div");
  const draw = (rows) => list.replaceChildren(
    table(["Data", num("Indices", "th"), ...Object.keys(IOC_COLUMNS)], rows.map((source) => [mono(source.name), num(count(source.indices)), ...Object.keys(IOC_COLUMNS).map((column) => coverageCell(source, column))])),
    rows.length < sources.length && el("p", {}, el("button", { type: "button", onclick: () => draw(sources) }, `Show all ${count(sources.length)}`)) || "");
  draw(sources.slice(0, COVERAGE_ROWS));
  return el("div", {}, el("p", { className: "sub covers-sum" }, `${plural(sources.length, "data stream or index", "data streams and indices")}, as you can see ${sources.length > 1 ? "them" : "it"} now.${sources.length > 1 ? ` Searched ${has.join(", ")}.` : ""}`), ...warnings, list);
}

/// A table that shows what some data and fields cover, and `update` to check others
function coverageView() {
  const node = el("div", { className: "coverage", ariaLive: "polite" });
  let number = 0; // only the newest counts
  let asked = null;
  const update = async (target, fields, again = false) => {
    const mine = ++number;
    asked?.abort(); // the server then stops too
    asked = new AbortController();
    node.ariaBusy = "false";
    if (!target) return node.replaceChildren(empty("Choose data, and this shows what a search would cover."));
    const key = JSON.stringify([target, fields]);
    const known = coverages.get(key);
    if (!again && known && Date.now() - known.when < COVERAGE_LIFETIME) return node.replaceChildren(coverageTable(known.found));
    node.ariaBusy = "true";
    if (!node.childNodes.length) node.replaceChildren(empty("Checking the fields of this data."));
    try {
      const found = await api("templates/check", { target, fields }, {}, asked.signal);
      if (mine !== number) return;
      coverages.set(key, { when: Date.now(), found });
      node.replaceChildren(coverageTable(found));
    } catch (error) {
      if (mine !== number) return;
      node.replaceChildren(el("p", { className: "notice bad" }, `This could not be checked: ${error.message}`));
    }
    node.ariaBusy = "false";
  };
  return { node, update };
}

// ---- The list ----

/// Kinds of log, by words in the names of their data. This only suggests templates.
const KINDS = [
  ["Sign-ins", "key-round", "Who signed in, from where", ["okta", "duo", "auth", "vpn", "ldap", "entra", "saml", "radius", "ad"]],
  ["DNS", "globe", "Names that were looked up", ["dns", "infoblox", "bind", "umbrella"]],
  ["Proxy", "network", "Web traffic through a proxy", ["proxy", "squid", "zscaler", "bluecoat", "netskope", "websense"]],
  ["Firewall", "flame", "Connections that firewalls allowed or blocked", ["firewall", "fw", "panw", "paloalto", "fortinet", "fortigate", "checkpoint", "cisco", "asa", "ftd", "pfsense", "opnsense", "sonicwall", "juniper", "netflow", "suricata", "zeek"]],
  ["Windows", "app-window", "Windows event logs", ["windows", "winlog", "winlogbeat", "wineventlog", "sysmon", "powershell"]],
  ["Endpoint", "monitor", "Files and processes on computers", ["endpoint", "edr", "crowdstrike", "falcon", "defender", "sentinel", "carbonblack", "osquery", "auditd"]],
  ["Email", "mail", "Messages, senders and attachments", ["email", "mail", "exchange", "proofpoint", "mimecast"]],
  ["Cloud", "cloud", "Activity in cloud accounts", ["aws", "cloudtrail", "azure", "gcp", "guardduty", "kubernetes", "k8s"]],
];

/// "logs-panw.panos-emea" becomes "logs-panw.panos-*", which also finds what is added later.
const widened = (name) => name.replace(/^((?:logs|metrics|traces|synthetics)-[^-*]+)-[^-*]+$/, "$1-*");

function kindOf(name) {
  const words = name.toLowerCase().split(/[^a-z0-9]+/);
  return KINDS.find(([, , , known]) => known.some((one) => words.some((word) => (one.length > 2 ? word.startsWith(one) : word === one))));
}

/// The data that no template has, sorted into kinds of log
function uncovered() {
  const has = (names) => {
    const within = coveredBy(names);
    // A template can also have only some of the indices that are listed as one pattern
    return (name) => within(name) || names.some((one) => name.includes("*") && wildcard(name).test(one));
  };
  const all = templates.map(({ target }) => has(splitNames(target)));
  const left = targets.filter(({ name }) => !all.some((one) => one(name))).map(({ name }) => name);
  const kinds = Map.groupBy(left, (name) => kindOf(name)?.[0] ?? "");
  const others = kinds.get("") ?? [];
  return { kinds: KINDS.filter(([name]) => kinds.has(name)).map(([name, icon, description]) => ({ name, icon, description, names: unique(kinds.get(name).map(widened)) })), others };
}

function suggestionCard({ name, icon: sign, description, names }) {
  const same = templates.find((one) => one.name.toLowerCase() === name.toLowerCase());
  const add = same?.can_change && !leavesOut(same);
  const open = () => {
    if (add) {
      templateDraft = { ...same, target: unique([...splitNames(same.target), ...names]).join(",") };
      location.hash = `#/template/${same.id}/edit`;
    } else {
      templateDraft = { name: same ? "" : name, description, target: names.join(",") };
      location.hash = "#/template/new";
    }
  };
  return el("section", { className: "suggestion" },
    el("h3", {}, icon(sign), name), el("p", { className: "sub" }, description),
    el("p", { className: "mono", data: { tip: names.length > 4 ? names.join("\n") : "" } }, names.slice(0, 4).map((one) => el("span", {}, one)), names.length > 4 && el("span", {}, `and ${count(names.length - 4)} more`)),
    el("button", { type: "button", ariaLabel: add ? `Add this data to ${same.name}` : `Make a ${name} template`, onclick: open }, icon(add ? "plus" : "bookmark-plus"), add ? `Add to ${same.name}` : "Make a template"));
}

const usedText = ({ searches, last_used }) => (searches ? `${plural(searches, "search", "searches")}, last on ${day(last_used)}` : "Not used yet");
let findTemplate = null;

async function openTemplates() {
  const mine = visit;
  await Promise.all([loadTemplates(), targetsLoaded || loadData()]);
  if (mine !== visit) return; // the analyst has moved on
  findTemplate ??= el("input", { type: "search", placeholder: "Find by name, data or owner", ariaLabel: "Find a template by name, data or owner" });
  const list = el("div");
  const draw = () => {
    const shown = templates.filter((one) => fitsTemplate(one, findTemplate.value.trim())).sort(byUse);
    const shared = templates.some(({ owner }) => owner);
    list.replaceChildren(shown.length ? table(["Template", "Data", ...(shared ? ["Owner"] : []), "Used", actionsHead()], shown.map((one) => {
      const names = splitNames(one.target);
      const gone = !names.some((name) => !name.startsWith("-") && targets.some((target) => wildcard(name).test(target.name) || wildcard(target.name).test(name)));
      const own = rulesText(one.fields);
      return [
        el("td", { className: "template-name" }, el("a", { href: `#/template/${one.id}` }, icon("bookmark"), one.name), one.description && el("p", { className: "sub" }, one.description)),
        el("td", { className: "data", data: { tip: names.length > 3 ? names.join("\n") : "" } }, el("span", { className: "mono" }, names.slice(0, names.length > 3 ? 2 : 3).map((name) => el("span", {}, name)), names.length > 3 && el("span", {}, `and ${count(names.length - 2)} more`)),
          own && el("p", { className: "hint" }, own), gone && el("p", { className: "hint warn" }, "Finds nothing that you can read")),
        ...(shared ? [one.yours ? "You" : one.owner ?? ""] : []),
        el("td", {}, usedText(one)),
        el("td", { className: "tools" }, iconButton("search", "Search with it", () => searchWith(one.id), { label: `Search with ${one.name}` }),
          one.can_change ? iconButton("pencil", "Edit", () => { location.hash = `#/template/${one.id}/edit`; }, { label: `Edit ${one.name}` })
            : iconButton("copy", "Make a copy", () => copyTemplate(one), { label: `Make a copy of ${one.name}` })),
      ];
    })) : empty("No templates fit this view."));
  };
  findTemplate.oninput = draw;
  const { kinds, others } = uncovered();
  $("templates").replaceChildren(
    el("div", { className: "head" },
      el("div", {}, el("h1", {}, "Templates"), el("p", { className: "sub" }, "Each template is one kind of log: which data it is in, and which fields hold IPs, domains and hashes. Tick one or more in a new search.")),
      el("div", { className: "buttons" }, el("button", { type: "button", className: templates.length ? "" : "primary", onclick: () => { templateDraft = null; location.hash = "#/template/new"; } }, icon("bookmark-plus"), "New template"))),
    ...(templates.length ? [el("div", { className: "tools-row" }, findTemplate), list] : []),
    ...(kinds.length || others.length ? [
      el("h2", {}, templates.length ? "Data in no template" : "Start with your data"),
      el("p", { className: "sub" }, templates.length ? "Whoever searches only with templates misses this. Sorted by name, so check it before you save."
        : "There are no templates yet. These are suggestions from the names of the data that you can read. You see what each one covers before you save it."),
      kinds.length > 0 && el("div", { className: "suggestions" }, kinds.map(suggestionCard)),
      others.length > 0 && el("div", { className: "notice" }, el("p", {}, `${kinds.length ? "Other data" : "Data"} that lauger can't name. Select some to make a template:`),
        el("div", { className: "chips" }, others.slice(0, 40).map((name) => el("button", { type: "button", ariaLabel: `Make a template with ${name}`, onclick: () => { templateDraft = { target: widened(name) }; location.hash = "#/template/new"; } }, icon("plus"), name)),
          others.length > 40 && el("span", { className: "hint" }, `and ${count(others.length - 40)} more`))),
    ].filter(Boolean) : []));
  draw();
}

function copyTemplate({ name, description, target, fields }) {
  templateDraft = { name: `${name} copy`.slice(0, 80), description, target, fields };
  location.hash = "#/template/new";
}

// ---- One template ----

function openTemplate() {
  const [, , id, edit] = location.hash.split("/");
  if (id === "new") return editTemplate(null);
  return edit ? editTemplate(id) : showTemplate(id);
}

/// What one version changed, in words
function changeText(now, before) {
  if (!before) return "Made";
  const [a, b] = [splitNames(now.target), splitNames(before.target)];
  const [more, less] = [a.filter((name) => !b.includes(name)), b.filter((name) => !a.includes(name))];
  return [
    now.name !== before.name && `Renamed from ${before.name}.`,
    now.description !== before.description && "Changed the description.",
    more.length && `Added ${targetName(more.join(","))}.`,
    less.length && `Removed ${targetName(less.join(","))}.`,
    JSON.stringify(now.fields) !== JSON.stringify(before.fields) && `Changed the fields. ${rulesText(now.fields) || "Now only what lauger finds."}`,
  ].filter(Boolean).join(" ") || "Changed the order of its data.";
}

async function showTemplate(id) {
  const mine = visit;
  $("template").replaceChildren();
  const [one] = await Promise.all([api(`templates/${id}`), targetsLoaded || loadData()]);
  if (mine !== visit) return;
  const view = coverageView();
  const check = () => view.update(one.target, one.fields, true);
  const problem = el("p", { className: "r-bad", role: "alert", hidden: true });
  const remove = el("button", { type: "button", className: "danger", onclick: async () => {
    remove.disabled = true;
    try {
      await api(`templates/${id}/delete`, {});
      $("dialog").close();
      location.hash = "#/templates";
    } catch (error) {
      problem.textContent = `${upper(error.message)}.`;
      problem.hidden = false;
      remove.disabled = false;
    }
  } }, icon("trash-2"), user ? "Delete for everyone" : "Delete");
  const askToDelete = () => openDialog(`Delete ${one.name}?`,
    el("p", {}, `${one.searches ? `It was used in ${plural(one.searches, "search", "searches")}. Those stay as they are, because each has its own copy.` : "No search has used it."} This can't be undone.`),
    problem, el("p", { className: "buttons" }, remove));
  const people = [
    one.owner && `Belongs to ${one.yours ? "you" : one.owner}.`,
    one.changed && `Changed ${one.changed_by && one.changed_by !== one.owner ? `by ${one.changed_by} ` : ""}on ${utc(one.changed)} UTC.`,
    `${usedText(one)}.`,
  ].filter(Boolean).join(" ");
  const own = rulesText(one.fields);
  const versions = one.versions;
  $("template").replaceChildren(
    el("div", { className: "head" },
      el("div", {}, el("h1", {}, icon("bookmark"), one.name), one.description && el("p", {}, one.description), el("p", { className: "sub" }, people)),
      el("div", { className: "buttons" },
        el("button", { type: "button", className: "primary", onclick: () => searchWith(one.id) }, icon("search"), "Search with it"),
        one.can_change && el("a", { href: `#/template/${id}/edit`, className: "button" }, icon("pencil"), "Edit"),
        iconButton("copy", "Make a copy that belongs to you", () => copyTemplate(one)),
        one.can_change && iconButton("trash-2", "Delete", askToDelete))),
    el("h2", {}, "Data"), el("p", { className: "mono names" }, splitNames(one.target).map((name) => el("span", {}, name))),
    el("h2", {}, "Fields"), el("p", {}, own ? `The ones that lauger finds, with changes. ${own}` : "The ones that lauger finds in each index."),
    el("div", { className: "head" }, el("h2", {}, "What it covers"), iconButton("rotate-ccw", "Check again", check)),
    view.node,
    ...(versions.length > 1 ? [
      el("h2", {}, "Versions"),
      table([num("Version", "th"), "Changed (UTC)", ...(one.owner ? ["By"] : []), "What changed", ...(one.can_change ? [actionsHead()] : [])], versions.map((version, i) => [
        num(String(version.version)), time(version.changed), ...(one.owner ? [version.changed_by ?? ""] : []), changeText(version, versions[i + 1]),
        ...(one.can_change ? [el("td", { className: "tools" }, i > 0 && iconButton("history", "Bring this version back", () => { templateDraft = { ...version, version: one.version }; location.hash = `#/template/${id}/edit`; }, { label: `Bring back version ${version.version}` }))] : []),
      ])),
    ] : []));
  drawTitle();
  view.update(one.target, one.fields);
}

/// Make a template, or change the one with this id.
async function editTemplate(id) {
  const mine = visit;
  const draft = templateDraft;
  templateDraft = null;
  $("template").replaceChildren();
  const [old] = await Promise.all([id && api(`templates/${id}`), targetsLoaded || loadData()]);
  if (mine !== visit) return;
  if (old && !old.can_change) return location.replace(`#/template/${id}`);
  const start = { name: "", description: "", target: "", fields: noRules(), ...old, ...draft };
  let version = old?.version;
  const fields = structuredClone(start.fields);
  const chosen = new Set(splitNames(start.target));
  const name = el("input", { type: "text", id: "template-name", maxLength: 80, value: start.name, placeholder: "Firewall", autocomplete: "off", required: true });
  const description = el("input", { type: "text", id: "template-description", maxLength: 300, value: start.description, placeholder: "What it is for, and what to know about it", autocomplete: "off" });
  const problem = el("div", { role: "alert" });
  const view = coverageView();

  // The data and its fields are looked up again a moment after each change
  let about = { fields: null, used: {}, suggested: {} };
  let timer;
  let number = 0;
  const target = () => [...chosen].join(",");
  const look = async () => {
    const own = ++number;
    view.update(target(), fields);
    if (!chosen.size) { about = { fields: null, used: {}, suggested: {} }; return editor.draw(); }
    try {
      const reply = await api("fields", { target: target(), fields });
      if (own !== number || mine !== visit) return;
      about = reply;
      listFields(reply.fields);
    } catch {
      about = { fields: null, used: {}, suggested: {} }; // the check says what is wrong
    }
    editor.draw();
  };
  const changed = () => { clearTimeout(timer); timer = setTimeout(look, 500); };
  const editor = rulesEditor(fields, () => about, changed);
  const data = dataPicker(chosen, changed);

  const submit = async (button) => {
    data.finish();
    editor.finish();
    button.disabled = true;
    problem.replaceChildren();
    try {
      const saved = await api(old ? `templates/${id}` : "templates", { name: name.value, description: description.value, target: target(), fields, ...(old && { version }) });
      clearTimeout(timer);
      await loadTemplates();
      if (draft?.forSearch) return searchWith(saved.id);
      location.hash = `#/template/${saved.id}`;
    } catch (error) {
      const text = el("p", {}, `${upper(error.message)}.`);
      if (error.current) {
        const { current } = error;
        const anyway = el("button", { type: "button", onclick: () => { version = current.version; submit(anyway); } }, icon("check"), "Save mine anyway");
        const theirs = el("button", { type: "button", onclick: () => { templateDraft = null; route(); } }, icon("rotate-ccw"), "Start again from theirs");
        problem.replaceChildren(el("div", { className: "notice bad" }, text,
          el("p", {}, `${current.changed_by ?? "Someone"}, on ${utc(current.changed)} UTC: ${changeText(current, old)}`), el("p", { className: "buttons" }, theirs, anyway)));
      } else problem.replaceChildren(el("div", { className: "notice bad" }, text));
      problem.scrollIntoView({ block: "nearest" });
    }
    button.disabled = false;
  };
  const save = el("button", { className: "primary" }, icon("check"), "Save template");
  const field = (label, input, hint) => el("section", { className: "field" }, el("div", { className: "label" }, el("label", { htmlFor: input.id }, label)), input, hint && el("p", { className: "hint" }, hint));
  $("template").replaceChildren(
    el("h1", {}, old ? `Edit ${old.name}` : "New template"),
    el("form", { className: "two", onsubmit: (event) => { event.preventDefault(); submit(save); } },
      el("div", {},
        field("Name", name), field("Description", description, user ? "Everyone who signs in can use this template. Only you and admins can change it, and it gives nobody access to more data." : ""),
        el("section", { className: "field" }, el("div", { className: "label" }, el("label", { htmlFor: "template-find" }, "Data")), data.node)),
      el("section", {},
        el("h2", { className: "as-label" }, "Fields that hold IOCs"),
        el("p", { className: "hint" }, "lauger finds these in each index. Untick what misleads, such as an address that is in every event, and add what it can't know. To leave out a pattern, type it with a minus: -nat.*"),
        editor.node),
      el("section", { className: "wide" }, el("h2", {}, "What it covers"), view.node),
      el("div", { className: "wide" }, problem),
      el("p", { className: "actions" }, save, el("a", { href: old ? `#/template/${id}` : draft?.forSearch ? "#/" : "#/templates", className: "button" }, "Cancel"))));
  drawTitle();
  if (matchMedia("(hover: hover)").matches) name.focus({ preventScroll: true });
  editor.draw();
  look().catch(showError);
}

/// A list to choose data from, for the editor. Changes the set it is given.
function dataPicker(chosen, changed) {
  const find = el("input", { type: "text", id: "template-find", placeholder: "Filter, or type a pattern such as logs-*", autocomplete: "off", spellcheck: false });
  const chips = el("div", { className: "chips" });
  const list = el("div", { className: "targets" });
  const missing = el("p", { className: "hint warn" });
  const edit = (change) => { change(); draw(); changed(); };
  const finish = () => {
    const names = find.value.split(/[\s,]+/).filter(Boolean);
    find.value = "";
    if (names.length) edit(() => names.forEach((name) => chosen.add(name)));
  };
  const draw = () => {
    const within = coveredBy([...chosen]);
    const text = find.value.trim();
    chips.replaceChildren(...[...chosen].map((name) => el("button", { type: "button", ariaLabel: `Remove ${name}`, data: { tip: "Remove" }, onclick: () => edit(() => chosen.delete(name)) }, name, icon("x"))),
      ...(text && !chosen.has(text) ? [el("button", { type: "button", onclick: finish }, icon("plus"), `Add ${text}`)] : []));
    const rows = shownTargets(text).slice(0, 500).map(({ name, note }) => {
      const by = !chosen.has(name) && within(name);
      return el("label", {}, el("input", { type: "checkbox", checked: chosen.has(name) || Boolean(by), disabled: Boolean(by), onchange: (event) => edit(() => (event.target.checked ? chosen.add(name) : chosen.delete(name))) }),
        el("span", {}, name), (by || note) && el("span", { className: "hint" }, by ? `in ${by}` : note));
    });
    const top = list.scrollTop;
    list.replaceChildren(...(rows.length ? rows : [el("p", {}, "Nothing in the list matches.")]));
    list.scrollTop = top;
    const gone = notListed([...chosen]);
    missing.hidden = !gone.length;
    missing.textContent = `You can't read anything called ${gone.slice(0, 5).join(", ")}${gone.length > 5 ? ` and ${gone.length - 5} more` : ""}.`;
  };
  find.addEventListener("input", draw);
  find.addEventListener("keydown", (event) => { if (event.key === "Enter") { event.preventDefault(); finish(); } });
  draw();
  return { node: el("div", {}, find, chips, missing, list, el("p", { className: "hint" }, "A pattern such as logs-* also finds data that is added later. To leave some out, type it with a minus: -logs-old-*")), finish };
}
