// Search templates: which data a kind of log is in, and which of its fields hold one
// type of IOC. Each is for one type, because few logs have all of them.
// Here are the choice of them in a new search, their list, the page of each one with what
// it covers, and the editor, which is the same table. Uses the helpers in app.js, once both have loaded.
"use strict";

let templates = []; // all of them, by name
const used = new Set(); // ids of those in the new search
let templateDraft = null; // what the editor opens with, such as the data chosen in the form

const splitNames = (target) => target.split(",").filter(Boolean);
const unique = (list) => [...new Set(list)];
const sameList = (a, b) => a.length === b.length && a.every((one) => b.includes(one));
/// The types that some templates are for, as in "IPs"
const typesOf = (parts) => Object.keys(CLASSES).filter((name) => parts.some(({ type }) => type === name)).map((name) => CLASS_NAMES[name]);
const leavesOut = ({ target }) => splitNames(target).find((name) => name.startsWith("-"));

/// The data and fields of some templates together, with what the analyst adds. Each template
/// counts for its own type, and `extra` for all of them: `by` has the data of each. It must
/// do the same as `combine` in src/templates.rs: search more rather than less.
function combineTemplates(parts, extra, own) {
  const fields = noRules();
  const by = {};
  for (const [name, rule] of Object.entries(fields)) {
    // Versions from before templates had a type are for all of them
    const theirs = parts.filter(({ type }) => !type || type === name);
    by[name] = unique([...theirs.flatMap(({ target }) => splitNames(target)), ...extra]);
    rule.add = unique([...theirs.flatMap((part) => part.fields[name].add), ...own[name].add]);
    const shared = theirs.length && !extra.length ? theirs[0].fields[name].leave_out : [];
    rule.leave_out = unique([
      ...shared.filter((field) => theirs.every((part) => part.fields[name].leave_out.includes(field)) && !own[name].add.includes(field)),
      ...own[name].leave_out]);
  }
  return { names: unique([...parts.flatMap(({ target }) => splitNames(target)), ...extra]), fields, by };
}

const usedTemplates = () => templates.filter(({ id }) => used.has(id));
/// Everything that the new search is going to cover
const wholeChoice = () => combineTemplates(usedTemplates(), [...picked], rules);

/// What the analyst has to say to search the fields in `all` with these templates. To take
/// back what a template leaves out is to add it, and the other way round.
function rulesOver(all, parts, extra) {
  const base = combineTemplates(parts, extra, noRules()).fields;
  const own = noRules();
  for (const [name, rule] of Object.entries(own)) {
    const [now, before] = [all[name], base[name]];
    const less = (a, b) => a.filter((field) => !b.includes(field));
    rule.add = unique([...less(now.add, before.add), ...less(before.leave_out, now.leave_out)]);
    rule.leave_out = unique([...less(now.leave_out, before.leave_out), ...less(before.add, now.add)]);
  }
  return own;
}

/// The same, or null if that is not exactly `all`
function ownRules(all, parts, extra) {
  const own = rulesOver(all, parts, extra);
  const again = combineTemplates(parts, extra, own).fields;
  const same = Object.keys(own).every((name) => ["add", "leave_out"].every((list) => sameList(again[name][list], all[name][list])));
  return same ? own : null;
}

/// The data of an earlier search that was chosen for every type, besides these templates
function rawData({ target, targets = {} }, parts) {
  const names = splitNames(target);
  const { by } = combineTemplates(parts, [], noRules());
  const whole = !Object.keys(targets).length;
  const dataFor = (name) => (whole ? names : splitNames(targets[name] ?? ""));
  const all = Object.keys(CLASSES);
  const extra = names.filter((one) => all.every((name) => dataFor(name).includes(one)) && !all.every((name) => by[name].includes(one)));
  const again = combineTemplates(parts, extra, noRules()).by;
  return { extra, same: all.every((name) => sameList(again[name], dataFor(name))) };
}

/// Choose the data and fields of an earlier search. If a template has changed since, its
/// data is listed as it was, and the analyst can switch to how it is now.
function chooseAs(earlier) {
  const { target, targets, fields, templates: from = [] } = earlier;
  used.clear();
  picked.clear();
  changedSince = null;
  const names = splitNames(target);
  const parts = from.map(({ id, version }) => templates.find((one) => one.id === id && one.version === version));
  if (parts.length && parts.every(Boolean)) {
    const { extra, same } = rawData(earlier, parts);
    const own = ownRules(fields, parts, extra);
    if (own && same) {
      parts.forEach(({ id }) => used.add(id));
      extra.forEach((name) => picked.add(name));
      rules = own;
      return;
    }
  }
  names.forEach((name) => picked.add(name));
  rules = structuredClone(fields);
  const there = from.filter((one) => templatesNow(one).length);
  if (there.length && there.length === from.length) changedSince = { from, target, targets, fields };
}
let changedSince = null;

/// What a template that a search used is now. Before templates had a type, it was what is in
/// several of them now, and the one with its id may be deleted.
const templatesNow = ({ id, type }) => templates.filter((one) => one.id === id || (!type && one.split_from === id));

/// The same choice with the templates as they are now
async function useTemplatesNow({ from, fields, ...data }) {
  await loadTemplates();
  const now = from.map(templatesNow);
  const then = await Promise.all(from.map(async ({ id, version }, i) => {
    if (now[i].some((one) => one.id === id)) return (await api(`templates/${id}`)).versions.find((one) => one.version === version);
    const rest = now[i].map((one) => [one.type, one.fields[one.type]]);
    return { type: null, target: now[i][0]?.target ?? "", fields: { ...noRules(), ...Object.fromEntries(rest) } };
  }));
  const { extra } = rawData(data, then);
  used.clear();
  now.flat().forEach(({ id }) => used.add(id));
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

const FEW_TEMPLATES = 5; // of each type
const allTemplates = new Set(); // types that show all of theirs

function newTemplate(draft = null) {
  templateDraft = draft;
  location.hash = "#/template/new";
}

/// The templates to tick, side by side for each type of IOC, the last used first. A type that
/// is in the list of IOCs but has no data must be seen before the search is made.
function drawTemplateChoices() {
  const find = $("find-template");
  find.hidden = templates.length <= 3 * FEW_TEMPLATES;
  const text = find.hidden ? "" : find.value.trim();
  const focused = document.activeElement?.dataset.template;
  const choice = (one) => {
    const names = splitNames(one.target);
    return el("label", { className: "template-choice", data: { tip: names.length > 12 ? `${names.slice(0, 12).join("\n")}\nand ${count(names.length - 12)} more` : names.join("\n") } },
      el("input", { type: "checkbox", checked: used.has(one.id), data: { template: one.id }, onchange: (event) => {
        if (event.target.checked) used.add(one.id); else used.delete(one.id);
        drawTargets();
      } }), el("span", {}, el("span", { className: "strong" }, one.name), one.description && el("span", { className: "sub" }, one.description)));
  };
  const column = ([type, title]) => {
    const all = templates.filter((one) => one.type === type);
    const fitting = all.filter((one) => fitsTemplate(one, text) || used.has(one.id)).sort(byUse);
    const shown = text || allTemplates.has(type) ? fitting : fitting.filter((one, i) => i < FEW_TEMPLATES || used.has(one.id));
    const n = askedFor[type];
    const missing = n > 0 && notChosen(type);
    const unused = listsAny() && !n;
    const more = fitting.length - shown.length;
    return el("div", { className: `for-type ${type}${missing ? " missing" : unused ? " unused" : ""}`, role: "group", ariaLabel: `Templates for ${CLASS_NAMES[type]}` },
      el("div", { className: "type-head" }, typeBadge(type), el("span", { className: "hint" }, n ? `${count(n)} in your list` : unused ? "None in your list" : "")),
      shown.map(choice),
      !shown.length && el("p", { className: "sub" }, all.length ? "No template fits." : `No template for ${CLASS_NAMES[type]} yet.`),
      more > 0 && el("button", { type: "button", className: "quiet", ariaLabel: `Show ${count(more)} more templates for ${CLASS_NAMES[type]}`, onclick: () => { allTemplates.add(type); drawTargets(); } }, `Show ${count(more)} more`),
      !all.length && el("button", { type: "button", className: "quiet", ariaLabel: `New template for ${CLASS_NAMES[type]}`, onclick: () => newTemplate({ type }) }, icon("bookmark-plus"), "New template"),
      missing && el("p", { className: "not-searched" }, icon("circle-alert"), `Not searched. ${all.length ? "Tick a template to search" : "There is no data for"} ${CLASS_NAMES[type]}.`));
  };
  $("template-choices").replaceChildren(...(templates.length ? [el("div", { className: "by-type" }, typesInUse().map((name) => column([name, CLASSES[name]])))]
    : targetsLoaded ? [el("div", { className: "notice" },
      el("p", {}, "No templates yet. Each one is for one type of IOC in one kind of log, such as IPs in firewall logs."),
      el("p", { className: "buttons" }, el("button", { type: "button", onclick: () => { location.hash = "#/templates"; } }, icon("bookmark-plus"), "Make templates")))] : []));
  if (focused) $("template-choices").querySelector(`[data-template="${focused}"]`)?.focus();
}

/// What to know about the templates in the form
function templateNotes() {
  // The others are not used for this list
  const parts = usedTemplates().filter(({ type }) => !listsAny() || askedFor[type]);
  const notes = [];
  if (changedSince) {
    const button = el("button", { type: "button", className: "link", onclick: () => act(button, () => useTemplatesNow(changedSince)) }, "Use the current version");
    notes.push(el("p", { className: "hint" }, `${changedSince.from.map(({ name }) => name).join(", ")} may have changed since. `, button));
  }
  const out = parts.find(leavesOut);
  if (unique([...parts.map(({ target }) => target), ...(picked.size ? [[...picked].join()] : [])]).length > 1 && (out || [...picked].some((name) => name.startsWith("-")))) {
    notes.push(el("p", { className: "hint warn" }, out ? `${out.name} leaves out data (${leavesOut(out)}), so it can only be used on its own.` : "To leave out data of a template, list its data one by one first."));
  }
  const { fields } = wholeChoice();
  const back = parts.flatMap(({ type, fields: theirs }) => theirs[type].leave_out.filter((field) => !fields[type].leave_out.includes(field) && !rules[type].add.includes(field)).map((field) => [type, field]));
  if (back.length) {
    const it = new Set(back.map(([, field]) => field)).size > 1 ? "them" : "it";
    notes.push(el("p", { className: "hint" }, `Also searched: ${unique(back.map(([, field]) => field)).join(", ")}. One template leaves ${it} out, but not all. `,
      el("button", { type: "button", className: "link", onclick: () => {
        for (const [name, field] of back) rules[name].leave_out = unique([...rules[name].leave_out, field]);
        drawTargets();
      } }, `Leave ${it} out everywhere`)));
  }
  return notes;
}

/// The data and fields in the form as a template. It is for one type, so begin with one that
/// is in the list and has none yet.
function saveAsTemplate() {
  const { fields, by } = wholeChoice();
  const types = Object.keys(CLASSES).filter((name) => by[name].length);
  const bare = types.filter((name) => !usedTemplates().some(({ type }) => type === name));
  const type = [...bare, ...types].find((name) => askedFor[name]) ?? bare[0] ?? types[0];
  const parts = Object.fromEntries(types.map((name) => [name, { target: by[name].join(","), fields: { ...noRules(), [name]: fields[name] } }]));
  newTemplate({ type, ...parts[type], parts });
}

/// Use a template that was made from the form in place of what it was made from.
function useInstead({ id, type }) {
  usedTemplates().filter((one) => one.type === type).forEach((one) => used.delete(one.id));
  used.add(id);
  rules[type] = noRules()[type];
  const others = Object.keys(CLASSES).filter((name) => askedFor[name] && !usedTemplates().some((one) => one.type === name));
  if (!others.length) picked.clear(); // it is still needed for these
  changedSince = null;
  chosenFor = true;
  location.hash = "#/new";
}

function searchWith(id) {
  used.clear();
  picked.clear();
  rules = noRules();
  used.add(id);
  changedSince = null;
  chosenFor = true;
  location.hash = "#/new";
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

/// Whether some data has a field for a type of IOC
const hasFields = (source, type) => ["yes", "some", "problem"].includes(coverageOf(source, CLASSES[type]).state);

const coverageKey = (target, fields) => JSON.stringify([target, fields]);
function knownCoverage(target, fields) {
  const known = coverages.get(coverageKey(target, fields));
  return known && Date.now() - known.when < COVERAGE_LIFETIME ? known.found : null;
}
async function checkCoverage(target, fields, signal) {
  const found = await api("templates/check", { target, fields }, {}, signal);
  coverages.set(coverageKey(target, fields), { when: Date.now(), found });
  return found;
}

/// Standalone indices that the list of data shows as one pattern are one row here too.
function asListed(sources) {
  const patterns = targets.filter(({ name }) => name.includes("*")).map(({ name }) => ({ name, fits: wildcard(name) }));
  const rows = new Map();
  for (const source of sources) {
    const name = patterns.find(({ fits }) => fits.test(source.name))?.name ?? source.name;
    const row = rows.get(name);
    if (!row) { rows.set(name, { ...structuredClone(source), name }); continue; }
    row.found_by = unique([...row.found_by, ...source.found_by]);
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

/// One table for what some data and fields cover, and for changing them. `edit` has
/// `about`, which tells what is known of the fields, `changed` to call after a change of the
/// fields, and `remove` if data can be taken out. `shape` has the types of IOC to show, and
/// `by` if each has its own data. Returns the table with `update` to check
/// other data and fields, and `show` to show them before that.
function coverageView(edit = null, shape = () => ({ types: Object.keys(CLASSES) })) {
  const node = el("div", { className: "coverage", ariaLive: edit ? "off" : "polite" });
  let number = 0; // only the newest check counts
  let asked = null;
  let names = [];
  let rules = noRules();
  let found = null;
  let problem = "";
  let all = false;
  const open = new Set(); // cells that show all of their fields
  const inputs = {};

  const without = (list, name) => list.splice(0, Infinity, ...list.filter((one) => one !== name));
  const fits = (list, field) => list.some((one) => wildcard(one).test(field));
  const change = (work) => () => { work(); draw(); edit.changed(); };
  /// Always leaves the field out, however it was found
  const leaveOut = (rule, field) => change(() => {
    without(rule.add, field);
    if (!rule.leave_out.includes(field)) rule.leave_out.push(field);
  });
  const add = (name) => {
    const rule = rules[name];
    for (const text of inputs[name].value.split(/[\s,]+/).filter(Boolean)) {
      const [list, other, field] = text.startsWith("-") ? [rule.leave_out, rule.add, text.slice(1)] : [rule.add, rule.leave_out, text];
      without(other, field);
      if (field && !list.includes(field)) list.push(field);
    }
    inputs[name].value = "";
  };
  const chip = (text, { kind = "", tip = "", button = null } = {}) => el("span", { className: `chip ${kind}`, data: { tip } }, el("span", { className: "mono" }, text), button);

  const columns = () => shape().types.map((name) => [name, CLASSES[name]]);
  /// Whether this data is searched for a type
  const isFor = (source, name) => { const { by } = shape(); return !by || source.found_by.some((one) => by[name].includes(one)); };

  const cell = (source, name, column) => {
    if (!isFor(source, name)) return el("td", { className: "covers no" }, "not chosen");
    const { state, fields: checked, notes } = coverageOf(source, column);
    const rule = rules[name];
    const fields = checked.filter((field) => !fits(rule.leave_out, field)); // at once, before the next check
    const key = `${source.name} ${column}`;
    const shown = open.has(key) || fields.length <= MANY_FIELDS + 1 ? fields : fields.slice(0, MANY_FIELDS);
    return el("td", { className: `covers ${state}` },
      el("div", {}, el("span", { data: { tip: COVERAGE_WORDS[state] } }, icon(COVERAGE_ICONS[state]), el("span", { className: "unseen" }, `${COVERAGE_WORDS[state]}. `)),
        shown.map((field) => chip(field, edit ? { button: iconButton("x", "Leave out of all this data", leaveOut(rule, field), { label: `Leave out ${field}` }) } : {})),
        shown.length < fields.length && el("button", { type: "button", className: "quiet", ariaLabel: `Show ${fields.length - shown.length} more fields`, onclick: () => { open.add(key); draw(); } }, `+${fields.length - shown.length}`),
        !fields.length && el("span", {}, state === "unknown" ? "not known" : "none")),
      notes.map((note) => el("p", {}, note)));
  };

  /// What is added and left out in all of the data, and in the editor also how to
  const rulesRow = () => {
    if (!edit && !rulesText(rules)) return [];
    const { fields = null, suggested = {} } = edit?.about() ?? {};
    const cells = columns().map(([name, title]) => {
      const rule = rules[name];
      const undo = (list, field, tip) => edit && iconButton("x", tip, change(() => without(list, field)), { label: `${tip}: ${field}` });
      const input = edit && (inputs[name] ??= el("input", {
        type: "text", placeholder: `Add, such as *_${{ ip: "ip", domain: "domain", hash: "sha256", email: "email", filename: "file_name" }[name]}`, ariaLabel: `Add fields for ${title}`,
        autocomplete: "off", spellcheck: false, data: { tip: "A field or a pattern. With a minus it is left out, such as -nat.*" },
        onkeydown: (event) => { if (event.key === "Enter") { event.preventDefault(); if (event.target.value.trim()) change(() => add(name))(); } },
      }));
      input?.setAttribute("list", "known-fields");
      const hints = (suggested[name] ?? []).filter(({ field }) => !fits(rule.leave_out, field) && !fits(rule.add, field)).slice(0, 3);
      return el("td", {}, el("div", { className: "chips-row" },
        rule.add.map((field) => {
          const missing = fields && !Object.keys(fields).some((one) => wildcard(field).test(one));
          return chip(`+ ${field}`, { kind: missing ? "warn" : "added", tip: missing ? "Not in this data" : "Added", button: undo(rule.add, field, "Don't add") });
        }),
        rule.leave_out.map((field) => chip(`− ${field}`, { kind: "left-out", tip: "Left out", button: undo(rule.leave_out, field, "Don't leave out") })),
        hints.map(({ field }) => el("button", { type: "button", className: "chip maybe", ariaLabel: `Add ${field}`, data: { tip: "May hold some too. Click to add it" }, onclick: change(() => rule.add.push(field)) }, icon("plus"), el("span", { className: "mono" }, field)))),
      input && el("p", { className: "row" }, input, iconButton("plus", "Add", change(() => add(name)), { label: `Add fields for ${title}` })));
    });
    return [el("tr", { className: "for-all" }, el("th", { scope: "row" }, edit ? "Change fields" : "Changed fields", el("span", { className: "hint" }, "in all of this data")), ...cells, edit?.remove && el("td", { className: "tools" }))];
  };

  /// The data: what each name finds, with several under the pattern that finds them
  const dataRows = () => {
    const sources = found ? asListed(found.sources) : [];
    const rows = [];
    const removal = (name) => (edit?.remove ? [el("td", { className: "tools" }, name && iconButton("trash-2", "Remove", () => edit.remove(name), { label: `Remove ${name}` }))] : []);
    const width = columns().length;
    const indices = (n) => n > 1 && el("span", { className: "hint" }, `${count(n)} indices`);
    for (const name of names) {
      const own = sources.filter(({ found_by }) => found_by.find((one) => names.includes(one)) === name);
      const title = el("span", { className: "mono" }, name);
      const cells = (source) => columns().map(([one, column]) => cell(source, one, column));
      if (name.startsWith("-")) {
        rows.push(el("tr", { className: "group" }, el("th", { scope: "row" }, title), el("td", { colSpan: width, className: "sub" }, "Left out"), ...removal(name)));
      } else if (own.length === 1) {
        rows.push(el("tr", {}, el("th", { scope: "row" }, title, own[0].name !== name && el("span", { className: "hint mono" }, own[0].name), indices(own[0].indices)), ...cells(own[0]), ...removal(name)));
      } else {
        const text = own.length ? plural(own.length, "data stream or index", "data streams and indices")
          : !wasChecked(name) ? "Checking" : found.empty.includes(name) ? "Finds nothing that you can read. A search with it does not start." : "Found by another name here too";
        rows.push(el("tr", { className: "group" }, el("th", { scope: "row" }, title), el("td", { colSpan: width, className: found?.empty.includes(name) ? "r-partial" : "sub" }, text), ...removal(name)));
        for (const source of own) rows.push(el("tr", { className: "within" }, el("th", { scope: "row" }, el("span", { className: "mono" }, source.name), indices(source.indices)), ...cells(source), ...removal("")));
      }
    }
    return rows;
  };
  const wasChecked = (name) => found?.names.includes(name);

  function draw() {
    const active = node.contains(document.activeElement) ? document.activeElement : null;
    const column = active?.closest("td")?.cellIndex;
    const rows = dataRows();
    const shown = all ? rows : rows.slice(0, COVERAGE_ROWS);
    const sources = found ? asListed(found.sources) : [];
    const head = columns().map(([name, title]) => {
      const theirs = sources.filter((source) => isFor(source, name));
      const n = theirs.filter((source) => hasFields(source, name)).length;
      return el("th", {}, typeBadge(name, title), theirs.length > 1 && el("span", { className: "hint", data: { tip: "Data with fields for these" } }, `${count(n)} of ${count(theirs.length)}`));
    });
    const unread = sources.reduce((sum, one) => sum + one.unread, 0);
    node.replaceChildren(...[
      problem && el("p", { className: "notice bad" }, `This could not be checked: ${problem}`),
      unread > 0 && el("p", { className: "notice warn" }, `The fields of ${plural(unread, "index", "indices")} could not be read, so nothing is said about them.`),
      names.length ? el("div", { className: "scroll" }, el("table", {},
        el("thead", {}, el("tr", {}, el("th", {}, "Data"), head, edit?.remove && actionsHead())),
        el("tbody", {}, rulesRow(), shown)))
        : empty("Choose data, and this shows what a search would cover."),
      shown.length < rows.length && el("p", {}, el("button", { type: "button", onclick: () => { all = true; draw(); } }, `Show all ${count(rows.length)}`)),
    ].filter(Boolean));
    if (!active) return;
    // What was clicked can be gone, so go on in the same column
    const next = active.isConnected ? active : inputs[shape().types[column - 1]];
    next?.focus({ preventScroll: true });
  }

  /// Show other data and fields, with what is known until they are checked
  const show = (target, fields) => { names = splitNames(target); rules = fields; draw(); };

  const update = async (target, fields, again = false) => {
    const mine = ++number;
    asked?.abort(); // the server then stops too
    asked = new AbortController();
    node.ariaBusy = "false";
    show(target, fields);
    if (!target) return;
    const checked = names;
    const use = (reply) => { found = { ...reply, names: checked }; problem = ""; draw(); };
    const known = !again && knownCoverage(target, fields);
    if (known) return use(known);
    node.ariaBusy = "true";
    try {
      const reply = await checkCoverage(target, fields, asked.signal);
      if (mine === number) use(reply);
    } catch (error) {
      if (mine !== number) return;
      problem = error.message;
      draw();
    }
    node.ariaBusy = "false";
  };
  /// Take what is still in the inputs
  const finish = () => { for (const name of shape().types) if (inputs[name]?.value.trim()) add(name); };
  return { node, update, show, draw, finish };
}
const MANY_FIELDS = 4;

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

/// Many logs have a field for these that is almost always empty
const ALSO_FOR = { email: ["Email"], filename: ["Email", "Endpoint", "Windows"] };

/// "logs-panw.panos-emea" becomes "logs-panw.panos-*", which also finds what is added later.
const widened = (name) => name.replace(/^((?:logs|metrics|traces|synthetics)-[^-*]+)-[^-*]+$/, "$1-*");

function kindOf(name) {
  const words = name.toLowerCase().split(/[^a-z0-9]+/);
  return KINDS.find(([, , , known]) => known.some((one) => words.some((word) => (one.length > 2 ? word.startsWith(one) : word === one))));
}

/// First templates for a team that has none, from the names of its data. Those that were made
/// already are left out.
function suggestions() {
  const kinds = Map.groupBy(targets.map(({ name }) => name), (name) => kindOf(name)?.[0]);
  return KINDS.filter(([name]) => kinds.has(name) && !templates.some((one) => one.name === name))
    .map(([name, icon, description]) => ({ name, icon, description, names: unique(kinds.get(name).map(widened)) }));
}

/// A kind of log, with a template for each type of IOC that it has fields for. `done` is called
/// once they are made.
function suggestionCard({ name, icon: sign, description, names }, done) {
  const target = names.join(",");
  const types = el("p", { className: "found-types", ariaLive: "polite" }, el("span", { className: "sub" }, "Looking at its fields."));
  const make = el("button", { type: "button", disabled: true }, icon("bookmark-plus"), "Make templates");
  const show = ({ sources }) => {
    const parts = Object.keys(CLASSES).filter((type) => ALSO_FOR[type]?.includes(name) ?? true).map((type) => {
      // Data without any field for this type would only be in the way
      const theirs = sources.filter((source) => hasFields(source, type));
      return { type, target: names.filter((one) => theirs.some(({ found_by }) => found_by.includes(one))).join(",") };
    }).filter((part) => part.target);
    types.replaceChildren(...(parts.length ? parts.map(({ type }) => typeBadge(type)) : [el("span", { className: "sub" }, "No fields for any type of IOC were found.")]));
    make.lastChild.textContent = parts.length === 1 ? "Make 1 template" : `Make ${parts.length} templates`;
    make.ariaLabel = `${make.lastChild.textContent} for ${name}`;
    make.hidden = !parts.length;
    make.disabled = false;
    make.onclick = () => act(make, async () => {
      for (const part of parts) await api("templates", { name, description, ...part, fields: noRules() });
      await done();
    });
  };
  const byHand = () => {
    types.replaceChildren(el("span", { className: "sub" }, "Its fields could not be checked."));
    make.lastChild.textContent = "Make a template";
    make.disabled = false;
    make.onclick = () => newTemplate({ name, description, target });
  };
  const known = knownCoverage(target, noRules());
  if (known) show(known); else checkCoverage(target, noRules()).then(show, byHand);
  return el("section", { className: "suggestion" },
    el("h3", {}, icon(sign), name), el("p", { className: "sub" }, description), types,
    el("p", { className: "mono", data: { tip: names.length > 4 ? names.join("\n") : "" } }, names.slice(0, 4).map((one) => el("span", {}, one)), names.length > 4 && el("span", {}, `and ${count(names.length - 4)} more`)),
    make);
}

/// Templates used to be for every type at once, and became one for each. Those whose data has no
/// field at all for their type find nothing, so offer to delete them.
async function emptyParts() {
  const found = [];
  for (const one of templates.filter(({ split_from, can_change }) => split_from !== null && can_change)) {
    const { sources } = knownCoverage(one.target, one.fields) ?? await checkCoverage(one.target, one.fields);
    if (sources.length && sources.every((source) => coverageOf(source, CLASSES[one.type]).state === "no")) found.push(one);
  }
  return found;
}

function emptyNotice(found, done) {
  const ask = () => {
    const problem = el("p", { className: "r-bad", role: "alert", hidden: true });
    const remove = el("button", { type: "button", className: "danger", onclick: async () => {
      remove.disabled = true;
      try {
        for (const { id } of found) await api(`templates/${id}/delete`, {});
        $("dialog").close();
      } catch (error) {
        problem.textContent = `${upper(error.message)}.`;
        problem.hidden = false;
        remove.disabled = false;
      }
      await done();
    } }, icon("trash-2"), user ? "Delete for everyone" : "Delete");
    openDialog(`Delete ${plural(found.length, "template")}?`,
      el("ul", { className: "plain-list" }, found.map(({ name, type }) => el("li", {}, typeBadge(type), " ", name))),
      el("p", {}, "Earlier searches stay as they are. This can't be undone."), problem, el("p", { className: "buttons" }, remove));
  };
  return el("div", { className: "notice" },
    el("p", {}, el("strong", {}, `${plural(found.length, "template finds", "templates find")} nothing. `),
      "Each template became one for IPs, one for domains and one for hashes. The data of these has no fields for their type."),
    el("p", { className: "buttons" }, el("button", { type: "button", onclick: ask }, icon("trash-2"), found.length === 1 ? "Delete it" : "Delete them")));
}

const usedText = ({ searches, last_used }) => (searches ? `${plural(searches, "search", "searches")}, last on ${day(last_used)}` : "Not used yet");

const templateOwners = async () => [...new Set(templates.filter(({ yours }) => !yours).map(({ owner }) => owner))].filter(Boolean).sort().map((name) => [name, name]);

const TEMPLATE_COLUMNS = [
  { name: "name", label: "Template", sort: "up", key: ({ name }) => name.toLowerCase(), filters: [textFilter("name", "Name")],
    cell: (one) => el("td", { className: "template-name" }, el("a", { href: `#/template/${one.id}`, ariaLabel: `${one.name}, for ${CLASS_NAMES[one.type]}` }, one.name), one.description && el("p", { className: "sub" }, one.description)) },
  { name: "for", label: "For", sort: "up", key: ({ type }) => String(Object.keys(CLASSES).indexOf(type)), cell: ({ type }) => typeBadge(type) },
  { name: "data", label: "Data", filters: [textFilter("data", "Data")], cell: templateData },
  { name: "owner", label: "Owner", sort: "up", key: ({ owner, yours }) => (yours ? "" : (owner ?? "").toLowerCase()), when: () => templates.some(({ owner }) => owner),
    filters: [listFilter("owner", "Owner", async () => [...(user ? [["me", user]] : []), ...await templateOwners()], personOption)], cell: ({ owner }) => person(owner) },
  { name: "used", label: "Used", sort: "down", key: ({ searches }) => searches, cell: usedText },
];

function templateData({ target }) {
  const names = splitNames(target);
  const gone = !names.some((name) => !name.startsWith("-") && targets.some((target) => wildcard(name).test(target.name) || wildcard(target.name).test(name)));
  return el("td", { className: "data", data: { tip: names.length > 3 ? names.join("\n") : "" } }, el("span", { className: "mono" }, names.slice(0, names.length > 3 ? 2 : 3).map((name) => el("span", {}, name)), names.length > 3 && el("span", {}, `and ${count(names.length - 2)} more`)),
    gone && el("p", { className: "hint warn" }, "Finds nothing that you can read"));
}

/// The templates that fit, in the order that was chosen
function templatesIn({ find = "", type = "", name = "", data = "", owner = "", sort }) {
  const holds = (text, part) => text.toLowerCase().includes(part.toLowerCase());
  const shown = templates.filter((one) => fitsTemplate(one, find) && (!type || one.type === type) && holds(one.name, name) && holds(one.target, data)
    && (!owner || (owner === "me" ? one.yours : !one.yours && one.owner === owner))).sort(byUse);
  const column = TEMPLATE_COLUMNS.find((one) => one.name === sort?.replace("-", "") && one.key);
  if (!column) return shown;
  const way = sort.startsWith("-") ? -1 : 1;
  const compare = (a, b) => (typeof a === "number" ? a - b : a.localeCompare(b));
  return shown.sort((a, b) => way * compare(column.key(a), column.key(b)));
}

async function openTemplates() {
  const mine = visit;
  await Promise.all([loadTemplates(), targetsLoaded || loadData()]);
  if (mine !== visit) return; // the analyst has moved on
  const view = readView(["find", "type", "sort", "name", "data", "owner"]);
  const find = el("input", { type: "search", value: view.find ?? "", placeholder: "Find by name, data or owner", ariaLabel: "Find a template by name, data or owner",
    oninput: () => list.set({ find: find.value.trim() }) });
  const kinds = el("div", { className: "segments", role: "group", ariaLabel: "Type of IOC" });
  const draw = () => {
    const pick = (type, label, n) => el("button", { type: "button", ariaPressed: String((view.type ?? "") === type), data: { type }, onclick: () => {
      list.set({ type });
      kinds.querySelector(`[data-type="${type}"]`).focus();
    } }, type && icon(CLASS_ICONS[type]), label, el("span", { className: "hint" }, count(n)));
    kinds.replaceChildren(pick("", "All", templates.length), ...typesInUse().map((type) => pick(type, CLASSES[type], templates.filter((one) => one.type === type).length)));
    list.draw(templatesIn(view));
  };
  const list = smartTable({
    label: "Templates", view, changed: draw, nothing: "No templates fit this view.",
    columns: [...TEMPLATE_COLUMNS, { name: "tools", label: el("span", { className: "unseen" }, "Actions"), cell: (one) => el("td", { className: "tools" }, el("div", { className: "buttons" },
      el("button", { type: "button", ariaLabel: `Use ${one.name} for ${CLASS_NAMES[one.type]}`, onclick: () => searchWith(one.id) }, icon("search"), "Use"),
      one.can_change && iconButton("pencil", "Edit", () => { location.hash = `#/template/${one.id}/edit`; }, { label: `Edit ${one.name} for ${CLASS_NAMES[one.type]}` }),
      iconButton("copy", "Duplicate", () => copyTemplate(one), { label: `Duplicate ${one.name} for ${CLASS_NAMES[one.type]}` }))) }],
  });
  if (!templates.length) suggesting = mine;
  const suggested = suggesting === mine ? suggestions() : []; // until the analyst goes elsewhere
  const again = async () => { if (mine === visit) await openTemplates(); else await loadTemplates(); };
  const notice = el("div");
  $("templates").replaceChildren(
    el("div", { className: "head" },
      el("div", {}, el("h1", {}, "Templates"), el("p", { className: "sub" }, "Where to look for one type of IOC in one kind of log: the data, and its fields.")),
      el("div", { className: "buttons" }, el("button", { type: "button", className: templates.length ? "" : "primary", onclick: () => newTemplate(view.type ? { type: view.type } : null) }, icon("bookmark-plus"), "New template"))),
    notice,
    ...(templates.length ? [el("div", { className: "tools-row" }, kinds, find), list.node] : []),
    ...(suggested.length ? [
      el("h2", {}, "Start with your data"),
      el("p", { className: "sub" }, "Suggested from the names of your data. Each type of IOC that has fields gets a template."),
      el("div", { className: "suggestions" }, suggested.map((kind) => suggestionCard(kind, again))),
    ] : []));
  draw();
  emptyParts().then((found) => { if (mine === visit && found.length) notice.replaceChildren(emptyNotice(found, again)); }, () => {}); // only extra
}
let suggesting = null; // the visit that began without templates

const copyTemplate = ({ name, type, description, target, fields }) => newTemplate({ name: `${name} copy`.slice(0, 80), type, description, target, fields });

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
    now.type !== before.type && `Now only for ${CLASS_NAMES[now.type]}. The other types got templates of their own.`,
    now.name !== before.name && `Renamed from ${before.name}.`,
    now.description !== before.description && "Changed the description.",
    more.length && `Added ${targetName(more.join(","))}.`,
    less.length && `Removed ${targetName(less.join(","))}.`,
    now.type === before.type && JSON.stringify(now.fields) !== JSON.stringify(before.fields) && `Changed the fields. ${rulesText(now.fields) || "Now only what lauger finds."}`,
  ].filter(Boolean).join(" ") || "Changed the order of its data.";
}

async function showTemplate(id) {
  const mine = visit;
  $("template").replaceChildren();
  const [one] = await Promise.all([api(`templates/${id}`), targetsLoaded || loadData()]);
  if (mine !== visit) return;
  const view = coverageView(null, () => ({ types: [one.type] }));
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
  const askToDelete = () => openDialog(`Delete ${one.name} for ${CLASS_NAMES[one.type]}?`,
    el("p", {}, `${one.searches ? "Searches made with it stay as they are. " : ""}This can't be undone.`),
    problem, el("p", { className: "buttons" }, remove));
  const people = [
    one.owner && el("span", {}, "Belongs to ", person(one.owner), "."),
    one.changed && el("span", {}, "Changed ", ...(one.changed_by && one.changed_by !== one.owner ? ["by ", person(one.changed_by), " "] : []), `on ${clock(one.changed)} ${zoneName()}.`),
    `${usedText(one)}.`,
  ];
  const { versions } = one;
  $("template").replaceChildren(
    el("div", { className: "head" },
      el("div", {}, el("div", { className: "title" }, el("h1", {}, one.name), typeBadge(one.type)), one.description && el("p", {}, one.description), el("p", { className: "sub" }, joined(people, " "))),
      el("div", { className: "buttons" },
        el("button", { type: "button", className: "primary", onclick: () => searchWith(one.id) }, icon("search"), "Use"),
        one.can_change && el("a", { href: `#/template/${id}/edit`, className: "button" }, icon("pencil"), "Edit"),
        iconButton("copy", "Duplicate", () => copyTemplate(one)),
        one.can_change && iconButton("trash-2", "Delete", askToDelete))),
    el("div", { className: "head" }, el("h2", {}, "What it covers"), iconButton("rotate-ccw", "Check again", check)),
    view.node,
    ...(versions.length > 1 ? [
      el("details", { className: "versions" }, el("summary", {}, `${count(versions.length)} versions`), table([num("Version", "th"), "Changed (UTC)", ...(one.owner ? ["By"] : []), "What changed", ...(one.can_change ? [actionsHead()] : [])], versions.map((version, i) => [
        num(String(version.version)), time(version.changed), ...(one.owner ? [person(version.changed_by)] : []), changeText(version, versions[i + 1]),
        ...(one.can_change ? [el("td", { className: "tools" }, i > 0 && iconButton("history", "Bring this version back", () => { templateDraft = { ...version, type: one.type, version: one.version, fields: { ...noRules(), [one.type]: version.fields[one.type] } }; location.hash = `#/template/${id}/edit`; }, { label: `Bring back version ${version.version}` }))] : []),
      ]))),
    ] : []));
  drawTitle();
  view.update(one.target, one.fields);
}

const TYPE_HINTS = { ip: "Addresses and ranges", domain: "With or without subdomains", hash: "MD5, SHA-1 and SHA-256", email: "Senders, recipients and accounts", filename: "Names without their folder" };

/// Make a template, or change the one with this id.
async function editTemplate(id) {
  const mine = visit;
  const draft = templateDraft;
  templateDraft = null;
  $("template").replaceChildren();
  const [old] = await Promise.all([id && api(`templates/${id}`), targetsLoaded || loadData()]);
  if (mine !== visit) return;
  if (old && !old.can_change) return location.replace(`#/template/${id}`);
  const start = { name: "", type: Object.keys(CLASSES).find((name) => askedFor[name]) ?? "ip", description: "", target: "", fields: noRules(), ...old, ...draft };
  let { type } = start;
  let version = old?.version;
  const fields = structuredClone(start.fields);
  const chosen = new Set(splitNames(start.target));
  const name = el("input", { type: "text", id: "template-name", maxLength: 80, value: start.name, placeholder: "Firewall", autocomplete: "off", required: true });
  const description = el("input", { type: "text", id: "template-description", maxLength: 300, value: start.description, placeholder: "What it is for", autocomplete: "off" });
  const problem = el("div", { role: "alert" });

  // The data and its fields are looked up again a moment after each change
  let about = { fields: null, used: {}, suggested: {} };
  let timer;
  let number = 0;
  const target = () => [...chosen].join(",");
  const look = async () => {
    const own = ++number;
    editor.update(target(), fields);
    if (!chosen.size) { about = { fields: null, used: {}, suggested: {} }; return; }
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
  const editor = coverageView({
    about: () => about, changed,
    remove: (name) => { chosen.delete(name); data.draw(); editor.show(target(), fields); changed(); },
  }, () => ({ types: [type] }));
  const data = dataPicker(chosen, () => { editor.show(target(), fields); changed(); });
  data.node.hidden = chosen.size > 0;
  const add = el("button", { type: "button", ariaExpanded: String(!data.node.hidden), onclick: () => {
    data.node.hidden = !data.node.hidden;
    add.ariaExpanded = String(!data.node.hidden);
    if (!data.node.hidden) data.node.querySelector("input").focus();
  } }, icon("plus"), "Add data");

  // Only for a new one: the fields of a template would mean nothing for another type
  const types = () => el("fieldset", { className: "wide types" }, el("legend", {}, "Looks for"), Object.entries(CLASSES).map(([one, title]) =>
    el("label", { className: `type-choice ${one}` },
      el("input", { type: "radio", name: "template-type", value: one, checked: one === type, onchange: () => {
        type = one;
        const part = draft?.parts?.[type]; // the form can have other data for each
        if (part) { chosen.clear(); splitNames(part.target).forEach((data) => chosen.add(data)); data.draw(); }
        Object.assign(fields, structuredClone(part?.fields ?? noRules()));
        editor.show(target(), fields);
        look();
      } }), icon(CLASS_ICONS[one]), el("span", {}, el("span", { className: "strong" }, title), el("span", { className: "sub" }, TYPE_HINTS[one])))));

  const submit = async (button) => {
    data.finish();
    editor.finish();
    button.disabled = true;
    problem.replaceChildren();
    try {
      const saved = await api(old ? `templates/${id}` : "templates", { name: name.value, type, description: description.value, target: target(), fields, ...(old && { version }) });
      clearTimeout(timer);
      await loadTemplates();
      if (draft?.parts) return useInstead(saved);
      location.hash = `#/template/${saved.id}`;
    } catch (error) {
      const text = el("p", {}, `${upper(error.message)}.`);
      if (error.current) {
        const { current } = error;
        const anyway = el("button", { type: "button", onclick: () => { version = current.version; submit(anyway); } }, icon("check"), "Save mine anyway");
        const theirs = el("button", { type: "button", onclick: () => { templateDraft = null; route(); } }, icon("rotate-ccw"), "Start again from theirs");
        problem.replaceChildren(el("div", { className: "notice bad" }, text,
          el("p", {}, `${current.changed_by ?? "Someone"}, on ${clock(current.changed)} ${zoneName()}: ${changeText(current, old)}`), el("p", { className: "buttons" }, theirs, anyway)));
      } else problem.replaceChildren(el("div", { className: "notice bad" }, text));
      problem.scrollIntoView({ block: "nearest" });
    }
    button.disabled = false;
  };
  const save = el("button", { className: "primary" }, icon("check"), "Save template");
  const field = (label, input, hint) => el("section", { className: "field" }, el("div", { className: "label" }, el("label", { htmlFor: input.id }, label)), input, hint && el("p", { className: "hint" }, hint));
  $("template").replaceChildren(
    el("div", { className: "title" }, el("h1", {}, old ? `Edit ${old.name}` : "New template"), old && typeBadge(type)),
    el("form", { className: "two", onsubmit: (event) => { event.preventDefault(); submit(save); } },
      ...(old ? [] : [types()]),
      field("Name", name), field("Description", description),
      el("section", { className: "wide" },
        el("div", { className: "head" }, el("h2", {}, "What it covers"), add),
        data.node, editor.node),
      el("div", { className: "wide" }, problem),
      el("p", { className: "actions" }, save, el("a", { href: old ? `#/template/${id}` : draft?.parts ? "#/new" : "#/templates", className: "button" }, "Cancel"),
        user && !old && el("span", { className: "hint" }, "Everyone can use it. Only its owner and admins can change it."))));
  drawTitle();
  if (matchMedia("(hover: hover)").matches) name.focus({ preventScroll: true });
  look().catch(showError);
}

/// A list to choose data from, for the editor. Changes the set it is given.
function dataPicker(chosen, changed) {
  const find = el("input", { type: "text", id: "template-find", placeholder: "Filter, or type a pattern such as logs-*", ariaLabel: "Find data to add", autocomplete: "off", spellcheck: false });
  const list = el("div", { className: "targets" });
  const edit = (change) => { change(); draw(); changed(); };
  const finish = () => {
    const names = find.value.split(/[\s,]+/).filter(Boolean);
    find.value = "";
    if (names.length) edit(() => names.forEach((name) => chosen.add(name)));
  };
  const draw = () => {
    const within = coveredBy([...chosen]);
    const text = find.value.trim();
    const rows = shownTargets(text).slice(0, 500).map(({ name, note }) => {
      const by = !chosen.has(name) && within(name);
      return el("label", {}, el("input", { type: "checkbox", checked: chosen.has(name) || Boolean(by), disabled: Boolean(by), onchange: (event) => edit(() => (event.target.checked ? chosen.add(name) : chosen.delete(name))) }),
        el("span", {}, name), (by || note) && el("span", { className: "hint" }, by ? `in ${by}` : note));
    });
    if (text && !chosen.has(text)) rows.unshift(el("button", { type: "button", className: "more", onclick: finish }, icon("plus"), `Add ${text}`));
    const top = list.scrollTop;
    list.replaceChildren(...(rows.length ? rows : [el("p", {}, "Nothing in the list matches.")]));
    list.scrollTop = top;
  };
  find.addEventListener("input", draw);
  find.addEventListener("keydown", (event) => { if (event.key === "Enter") { event.preventDefault(); finish(); } });
  draw();
  return { node: el("div", { className: "raw picker" }, find, list, el("p", { className: "hint" }, "logs-* also finds data that is added later. -logs-old-* leaves data out.")), draw, finish };
}
