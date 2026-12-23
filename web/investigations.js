// Investigations: the list, and the page of each one with its searches, one table of
// all IOCs, and notes. It uses the helpers in app.js, once both have loaded.
"use strict";

/// What each reason in the report means. src/report.rs has the same for the file.
const WHY = {
  "not asked": "no search looked for it in some of the data", "other times": "some times were not searched for it",
  filters: "some data was only searched with filters", fields: "some data was only searched in fewer fields",
  "not searched": "some data could not be searched, or was left out", "timed out": "some requests timed out",
  failed: "some requests failed", excluded: "some data was excluded by choice", "not searchable": "some fields can't be searched",
  "limited by a role": "a role hid events or fields from whoever searched",
  "not checked": "events without a time were not checked", "no @timestamp": "a matching event has no time",
  unmapped: "the data has no fields for it", "no data": "there was no data to search",
  "older version": "an older version of lauger missed some ways to log this",
  hidden: "some searches are hidden from you", running: "a search is still running",
  "nothing searched": "a search did not search anything", lost: "the results of a search are gone",
};
/// The reasons as text. The more exact ones make "not searched" needless.
function whyText({ reasons }) {
  const exact = reasons.some((reason) =>
    ["timed out", "failed", "excluded", "not searchable", "limited by a role", "older version"].includes(reason));
  return reasons.filter((reason) => !(exact && reason === "not searched")).map((reason) => WHY[reason] ?? reason).join("; ");
}
const upper = (text) => text && text[0].toUpperCase() + text.slice(1);
const names = (people) => people.map(({ name }) => name).join(", ");

// ---- The list ----

const invView = { status: "open", person: "", tag: "" };
const findInv = el("input", { type: "search", placeholder: "Find by title, note, tag or IOC", ariaLabel: "Find an investigation by title, note, tag or IOC" });

async function openInvestigations() {
  const mine = visit;
  const here = () => mine === visit; // the analyst may have moved on
  const list = el("div");
  const segments = el("div", { className: "segments", role: "group", ariaLabel: "Status" });
  const person = el("select", { ariaLabel: "Person" });
  const tag = el("select", { ariaLabel: "Tag" });
  let shown = [];
  let next = null;
  let number = 0; // only the newest request counts
  const load = async (more = false) => {
    const mineToo = ++number;
    const wanted = { status: invView.status, text: findInv.value.trim(), person: invView.person, tag: invView.tag, before: more ? next : "" };
    const reply = await api(`investigations?${new URLSearchParams(Object.entries(wanted).filter(([, value]) => value))}`);
    if (!here() || mineToo !== number) return;
    shown = more ? [...shown, ...reply.investigations] : reply.investigations;
    next = reply.next;
    draw(reply);
  };
  const more = iconButton("chevrons-down", "Load more investigations", () => act(more, () => load(true)));
  const choose = (select, name, first, options) => {
    // A choice that nobody has any more stays, or the list would not fit it
    if (invView[name] && !options.some(([value]) => value === invView[name])) options.push([invView[name], invView[name]]);
    select.replaceChildren(...[["", first], ...options].map(([value, label]) => el("option", { value }, label)));
    select.value = invView[name];
    select.hidden = !options.length;
    select.onchange = () => { invView[name] = select.value; load().catch(showError); };
  };
  const draw = ({ people, tags }) => {
    segments.replaceChildren(...["open", "closed", "all"].map((status) => el("button", {
      type: "button", ariaPressed: String(status === invView.status),
      onclick: () => { invView.status = status; load().catch(showError); },
    }, upper(status))));
    choose(person, "person", "Everyone", people.length ? [["me", "Mine"], ...people.map(({ id, name }) => [id, name])] : []);
    choose(tag, "tag", "Any tag", tags.map((name) => [name, name]));
    const shared = shown.some(({ owner }) => owner);
    const filtered = findInv.value.trim() || invView.person || invView.tag;
    list.replaceChildren(shown.length
      ? table(["Title", ...(shared ? ["Lead", "People"] : []), "Tags", num("Searches", "th"), num("Notes", "th"), "Status", "Opened", "Changed (UTC)"], shown.map((one) => [
        el("td", { className: "data" }, el("a", { href: `#/investigation/${one.id}` }, one.title)),
        ...(shared ? [one.owner?.name ?? "", names(one.people)] : []),
        one.tags.join(", "), num(count(one.search_count)), num(count(one.note_count)), one.status,
        el("td", { className: "time" }, day(one.created)), time(one.updated)]))
      : empty(filtered ? "No investigations fit this view."
        : invView.status === "open" ? "No open investigations. Start one to keep the searches, notes and results of an incident together." : "No investigations yet."));
    more.hidden = !next;
  };
  let timer;
  findInv.oninput = () => { clearTimeout(timer); timer = setTimeout(() => load().catch(showError), 250); };
  $("investigations").replaceChildren(
    el("div", { className: "head" }, el("h1", {}, "Investigations"),
      el("button", { type: "button", className: "primary", onclick: () => editInvestigation(null) }, icon("folder-plus"), "New investigation")),
    el("div", { className: "tools-row inv-tools" }, segments, findInv, person, tag), list, el("p", {}, more));
  await load();
}

// ---- Dialogs ----

/// A form in a dialog. `save` can fail with `current`, which is what a colleague saved
/// in the meantime. Then `compare` shows it and the form stays, so nothing is lost.
function formDialog(title, button, picture, fields, save, compare) {
  const problem = el("div", { role: "alert" });
  const go = el("button", { className: "primary" }, icon(picture), button);
  openDialog(title, el("form", { onsubmit: async (event) => {
    event.preventDefault();
    go.disabled = true;
    problem.replaceChildren();
    try {
      await save();
      $("dialog").close();
    } catch (error) {
      if (error.current && compare) {
        problem.replaceChildren(el("div", { className: "notice warn" }, compare(error.current)));
        go.replaceChildren(icon("check"), "Save mine anyway");
      } else {
        problem.replaceChildren(el("p", { className: "r-bad" }, `${upper(error.message)}.`));
      }
      problem.scrollIntoView({ block: "nearest" });
    }
    go.disabled = false;
  } }, ...fields, problem, el("p", { className: "buttons" }, go)));
  $("dialog").classList.toggle("wide", false);
  $("dialog").querySelector("form :is(input, textarea, select)")?.focus();
}

const labelled = (label, input, hint) => {
  input.id = `inv-${label.toLowerCase().replaceAll(" ", "-")}`;
  return el("div", { className: "field" }, el("div", { className: "label" }, el("label", { htmlFor: input.id }, label), hint && el("span", {}, hint)), input);
};

const EDITED = { title: "Title", summary: "Summary", conclusion: "Conclusion", link: "Link", tags: "Tags", owner: "Lead", people: "People", status: "Status" };
/// A value as text, to compare and to show
const asText = (name, one) => ({ tags: () => one.tags.join(", "), owner: () => one.owner?.name ?? "", people: () => names(one.people) })[name]?.() ?? one[name];

/// Make an investigation, or change one. `searches` go into a new one.
function editInvestigation(old, searches = []) {
  const text = (name) => el("input", { type: "text", value: old ? asText(name, old) : "", autocomplete: "off" });
  const title = Object.assign(text("title"), { required: true, maxLength: 200 });
  const summary = el("textarea", { rows: 5, value: old?.summary ?? "" });
  const link = Object.assign(text("link"), { placeholder: "https://" });
  const tags = text("tags");
  const people = old?.known_people ?? [];
  const lead = el("select", {}, !old?.owner && el("option", { value: "" }, "Nobody"), people.map(({ id, name }) => el("option", { value: id }, name)));
  lead.value = old?.owner?.id ?? "";
  const on = new Set(old?.people.map(({ id }) => id));
  const boxes = el("fieldset", { className: "choices" }, el("legend", { className: "unseen" }, "People"), people.map(({ id, name }) => el("label", { className: "check" },
    el("input", { type: "checkbox", checked: on.has(id), onchange: (event) => { if (event.target.checked) on.add(id); else on.delete(id); } }), name)));
  const values = () => ({
    title: title.value, summary: summary.value, link: link.value, tags: tags.value.split(","),
    ...(people.length && lead.value && { owner: lead.value }), ...(people.length && { people: [...on] }),
  });
  const before = values();
  let version = old?.version;
  const save = async () => {
    const now = values();
    if (!old) {
      const made = await api("investigations", { ...now, searches });
      location.hash = `#/investigation/${made.id}`;
      return;
    }
    // Only what was changed here, so that a colleague's other changes stay
    const changed = Object.entries(now).filter(([name, value]) => JSON.stringify(value) !== JSON.stringify(before[name]));
    await api(`investigations/${old.id}`, { version, ...Object.fromEntries(changed) });
    await refreshInvestigation();
  };
  formDialog(old ? "Change investigation" : "New investigation", old ? "Save" : "Create", old ? "check" : "folder-plus", [
    labelled("Title", title), labelled("Summary", summary, "What happened, and what you are looking for"),
    labelled("Link", link, "To the case or ticket, if there is one"), labelled("Tags", tags, "Separated by commas"),
    people.length > 0 && labelled("Lead", lead, "Change it to hand over"),
    people.length > 0 && el("div", { className: "field" }, el("div", { className: "label" }, el("span", { className: "strong" }, "People"), el("span", {}, "Everyone who has used lauger")), boxes),
  ].filter(Boolean), save, (current) => {
    version = current.version;
    return changedMeanwhile(old, current);
  });
}

function changedMeanwhile(old, current) {
  const different = Object.keys(EDITED).filter((name) => asText(name, old) !== asText(name, current));
  return [el("p", {}, el("strong", {}, "Someone else changed this in the meantime. "), "Nothing of yours is saved yet. Their version:"),
    ...different.map((name) => el("p", { className: "note-text" }, el("strong", {}, `${EDITED[name]}: `), asText(name, current) || "(empty)")),
    el("p", {}, "Saving replaces only what you changed in this form.")];
}

function closeInvestigation() {
  const old = inv;
  let version = old.version;
  const conclusion = el("textarea", { rows: 6, required: true, value: old.conclusion });
  const open = invReport?.partial ?? 0;
  const until = invReport?.no_matches_until ?? 0;
  formDialog("Close investigation", "Close it", "archive", [
    open > 0 && el("div", { className: "notice warn" }, el("p", {}, `${plural(open, "IOC")} can't be ruled out yet, because not everything was searched.`)),
    until > 0 && el("p", {}, `${plural(until, "IOC")} had no match only until the time in the table. Say so in the conclusion.`),
    labelled("Conclusion", conclusion, "For whoever finds this in a few years"),
    el("p", { className: "hint" }, "It stays in the list under Closed, with everything in it. Anyone can open it again."),
  ].filter(Boolean), async () => {
    await api(`investigations/${old.id}`, { version, status: "closed", conclusion: conclusion.value });
    await refreshInvestigation();
  }, (current) => {
    version = current.version;
    return changedMeanwhile(old, current);
  });
}

// ---- From a search, and to one ----

let addTo = null; // the investigation that the next search goes into

function drawAddTo() {
  $("add-to").hidden = !addTo;
  if (!addTo) return;
  $("add-to").replaceChildren(el("p", {}, "This search goes into the investigation ",
    el("a", { href: `#/investigation/${addTo.id}` }, addTo.title), ". ",
    iconButton("x", "Don't add it", () => { addTo = null; drawAddTo(); })));
}

/// Called when a search was made on the page.
async function joinInvestigation(id) {
  if (!addTo) return;
  const { id: to } = addTo;
  addTo = null;
  drawAddTo();
  try {
    await api(`investigations/${to}/searches`, { add: [id] });
  } catch (error) {
    // The search is there, so go on to it
    setTimeout(() => showError(new Error(`The search was made, but not added to the investigation: ${error.message}`)));
  }
}

/// The button on the page of a search. It also says which investigations have it.
function investigationButton({ id }) {
  const show = async () => {
    const { investigations: found } = await api(`investigations?search=${encodeURIComponent(id)}`);
    if (search?.id !== id) return;
    parts.part.replaceChildren(...(found.length ? [el("p", { className: "sub" }, `In ${plural(found.length, "investigation")}: `,
      found.flatMap((one, i) => [i > 0 && ", ", el("a", { href: `#/investigation/${one.id}` }, one.title)]))] : []));
  };
  show().catch(() => {}); // only extra, so the page goes on without it
  const button = iconButton("folder-plus", "Add to an investigation", () => act(button, async () => {
    const { investigations: open } = await api("investigations?status=open&limit=200");
    const pick = el("div", { className: "choices" }, open.map((one) => {
      const choose = el("button", { type: "button", className: "choice", onclick: () => act(choose, async () => {
        $("dialog").close();
        await api(`investigations/${one.id}/searches`, { add: [id] });
        await show();
      }) }, el("span", {}, one.title), el("span", { className: "sub" }, [one.owner?.name, `changed ${day(one.updated)}`].filter(Boolean).join(", ")));
      return choose;
    }));
    openDialog("Add to an investigation",
      open.length ? pick : empty("No investigation is open."),
      el("p", { className: "buttons" }, el("button", { type: "button", className: "primary", onclick: () => editInvestigation(null, [id]) }, icon("folder-plus"), "New investigation")));
  }));
  return button;
}

/// Fill in the form for a new search. `rows` are results to search for again, over
/// everything that any search covered.
function searchFor(rows) {
  addTo = { id: inv.id, title: inv.title };
  drawAddTo();
  if (rows.length) {
    $("iocs").replaceChildren(...rows.map(({ ioc, ioc_type, comment, fields }) => iocRow({
      ioc: bare(ioc), comment, fields: fields.length === 1 && fields[0] === "*" ? null : fields.filter((name) => name !== "message"),
      match: { "domain+exact": "exact", "domain+subdomains": "subdomains" }[ioc_type] ?? "",
    })));
    const known = inv.searches.filter(({ target }) => target);
    // Without it, this would cover less than a search that had it
    $("message").checked = rows.some(({ fields }) => fields.includes("message"));
    picked.clear();
    used.clear();
    chosenFor = true;
    known.flatMap(({ target }) => target.split(",")).forEach((name) => picked.add(name));
    const minute = 60_000;
    $("range").value = "dates";
    $("from").value = new Date(Math.min(...known.map(({ from }) => Date.parse(from)))).toISOString().slice(0, 16);
    $("to").value = new Date(Math.ceil(Math.max(...known.map(({ to }) => Date.parse(to))) / minute) * minute).toISOString().slice(0, 16);
    // Anything narrower would leave them partial
    rules = noRules();
    searchFilters.splice(0, Infinity);
    searchFilterBar.draw();
    drawRange();
    drawTargets();
    iocsChanged();
  }
  location.hash = "#/";
  window.scrollTo(0, 0);
}

function pickSearches() {
  const there = new Set(inv.searches.map(({ id }) => id));
  const chosen = new Set();
  const find = el("input", { type: "search", placeholder: "Find by IOC, data, analyst or state", ariaLabel: "Find a search by IOC, data, analyst or state" });
  const list = el("div", { className: "choices" });
  let next = null;
  let number = 0; // only the newest request counts
  const load = async (more = false) => {
    const mine = ++number;
    const text = find.value.trim();
    const page = await api(`searches?${new URLSearchParams({ ...(text && { find: text }), ...(more && { before: next }) })}`);
    if (mine !== number) return;
    next = page.next;
    if (!more) list.replaceChildren();
    list.append(...page.searches.filter(({ id }) => !there.has(id)).map((one) => el("label", { className: "check" },
      el("input", { type: "checkbox", checked: chosen.has(one.id), onchange: (event) => { if (event.target.checked) chosen.add(one.id); else chosen.delete(one.id); } }),
      el("span", {}, targetName(one.target), el("span", { className: "why wide-why" },
        [one.created && `made ${utc(one.created)}`, one.owner && `by ${one.owner}`, plural(one.ioc_count, "IOC"), `${day(one.from)} to ${day(one.to)}`, one.state].filter(Boolean).join(", "))))));
    if (!list.children.length && !next) list.append(empty("No other searches."));
    further.hidden = !next;
  };
  const further = iconButton("chevrons-down", "Load more searches", () => act(further, () => load(true)));
  let timer;
  find.oninput = () => { clearTimeout(timer); timer = setTimeout(() => load().catch(showError), 250); };
  formDialog("Add searches", "Add", "plus", [find, list, further], async () => {
    if (chosen.size) await api(`investigations/${inv.id}/searches`, { add: [...chosen] });
    await refreshInvestigation();
  });
  return load();
}

// ---- The page of one investigation ----

let inv = null;
let invReport = null;
let invDrawn = "";
let invParts = {};
const invFilter = { result: null };
const findIoc = el("input", { type: "search", placeholder: "Find an IOC", ariaLabel: "Find an IOC, comment or reason" });
findIoc.addEventListener("input", () => drawInvReport());

async function openInvestigation() {
  inv = invReport = null;
  invDrawn = "";
  invFilter.result = null;
  findIoc.value = "";
  invParts = Object.fromEntries(["head", "report", "searches", "notes", "write", "changes"].map((name) => [name, el("div")]));
  const text = el("textarea", { rows: 3, id: "new-note" });
  const add = el("button", { type: "button", onclick: () => act(add, async () => {
    await api(`investigations/${inv.id}/notes`, { text: text.value });
    text.value = "";
    await refreshInvestigation();
  }) }, icon("plus"), "Add note");
  // This is only drawn once, so nobody loses what they are writing
  invParts.write.append(el("div", { className: "label" }, el("label", { htmlFor: text.id }, "New note")), text, el("p", { className: "buttons note-add" }, add));
  invParts.write.hidden = true;
  $("investigation").replaceChildren(...Object.values(invParts));
  await refreshInvestigation();
}

/// Fetch it again now and then, because colleagues work on it too.
async function refreshInvestigation() {
  clearTimeout(pollTimer);
  const mine = ++visit;
  const id = location.hash.split("/")[2];
  let wait = 15_000;
  try {
    const [latest, report] = await Promise.all([api(`investigations/${id}`), api(`investigations/${id}/report`)]);
    if (mine !== visit) return;
    if (lost) { lost = false; showError(null); }
    [inv, invReport] = [latest, report];
    // Leave the page alone when nothing changed, so it can be read and clicked
    const text = JSON.stringify([latest, { ...report, made: null }]);
    if (text !== invDrawn) {
      invDrawn = text;
      drawInvestigation();
    }
    if (latest.searches.some(({ state }) => ACTIVE.includes(state))) wait = 4_000;
  } catch (error) {
    if (mine !== visit) return;
    lost = true;
    showError(error);
  }
  pollTimer = setTimeout(refreshInvestigation, wait);
}

function drawInvestigation() {
  if (tipFor) setTimeout(() => { if (tipFor && !tipFor.isConnected) hideTip(); });
  drawInvHead();
  drawInvReport();
  drawInvSearches();
  drawNotes();
  drawChanges();
  invParts.write.hidden = inv.status !== "open";
}

function drawInvHead() {
  const open = inv.status === "open";
  const file = (ending, name, tip) => downloadLink(name, tip, `/api/investigations/${inv.id}/report.${ending}`);
  const me = inv.known_people.find(({ name }) => name === user);
  const change = (button, body) => act(button, async () => {
    await api(`investigations/${inv.id}`, { version: inv.version, ...body });
    await refreshInvestigation();
  });
  const people = inv.people.map(({ id }) => id);
  const join = user && open && me && inv.owner?.id !== me.id && !inv.joined
    && iconButton("user-plus", "Join: put me on this", () => change(join, { people: [...people, me.id] }));
  const reopen = el("button", { type: "button", onclick: () => change(reopen, { status: "open" }) }, icon("rotate-ccw"), "Open again");
  const facts = [upper(inv.status), inv.owner && `led by ${inv.owner.name}`, inv.people.length && `with ${names(inv.people)}`,
    `opened ${day(inv.created)}${inv.created_by && inv.created_by !== inv.owner?.name ? ` by ${inv.created_by}` : ""}`];
  invParts.head.replaceChildren(
    el("div", { className: "head" },
      el("div", {}, el("h1", {}, inv.title), el("p", { className: "sub" }, facts.filter(Boolean).join(", ")),
        inv.tags.length > 0 && el("p", { className: "filters inv-tags" }, inv.tags.map((tag) => el("button", { type: "button", className: "tag", data: { tip: "Show others with this tag" },
          onclick: () => { Object.assign(invView, { status: "all", person: "", tag }); findInv.value = ""; location.hash = "#/investigations"; } }, tag))),
        inv.link && el("p", {}, el("a", { href: inv.link, target: "_blank", rel: "noreferrer" }, inv.link))),
      el("div", { className: "buttons" }, join,
        open && iconButton("pencil", "Change title, summary, tags or people", () => editInvestigation(inv)),
        file("html", "file-down", "Download report (web page)"), file("csv", "file-spreadsheet", "Download IOC table (CSV)"),
        open ? el("button", { type: "button", onclick: closeInvestigation }, icon("archive"), "Close") : reopen)),
    ...["conclusion", "summary"].filter((name) => inv[name]).map((name) => el("div", { className: "notice" },
      el("p", {}, el("strong", {}, EDITED[name])), el("p", { className: "note-text" }, inv[name]))),
    ...invExpiry(inv));
}

function drawInvReport() {
  if (!invReport) return;
  const report = invReport;
  const focus = document.activeElement === findIoc;
  const out = [el("h2", {}, "Results of all searches")];
  if (!inv.searches.length) {
    invParts.report.replaceChildren(...out, empty("No searches yet. Add the ones about this incident, or make a new one."));
    return;
  }
  const partial = report.results.filter(({ result }) => result === "partial");
  const until = report.results.filter((row) => row.until);
  const notes = [
    report.hidden_searches > 0 && el("p", {}, el("strong", {}, `${plural(report.hidden_searches, "search is", "searches are")} hidden. `),
      "Your Elasticsearch access does not cover the data. What was found or covered there is left out here and in the files you download, so a colleague may see more."),
    report.coverage === "complete" ? el("p", {}, "Together, these searches covered all of their data for every IOC.")
      : partial.length && partial.every(({ reasons }) => reasons.every((reason) => reason === "hidden")) ? el("p", {}, `From what you can see, ${plural(partial.length, "IOC")} can't be ruled out.`)
      : el("p", {}, `Not everything was searched for every IOC, so ${[
        partial.length && `${plural(partial.length, "IOC")} can't be ruled out`,
        until.length && `${plural(until.length, "IOC")} had no match only until the time shown`,
        report.matches && "there may be more events than shown"].filter(Boolean).join(" and ") || "this is not the whole picture"}.`),
    report.filters.length > 0 && el("p", {}, `Only events where ${report.filters.map(filterText).join(" and ")}. This says nothing about others.`),
    report.left_out.length > 0 && el("p", {}, `Fields that were not searched: ${report.left_out.join(", ")}.`),
    report.no_data_before && el("p", {}, `At least one search found no data before ${utc(report.no_data_before)} UTC.`),
    report.events_removed_at && el("p", {}, `Copies of some matching events expired and were removed by ${day(report.events_removed_at)}. The results and counts are from when the data was searched, and have not changed.`),
  ];
  out.push(el("div", { className: `notice ${report.coverage === "complete" ? "" : "warn"}` }, notes.filter(Boolean)),
    report.from && el("p", { className: "sub" }, `${plural(report.indices, "index", "indices")}, with events from ${utc(report.from)} to ${utc(report.to)} UTC.`));

  const tally = Object.keys(ORDER).map((name) => [name, report.results.filter(({ result }) => result === name).length]).filter(([, n]) => n);
  if (!tally.some(([name]) => name === invFilter.result)) invFilter.result = null;
  const pick = (name, label) => el("button", { type: "button", ariaPressed: String(invFilter.result === name),
    onclick: () => { invFilter.result = name; drawInvReport(); } }, label);
  const text = findIoc.value.trim().toLowerCase();
  const rows = report.results.filter((row) => (!invFilter.result || row.result === invFilter.result)
    && [row.ioc, row.comment, TYPES[row.ioc_type], row.mark?.mark ?? "", row.mark?.reason ?? ""].some((value) => value.toLowerCase().includes(text)))
    .sort((a, b) => ORDER[a.result] - ORDER[b.result]);
  const matches = report.matches > 0;
  const open = inv.status === "open";
  const unfinished = [...partial, ...until];
  const again = open && unfinished.length > 0 && el("button", { type: "button", onclick: () => searchFor(unfinished), data: { tip: "Those that were not searched for everywhere" } },
    icon("repeat"), `Search again for ${plural(unfinished.length, "IOC")}`);
  out.push(el("div", { className: "tools-row" }, el("div", { className: "segments" }, pick(null, `All ${report.results.length}`), tally.map(([name, n]) => pick(name, `${n} ${name}`))), findIoc, again));
  out.push(rows.length ? table(
    ["Result", "IOC", "Type", ...(matches ? ["Assessment", num("Events", "th"), "Matches (UTC)", "Found by"] : []), num("Indices searched", "th"), actionsHead()],
    rows.map((row) => invRow(row, matches, open))) : empty("No results fit this view."));
  out.push(...invGaps(report));
  invParts.report.replaceChildren(...out.filter(Boolean));
  if (focus) findIoc.focus();
}

function invRow(row, matches, open) {
  const why = whyText(row);
  const { total, searched, unmapped } = row.indices;
  const found = row.searches.filter(({ result }) => result === "match").map(({ id }) => inv.searches.find((one) => one.id === id) ?? { id });
  const marked = row.mark?.mark;
  const chosen = !row.fields.includes("*") && `${fieldsText(row)}${row.fields.length > 4 ? " fields" : ""}`;
  return [
    el("td", { className: { match: "r-match", "no match": "r-none" }[row.result] ?? "r-partial" }, row.until ? [`${row.result} `, el("br"), `${utc(row.until).slice(0, 16)} UTC`] : row.result,
      why && el("span", { className: "why" }, row.result === "match" ? `There may be more: ${why}` : row.until ? `After that, ${why}` : upper(why)),
      chosen && el("span", { className: "why", data: { tip: row.fields.join("\n") } }, chosen)),
    el("td", { className: "inv-ioc" }, el("span", { className: "mono" }, bare(row.ioc)), row.comment && el("span", { className: "why wide-why" }, row.comment)), TYPES[row.ioc_type],
    ...(matches ? [
      el("td", { className: "comment" }, row.result !== "match" ? "" : marked
        ? [el("strong", { className: marked === "suspicious" ? "r-bad" : "" }, marked), el("span", { className: "why wide-why" }, `${row.mark.reason}${row.mark.by ? ` (${row.mark.by}, ${day(row.mark.time)})` : ""}`)]
        : el("span", { className: "sub" }, "not assessed")),
      num(row.result === "match" ? count(row.events) + (row.events_minimum ? "+" : "") : ""),
      el("td", { className: "time" }, row.first_match && utc(row.first_match), row.last_match && row.last_match !== row.first_match && [el("br"), `to ${utc(row.last_match)}`]),
      el("td", { className: "inv-by" }, found.map((one) => el("div", {}, el("a", { href: `#/search/${one.id}`, data: { tip: one.target?.replaceAll(",", "\n") ?? "" } }, one.owner && `${one.owner}${one.created ? ", " : ""}`, el("span", {}, one.created ? utc(one.created).slice(0, 16) : one.owner ? "" : "a search"))))),
    ] : []),
    el("td", { className: "num", data: { tip: unmapped ? `${plural(unmapped, "index has", "indices have")} no fields for it` : "" } }, total ? `${count(searched)} of ${count(total - unmapped)}` : ""),
    el("td", { className: "tools" }, open && row.result === "match" && iconButton("flag", "Say what this match is", () => assess(row), { label: `Say what the match of ${row.ioc} is` }),
      el("a", { href: historyLink(row), className: "button icon-only", ariaLabel: `Every search for ${row.ioc}`, data: { tip: "Every search for this IOC" } }, icon("history"))),
  ];
}

/// Say whether a match is expected or suspicious.
function assess(row) {
  let replaces = row.mark?.id ?? null;
  const now = row.mark?.mark || "suspicious";
  const options = [["suspicious", "Suspicious"], ["expected", "Expected"], ["", "Not assessed"]];
  const radios = options.map(([value, label]) => el("label", { className: "check" }, el("input", { type: "radio", name: "mark", value, checked: value === now }), label));
  const reason = el("input", { type: "text", maxLength: 1000, value: row.mark?.reason ?? "", autocomplete: "off" });
  formDialog(`Match of ${row.ioc}`, "Save", "check", [
    el("div", { className: "ways", role: "radiogroup", ariaLabel: "What this match is" }, radios), labelled("Reason", reason),
    el("p", { className: "hint" }, "Only those with access to the match see this."),
  ], async () => {
    const mark = $("dialog").querySelector("[name=mark]:checked").value;
    await api(`investigations/${inv.id}/marks`, { ioc: row.ioc, ioc_type: row.ioc_type, mark: mark || null, reason: reason.value, replaces });
    await refreshInvestigation();
  }, (current) => {
    replaces = current.id;
    return [el("p", {}, el("strong", {}, `${current.by ?? "Someone"} was faster: `), `${current.mark || "not assessed"}. ${current.reason}`)];
  });
}

/// Which data was not searched, for groups of IOCs that miss the same
function invGaps(report) {
  const groups = report.gaps.map((gaps, n) => [gaps, report.results.filter((row) => row.gaps === n)]).filter(([gaps, rows]) => gaps.length && rows.length);
  if (!groups.length) return [];
  return [el("h2", {}, "What was not searched"), ...groups.map(([gaps, rows], i) => {
    const some = rows.slice(0, 3).map(({ ioc }) => ioc).join(", ");
    const indices = gaps.reduce((sum, gap) => sum + gap.indices, 0);
    return el("details", { open: groups.length === 1 && gaps.length < 20, className: "inv-gaps", name: `gaps-${i}` },
      el("summary", {}, `${plural(indices, "index", "indices")} for ${some}${rows.length > 3 ? ` and ${count(rows.length - 3)} more` : ""}`),
      table(["Data", num("Indices", "th"), "Events from (UTC)", "To (UTC)", "Why"], gaps.map((gap) =>
        [mono(gap.data), num(count(gap.indices)), el("td", { className: "time" }, day(gap.from)), el("td", { className: "time" }, day(gap.to)), upper(WHY[gap.reason] ?? gap.reason)])));
  })];
}

function drawInvSearches() {
  const open = inv.status === "open";
  const part = Object.fromEntries(invReport.searches.map(({ id, part }) => [id, part]));
  const filtered = inv.searches.some(({ filters = [] }) => filters.length);
  const shared = inv.searches.some(({ owner }) => owner);
  const pick = el("button", { type: "button", onclick: () => act(pick, pickSearches) }, icon("list-checks"), "Add searches");
  invParts.searches.replaceChildren(
    el("div", { className: "head" }, el("h2", {}, "Searches"), open && el("div", { className: "buttons" }, pick,
      el("button", { type: "button", onclick: () => searchFor([]) }, icon("search"), "New search"))),
    ...(inv.searches.length ? [table(["Made (UTC)", "Data", ...(shared ? ["Analyst"] : []), "Range (UTC)", ...(filtered ? ["Filters"] : []), num("IOCs", "th"), "State", actionsHead()],
      inv.searches.map((one) => {
        const gone = one.state === "lost" || part[one.id] === "lost";
        const remove = open && iconButton("circle-minus", "Take it out of this investigation", () => act(remove, async () => {
          await api(`investigations/${inv.id}/searches`, { remove: [one.id] });
          await refreshInvestigation();
        }), { label: `Take the search of ${one.target ?? one.id} out of this investigation` });
        const state = gone ? "its results file is gone" : part[one.id] === "hidden" ? `${one.state}, results hidden` : part[one.id] === "nothing searched" ? `${one.state}, nothing searched` : one.state;
        return [
          time(one.created), gone ? el("td", { className: "data" }, el("span", { className: "mono" }, one.target ? targetName(one.target) : one.id)) : dataCell(one.id, one.target),
          ...(shared ? [one.owner ?? ""] : []),
          el("td", { className: "time" }, one.from ? `${day(one.from)} to ${day(one.to)}` : ""), ...(filtered ? [(one.filters ?? []).map(filterText).join("; ")] : []),
          num(one.ioc_count === undefined ? "" : count(one.ioc_count)), el("td", { className: gone ? "r-bad" : STATES[one.state] ?? "" }, state),
          el("td", { className: "tools" }, remove),
        ];
      }))] : []));
}

function drawNotes() {
  const notes = inv.notes.filter(({ text }) => text);
  const open = inv.status === "open";
  invParts.notes.replaceChildren(el("h2", {}, "Notes"), ...notes.map((note) => {
    const earlier = note.edited && iconButton("history", "Earlier versions", () => act(earlier, () => openVersions(note.id)));
    return el("article", { className: "note-card" },
      el("div", { className: "head" },
        el("p", { className: "sub" }, `${note.author ? `${note.author}, ` : ""}${utc(note.time)}${note.edited ? `, edited ${note.edited.by ? `by ${note.edited.by} ` : ""}${utc(note.edited.time)}` : ""}`),
        el("div", { className: "buttons" }, earlier, open && iconButton("pencil", "Change note", () => editNote(note)))),
      el("p", { className: "note-text" }, note.text));
  }));
  if (!notes.length) invParts.notes.append(empty("No notes yet."));
}

function editNote(note) {
  let { version } = note;
  const text = el("textarea", { rows: 10, value: note.text });
  formDialog("Change note", "Save", "check", [labelled("Note", text, "Earlier versions are kept. Empty it to remove the note.")], async () => {
    await api(`investigations/${inv.id}/notes/${note.id}`, { version, text: text.value });
    await refreshInvestigation();
  }, (current) => {
    version = current.version;
    return [el("p", {}, el("strong", {}, `${current.author ?? "Someone"} changed this note in the meantime. `), "Yours is not saved yet. Take over what you need from theirs:"),
      el("p", { className: "note-text" }, current.text || "(removed)")];
  });
}

async function openVersions(note) {
  const { versions } = await api(`investigations/${inv.id}/notes/${note}`);
  openDialog("Earlier versions", ...versions.reverse().map((one) => el("div", { className: "note-card" },
    el("p", { className: "sub" }, `${one.author ? `${one.author}, ` : ""}${utc(one.time)}`), el("p", { className: "note-text" }, one.text || "(removed)"))));
}

function drawChanges() {
  const words = ({ created, added = [], removed = [], changed, note, how, status, owner, people }) => [
    created && "opened the investigation",
    added.length && `added ${plural(added.length, "search", "searches")}`, removed.length && `took out ${plural(removed.length, "search", "searches")}`,
    note && `${how} a note`,
    ...Object.entries(changed ?? {}).map(([name, before]) => ({
      status: status === "closed" ? "closed it" : "opened it again", owner: `made ${owner?.name} the lead${before ? ` instead of ${before}` : ""}`,
      people: `changed who is on it to ${people?.length ? names(people) : "nobody"}`,
      title: `changed the title from “${before}”`,
      tags: "changed the tags",
    })[name] ?? `changed the ${name}`),
  ].filter(Boolean).join(", ");
  const was = invParts.changes.querySelector("details")?.open ?? false;
  invParts.changes.replaceChildren(el("details", { className: "counting", open: was }, el("summary", {}, "Changes"),
    el("ul", {}, inv.changes.map(({ time: when, by, what }) => el("li", {}, `${utc(when)}: ${by ?? "Someone"} ${words(what)}`)))));
}
