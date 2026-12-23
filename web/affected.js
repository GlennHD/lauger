// Which computers, users and addresses are in the matching events, for a search and for an
// investigation. src/affected.rs works it out. Uses the helpers in app.js.
"use strict";

const AFFECTED_KINDS = { computer: ["Computer", "computers"], user: ["User", "users"], address: ["Address", "addresses"] };
const FEW_AFFECTED = 10;

/// A part of the page that asks for `path` whenever `key` changes, so not each time the page is
/// drawn. `open` shows the events of a row, where the page can do that.
/// `searchFor` begins a search for some addresses.
function affectedPart(searchFor, open = null) {
  const node = el("div");
  let known = null; // the key that it was asked for
  let found = null;
  let kind = null;
  let all = false;
  const show = (path, key) => {
    if (key === known) return node;
    known = key;
    found = null;
    node.replaceChildren();
    api(path).then((reply) => {
      if (key !== known) return;
      found = reply;
      draw();
    }).catch((error) => { if (key === known) node.replaceChildren(el("h2", {}, "Computers and users"), el("p", { className: "r-bad" }, `${upper(error.message)}.`)); });
    return node;
  };
  const draw = () => {
    if (!found.total && !found.nameless) return node.replaceChildren();
    const times = matchesOverTime(found);
    const kinds = Object.keys(AFFECTED_KINDS).filter((name) => found.affected.some((row) => row.kind === name));
    if (!kinds.includes(kind)) kind = null;
    const fits = found.affected.filter((row) => !kind || row.kind === kind);
    const shown = all ? fits : fits.slice(0, FEW_AFFECTED);
    const pick = (name, label) => el("button", { type: "button", ariaPressed: String(kind === name), onclick: () => { kind = name; all = false; draw(); } }, label);
    const addresses = fits.filter((row) => row.kind === "address").map(({ name }) => ({ ioc: name, type: "ip" }));
    const also = iconButton("search", `New search for ${plural(addresses.length, "address", "addresses")}`, () => act(also, async () => searchFor(addresses)));
    const cut = found.total > found.affected.length;
    const notes = [
      !found.complete && "There may be more: not every matching event was searched for or saved.",
      found.expected > 0 && `Without ${plural(found.expected, "expected match", "expected matches")}.`,
      found.nameless > 0 && `${plural(found.nameless, "event names", "events name")} none of these.`,
      cut && `The first ${count(found.affected.length)} of ${count(found.total)}.`,
    ].filter(Boolean);
    node.replaceChildren(...times, el("section", {}, ...[
      el("h2", {}, "Computers and users"),
      notes.length > 0 && el("p", { className: "sub" }, notes.join(" ")),
      fits.length > 0 && el("div", { className: "tools-row" },
        kinds.length > 1 && el("div", { className: "segments" }, pick(null, `All ${count(found.affected.length)}`),
          kinds.map((name) => pick(name, plural(found.affected.filter((row) => row.kind === name).length, name, AFFECTED_KINDS[name][1])))),
        copyButton("Copy these names", () => fits.map(({ name }) => name).join("\n")),
        addresses.length > 0 && also),
      fits.length > 0 && table(["Name", "Type", "IOCs", num("Events", "th"), "First match (UTC)", "Last match (UTC)", ...(open ? [actionsHead()] : [])], shown.map((row) => [
        el("td", {}, el("span", { className: "mono" }, row.name), row.address && el("span", { className: "hint mono" }, ` ${row.address}`)), AFFECTED_KINDS[row.kind][0],
        el("td", { data: { tip: row.iocs.length > 3 ? row.iocs.slice(0, 40).join("\n") : "" } }, el("span", { className: "mono" }, row.iocs.slice(0, 3).map(bare).join(", ")),
          row.iocs.length > 3 && ` and ${count(row.iocs.length - 3)} more`),
        num(count(row.events)), minute(row.first), minute(row.last),
        ...(open ? [el("td", { className: "tools" }, iconButton("list", "Show its events", () => open(row), { label: `Show events of ${row.name}` }),
          search.kibana && row.first && aroundButton(row.field, row.name, row.first, "its first match"))] : []),
      ])),
      fits.length > FEW_AFFECTED && el("p", {}, el("button", { type: "button", className: "more", onclick: () => { all = !all; draw(); } }, all ? "Show fewer" : `Show all ${count(fits.length)}`)),
    ].filter(Boolean)));
  };
  return { show, found: () => found, forget: () => { known = found = kind = null; all = false; node.replaceChildren(); } };
}

/// A button that copies what `text` returns. Where the browser refuses, it is shown to copy by hand.
function copyButton(tip, text) {
  const button = iconButton("copy", tip, async () => {
    try {
      await navigator.clipboard.writeText(text());
      setIcon(button, "check", "Copied");
      setTimeout(() => setIcon(button, "copy", tip), 2500);
    } catch {
      openDialog(tip, codeBlock(text()));
    }
  });
  return button;
}

const searchAffected = affectedPart(searchForValues, ({ field, name }) => openEvents(null, [{ field, operator: "is", values: [name] }]));
const invAffected = affectedPart((rows) => searchFor(rows.map(({ ioc, type }) => ({ ioc, ioc_type: type, comment: "", fields: ["*"] }))));

// ---- From a value to a new search ----

/// The type that a value of an event has as an IOC, by its field too, or null. An id can look
/// like a hash, and an address of a network card like IPv6.
function iocTypeOf(field, value) {
  const last = field.toLowerCase().split(".").slice(-2).join(".");
  if (/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(value)) return "email";
  if (/^(\d{1,3}\.){3}\d{1,3}$/.test(value) || (/(^|\.)(ip|address)$/.test(last) && /^[0-9a-f:]*:[0-9a-f:.]+$/i.test(value))) return "ip";
  if (/hash|md5|sha/.test(last) && /^[0-9a-f]+$/i.test(value)) return { 32: "md5", 40: "sha1", 64: "sha256" }[value.length] ?? null;
  if (/(domain|question\.name|server_name)$/.test(last) && /^[^\s:/]+\.[^\s:/]+$/.test(value)) return "domain";
  if (/^(file|process|parent)\.name$/.test(last) && /^[^/\\]+\.\w+$/.test(value)) return "filename";
  return null;
}

/// Fill in the form to search for these in the data and time range of the open search. If that
/// is in one open investigation, the new search goes there too.
async function searchForValues(rows) {
  const { investigations } = await api(`investigations?search=${encodeURIComponent(search.id)}`);
  const open = investigations.filter(({ status }) => status === "open");
  searchAgain();
  $("search-name").value = "";
  $("iocs").replaceChildren(...rows.map(iocRow));
  searchFilters.splice(0, Infinity);
  searchFilterBar.draw();
  drawOptions();
  iocsChanged();
  addTo = open.length === 1 ? { id: open[0].id, title: open[0].title } : null;
  drawAddTo();
}

/// Next to a value of an event, unless it can't be an IOC or was searched for
function searchForButton(field, value) {
  const type = iocTypeOf(field, value);
  if (!type || search.iocs.some(({ ioc }) => bare(ioc).toLowerCase() === value.toLowerCase())) return null;
  const button = iconButton("search", "New search for this value", () => act(button, () => searchForValues([{ ioc: value, type }])), { label: `New search for ${value}` });
  return button;
}

// ---- A summary to paste into a ticket ----

/// So that nobody opens it by accident, and no mail filter blocks the ticket
const defanged = ({ ioc, ioc_type }) => (/^(ip|cidr|domain)/.test(ioc_type) ? bare(ioc).replaceAll(".", "[.]") : ioc);

/// The open search as text. It says the same as the page: what is missing is never left out.
function summaryText() {
  const { report } = search;
  // Text has no `tierMarks`, so the tiers are in words, and "no match" points at them
  const tiers = searchedTiers({ tiers: tiersOf(report), left_out: report.left_out });
  const inWords = (row) => resultText(row) + (row.left_out && row.result !== "match" ? " in the tiers that were searched" : "");
  const events = (row) => (row.events_minimum ? row.events > 0 && `at least ${plural(row.events, "event")}` : plural(row.events, "event"));
  const lines = [
    `${searchName(search)}: ${stateMark(search).textContent}`,
    `${location.origin}/#/search/${search.id}`,
    "",
    `Data: ${targetName(search.target)}`,
    `Range: ${utc(search.from).slice(0, 16)} to ${utc(search.to).slice(0, 16)} UTC`,
    ...(report.left_out ? [`Tiers searched: ${listed(tiers) || "none in full"}`, `Not searched, by choice: ${listed(report.left_out)}`] : []),
    ...(search.filters.length ? [`Filters: ${search.filters.map(filterText).join("; ")}`] : []),
    ...(report.problem ? [`Not complete: ${report.problem}`] : []),
  ];
  const groups = Map.groupBy([...report.results].sort((a, b) => ORDER[resultText(a)] - ORDER[resultText(b)]), inWords);
  for (const [result, rows] of groups) {
    lines.push("", `${upper(result)} (${count(rows.length)})`);
    for (const row of rows.slice(0, 50)) {
      const why = whyIncomplete(row);
      const times = row.first_match && `${utc(row.first_match).slice(0, 16)} to ${utc(row.last_match).slice(0, 16)} UTC`;
      lines.push(`- ${[
        `${defanged(row)}${row.comment ? ` (${row.comment})` : ""}`,
        row.result === "match" && events(row),
        times, !row.left_out && why && (row.result === "match" ? `there may be more: ${why}` : why),
      ].filter(Boolean).join(", ")}`);
    }
    if (rows.length > 50) lines.push(`- and ${count(rows.length - 50)} more`);
  }
  const affected = searchAffected.found();
  if (affected?.affected.length) {
    lines.push("", `Computers and users${affected.complete ? "" : " (there may be more)"}`);
    for (const { kind, name, address, iocs, events } of affected.affected.slice(0, 20)) {
      lines.push(`- ${name} (${address ?? kind}): ${plural(iocs.length, "IOC")}, ${plural(events, "event")}`);
    }
    if (affected.total > 20) lines.push(`- and ${count(affected.total - 20)} more`);
  }
  return lines.join("\n");
}

const openSummary = () => openDialog("Summary for a ticket", codeBlock(summaryText()));
