// Who already searched for an IOC, over what, and what was missed: short notes in the
// IOC table, and a page for each IOC. Uses the helpers in app.js.
"use strict";

const PAST_LIFETIME = 60_000;
const past = new Map(); // IOC -> { when, found }, where found is null if nobody searched
let pastNumber = 0; // only the newest request counts

const pastKey = ({ ioc, ioc_type }) => `${ioc_type} ${ioc}`;
const historyLink = ({ ioc, ioc_type }) => `#/ioc/${encodeURIComponent(ioc_type)}/${encodeURIComponent(ioc)}`;

/// Look up what `past` doesn't know yet about these rows. Returns what went wrong, or "".
async function findPast(lines) {
  const fresh = (line) => Date.now() - (past.get(pastKey(line))?.when ?? 0) < PAST_LIFETIME;
  const wanted = new Map(lines.filter((line) => !fresh(line)).map((line) => [pastKey(line), { ioc: line.ioc, ioc_type: line.ioc_type }]));
  if (!wanted.size) return "";
  try {
    const { iocs } = await api("history", { iocs: [...wanted.values()] });
    const found = new Map(iocs.map((one) => [pastKey(one), one]));
    for (const key of wanted.keys()) past.set(key, { when: Date.now(), found: found.get(key) ?? null });
    return "";
  } catch (error) {
    return `Earlier searches could not be looked up: ${error.message}`;
  }
}

/// Called when the table has been checked, with the rows that were understood.
async function lookUpPast(lines) {
  const number = ++pastNumber;
  const problem = await findPast(lines);
  if (number === pastNumber) drawPast(problem);
}

function drawPast(problem) {
  const all = new Map();
  for (const row of iocRows()) {
    const key = row.found && pastKey(row.found);
    const found = key && past.get(key)?.found;
    if (key) all.set(key, found);
    row.querySelector(".past").replaceChildren(...(found ? pastNote(found) : []));
  }
  const known = [...all.values()].filter(Boolean);
  const matched = known.filter((one) => one.latest_match).length;
  const hidden = known.some((one) => one.hidden_results);
  $("past-summary").hidden = !known.length && !problem;
  $("past-summary").classList.toggle("warn", Boolean(problem));
  $("past-summary").textContent = problem || [
    `${count(known.length)} of ${plural(all.size, "IOC")} ${known.length === 1 ? "has" : "have"} an earlier search.`,
    matched && `${count(matched)} had a match.`,
    hidden && "Some results are hidden, because your access does not cover their data.",
    "An earlier search covers only its own data, dates, fields and filters.",
  ].filter(Boolean).join(" ");
}

const analystOf = ({ owner }) => person(owner) || "Someone";

/// What an earlier search looked at, compared with everything there was
function pastIndices({ indices }) {
  if (!indices) return "an unknown share of the data";
  const { total, searched } = indices;
  return searched === total ? `all ${plural(total, "index", "indices")}` : `${count(searched)} of ${plural(total, "index", "indices")}`;
}

/// What makes an earlier search cover less, or something else, than it seems to
function pastLimits(look) {
  const own = rulesText(look.fields);
  const { partial = 0, unmapped = 0 } = look.indices ?? {};
  return [
    look.relation === "wider" && `Searched as part of ${look.ioc}`,
    look.relation === "narrower" && "Only the exact domain, without subdomains",
    look.filters.length && `Only events where ${look.filters.map(filterText).join(" and ")}`,
    !look.automatic_fields && `Fields: ${fieldsText({ fields: look.ioc_fields ?? [] })}`,
    look.ioc_fields?.includes("*") && own && `Fields changed. ${own.replace(/\.$/, "")}`,
    look.no_data_before && `No data before ${day(look.no_data_before)}`,
    unmapped && `${plural(unmapped, "index has", "indices have")} no fields for it${look.filters.length ? " or for a filter" : ""}`,
    partial && `${plural(partial, "index", "indices")} searched only in part`,
  ].filter(Boolean);
}

function pastResult(look) {
  if (!look.can_read) return ["", "results hidden"];
  if (look.result === "match") return ["r-match", `match, ${plural(look.events, "event")}`];
  return look.result === "no match" || look.left_out ? ["r-none", resultText(look)] : ["r-partial", resultText(look)];
}

/// The tiers in which a search looked for the IOC
const pastTiers = ({ tiers, left_out, search_left_out }) => ({ tiers, left_out: left_out ?? search_left_out });

const daysOf = ({ from, to }) => Math.max(1, Math.floor((Date.parse(to) - Date.parse(from)) / 86_400_000));

/// A line under an IOC in the table, short enough that a long list stays readable
function pastNote({ ioc, ioc_type, searches, related_searches, running, latest, latest_match }) {
  const all = searches + related_searches;
  const sentence = (look) => {
    const [className, result] = pastResult(look);
    // What changes the meaning is said here, and the rest on hover and on the page
    const limits = [
      look.relation === "wider" && `as part of ${look.ioc}`, look.relation === "narrower" && "only the exact domain",
      look.filters.length && "only filtered events", !look.automatic_fields && "only chosen fields",
    ].filter(Boolean);
    return el("span", { data: { tip: [targetName(look.target), `${day(look.from)} to ${day(look.to)}`, ...pastLimits(look)].join("\n") } },
      el("strong", { className }, upper(result)), " ", look.tiers.length > 0 && tierMarks(pastTiers(look)), " ", analystOf(look), look.created && ` on ${day(look.created)}`, `, ${[plural(daysOf(look), "day"), pastIndices(look), ...limits].join(", ")}. `);
  };
  return [
    running && el("span", {}, analystOf(running), " is searching for this now. "),
    latest && sentence(latest),
    latest_match && latest_match.id !== latest.id && sentence(latest_match),
    el("a", { href: historyLink({ ioc, ioc_type }) }, !latest ? "Show it" : all > 1 ? `All ${all >= 1000 ? "1,000+" : count(all)} searches` : "Details"),
  ].filter(Boolean);
}

// ---- The page of one IOC ----

async function drawHistory() {
  const [, , ioc_type, ioc] = location.hash.split("/").map(decodeURIComponent);
  const mine = visit;
  const here = () => mine === visit; // the analyst may have moved on
  if (!TYPES[ioc_type] || !ioc) return location.replace("#/searches");
  const load = (before) => api(`history?${new URLSearchParams({ ioc, ioc_type, ...(before && { before }) })}`);
  $("ioc").replaceChildren();
  let { searches, next } = await load();
  if (!here()) return;
  const list = el("div");
  const more = iconButton("chevrons-down", "Load more searches", () => act(more, async () => {
    const page = await load(next);
    if (!here()) return;
    searches = [...searches, ...page.searches];
    next = page.next;
    draw();
  }));
  const draw = () => {
    const shared = searches.some((look) => look.owner);
    const noted = searches.some((look) => look.comment);
    const limited = searches.some((look) => pastLimits(look).length);
    list.replaceChildren(table(
      ["Made (UTC)", ...(shared ? ["Analyst"] : []), "Search", "Range (UTC)", "Result", "Tiers", num("Indices searched", "th"), ...(limited ? ["Limits"] : []), ...(noted ? ["Comment"] : []), "State"],
      searches.map((look) => historyRow(look, shared, noted, limited))));
    more.hidden = !next;
  };
  const again = el("button", { type: "button", className: "primary", onclick: () => {
    removeRows(iocRows());
    $("iocs").prepend(iocRow({ ioc: bare(ioc), match: { "domain+exact": "exact", "domain+subdomains": "subdomains" }[ioc_type] ?? "" }));
    iocsChanged();
    location.hash = "#/new";
  } }, icon("search"), "New search for this");
  $("ioc").replaceChildren(
    el("div", { className: "head" },
      el("div", {}, el("h1", { className: "ioc-name" }, bare(ioc)), el("p", { className: "sub" }, TYPES[ioc_type])),
      el("div", { className: "buttons" }, again)),
    ...(searches.length ? [
      el("div", { className: "notice" }, el("p", {}, "Each search covers only its own data, dates, fields and filters.")),
      list, el("p", {}, more),
    ] : [empty("Nobody has searched for this IOC yet.")]));
  draw();
}

function historyRow(look, shared, noted, limited) {
  const running = ["planning", "waiting", "searching"].includes(look.state);
  const [className, result] = look.searched ? pastResult(look) : ["r-none", running ? "" : "nothing searched"];
  const why = look.can_read && look.searched ? whyIncomplete(look) : "";
  const { indices } = look;
  return [
    time(look.created),
    ...(shared ? [analystOf(look)] : []),
    searchCell({ ...look, first_ioc: null }),
    el("td", { className: "time" }, `${day(look.from)} to ${day(look.to)}`),
    el("td", { className }, result, why && el("span", { className: "why" }, upper(why))),
    el("td", {}, tierMarks(pastTiers(look))),
    num(!look.searched && !indices ? "" : indices ? `${count(indices.searched)} of ${count(indices.total)}` : "not known"),
    ...(limited ? [el("td", { className: "past-limits" }, pastLimits(look).map((limit) => el("span", {}, limit)))] : []),
    ...(noted ? [el("td", { className: "comment" }, look.comment)] : []),
    el("td", {}, stateMark({ state: look.state, left_out: look.search_left_out })),
  ];
}
