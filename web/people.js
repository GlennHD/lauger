// The metrics by person. Uses the helpers in app.js, metrics.js and table.js.
"use strict";

/// What people use lauger for, as [value, text]
const PEOPLE_USES = [["searches", "Searches"], ["results", "Results"], ["exports", "Exports"], ["investigations", "Investigations"], ["templates", "Templates"], ["admin", "Admin"]];

const usesOf = ({ used }) => PEOPLE_USES.filter(([part]) => used[part]);
const usesCell = (one) => el("td", {}, el("span", { className: "uses" }, usesOf(one).map(([part, text]) =>
  el("span", { data: { tip: `On ${plural(daysOfUse(one, part), "day")}` } }, text, " ", el("b", {}, count(daysOfUse(one, part)))))));
const daysOfUse = (one, part) => one.used[part] ?? 0;

/// `from` is the first day that counts, for the link to their searches
const peopleColumns = (from) => [
  { name: "name", label: "Name", sort: "up", key: ({ name }) => name ?? "", filters: [textFilter("name", "Name")], cell: ({ name, id }) => el("td", { data: { tip: id } }, person(name, id)) },
  { name: "last", label: "Last active (UTC)", sort: "down", key: ({ last_active: last }) => last ?? "", cell: ({ last_active: last, around }) => (around ? el("td", { data: { tip: clock(last) } }, "Around now") : minute(last)) },
  { name: "days", label: "Active days", num: true, sort: "down", key: ({ active_days: days }) => days, cell: ({ active_days: days }) => count(days) },
  { name: "uses", label: "Used for, in days", filters: [choiceFilter("uses", "Used for", PEOPLE_USES)], cell: usesCell },
  { name: "searches", label: "Searches", num: true, sort: "down", key: ({ searches }) => searches, cell: ({ id, searches }) => (searches
    ? el("a", { className: "in-text", href: `#/searches?${new URLSearchParams({ analyst: id, ...(from && { made_from: from }) })}` }, count(searches)) : "0") },
  { name: "iocs", label: "IOCs checked", num: true, sort: "down", key: ({ iocs }) => iocs, cell: ({ iocs }) => count(iocs) },
  { name: "events", label: "Events covered", num: true, sort: "down", key: ({ events }) => events, cell: ({ events }) => el("td", { className: "num", data: { tip: count(events) } }, short(events)) },
];

/// Those that fit the view, in its order
function peopleIn(people, columns, { name = "", uses = "", sort = "-last" }) {
  const wanted = uses.split(",").filter(Boolean);
  const shown = people.filter((one) => (one.name ?? "").toLowerCase().includes(name.toLowerCase()) && (!wanted.length || wanted.some((part) => daysOfUse(one, part))));
  const { key } = columns.find((column) => column.key && column.name === sort.replace("-", "")) ?? columns[1];
  const way = sort.startsWith("-") ? -1 : 1;
  const compare = (a, b) => (typeof a === "number" ? a - b : a.localeCompare(b, "en", { numeric: true }));
  return shown.sort((a, b) => way * compare(key(a), key(b)) || compare(a.name ?? "", b.name ?? ""));
}

async function drawPeople() {
  const mine = visit;
  const reply = await api(period ? `metrics/people?days=${period}` : "metrics/people");
  if (mine !== visit) return; // the analyst has moved on
  const { access, everyone, active_since: since, from } = reply;
  const shown = shortNames(reply.people.map(({ id }) => id), new Map(reply.people.map(({ id, name }) => [id, name])));
  const people = reply.people.map((one) => ({ ...one, name: shown(one.id) }));
  const columns = peopleColumns(from);
  const view = readView(["name", "uses", "sort"]);
  const draw = () => list.draw(peopleIn(people, columns, view));
  const list = smartTable({ label: "People", view, usual: "-last", columns, changed: draw, nothing: people.length ? "Nobody fits this view." : "No activity in this period." });
  draw();
  const alone = !everyone && el("p", { className: "sub" }, "Only admins see everyone.");
  $("metrics").replaceChildren(...[
    metricsHead("people", drawPeople, alone),
    everyone && activeStats(people, since),
    everyone && el("section", {}, el("h2", {}, "Active people over time"), el("div", { className: "chart" }, barChart(reply, "people", (n) => plural(n, "person", "people")))),
    el("section", {},
      el("div", { className: "head" }, el("h2", {}, everyone ? "Everyone" : person(user, me)), admin && accessChoice(access)),
      list.node),
    el("details", { className: "counting" }, el("summary", {}, "How this is counted"), el("ul", {}, [
      since && `Activity comes from the audit log, which starts on ${since}. Days are in UTC.`,
      "When someone was last active also counts what is not in that log, such as reading a list. So it can be later than their last active day.",
      "A day counts once for each use, however often. Opening a list of searches or a page of metrics is not written down.",
      "A results page that stays open counts until its sign-in ends.",
      "Searches, IOCs and events count as for the team: only saved searches that have covered something. Deleted ones are gone from here.",
      "What someone found is left out, because not everyone may know that.",
      people.some(({ script }) => script) && "A script counts by its API key, and not as a person.",
    ].filter(Boolean).map((note) => el("li", {}, note)))),
  ].filter(Boolean));
}

function activeStats(people, since) {
  const persons = people.filter(({ script }) => !script);
  const today = Date.parse(utcDay(Date.now()));
  // Days as in the period, so today is one of the 7
  const within = (days) => count(persons.filter(({ last_active: last }) => last && Date.parse(last) >= today - (days - 1) * 86_400_000).length);
  const all = count(persons.filter(({ last_active: last }) => last).length);
  return el("section", {}, el("div", { className: "stats" },
    stat(within(1), "Active today", "since 00:00 UTC"),
    (!period || period > 7) && stat(within(7), "Active in 7 days", "today included"),
    stat(all, period ? `Active in ${PERIODS.find(([days]) => days === period)[1]}` : "Active ever", since && `the log starts on ${since}`)));
}

/// For admins: who may see the numbers of everyone
function accessChoice(access) {
  return el("div", { className: "segments", role: "group", ariaLabel: "Who sees everyone" },
    el("span", { className: "sub" }, "Who sees this:"),
    [["admins", "Admins"], ["everyone", "Everyone"]].map(([value, text]) => {
      const button = el("button", { type: "button", ariaPressed: String(value === access), onclick: () => act(button, async () => {
        await api("admin/metrics/people", { access: value });
        await drawPeople();
      }) }, text);
      return button;
    }));
}
