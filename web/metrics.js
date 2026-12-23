// The metrics page. It uses the helpers in app.js, once both have loaded.
"use strict";

const PERIODS = [[30, "30 days"], [90, "90 days"], [365, "12 months"], [null, "All time"]];
let period = 90;

/// 1234567 becomes "1.2M", but 1234 stays "1,234"
const short = (n) => n < 10_000 ? count(n) : n.toLocaleString("en-US", { notation: "compact", maximumFractionDigits: 1 });

function duration(minutes) {
  if (minutes < 60) return [count(minutes), minutes === 1 ? "minute" : "minutes"];
  const hours = minutes / 60;
  return [hours < 10 ? String(Math.round(hours * 10) / 10) : count(Math.round(hours)), hours === 1 ? "hour" : "hours"];
}

/// The heading of both pages: totals of the team, and by person. `again` draws the page.
function metricsHead(part, again, sub) {
  // Without sign-in, nobody has a name
  const parts = user && el("div", { className: "segments", role: "navigation", ariaLabel: "Metrics" }, [["", "Team"], ["people", "People"]].map(([name, text]) => {
    const link = el("a", { className: "button", href: name ? `#/metrics/${name}` : "#/metrics" }, text);
    if (name === part) link.ariaCurrent = "page";
    return link;
  }));
  const periods = el("div", { className: "segments", role: "group", ariaLabel: "Period" }, PERIODS.map(([days, name]) => {
    const button = el("button", { type: "button", ariaPressed: String(days === period), onclick: () => act(button, async () => {
      period = days;
      await again();
    }) }, name);
    return button;
  }));
  return el("div", { className: "head" }, el("div", {}, el("h1", {}, "Metrics"), sub), el("div", { className: "metrics-choices" }, parts, periods));
}

async function drawMetrics() {
  const mine = visit;
  const metrics = await api(period ? `metrics?days=${period}` : "metrics");
  if (mine !== visit) return; // the analyst has moved on
  const { searches, analysts } = metrics;
  $("metrics").replaceChildren(
    metricsHead("", drawMetrics, el("p", { className: "sub" }, searches
      ? `${plural(searches, "search", "searches")}${analysts > 1 ? ` by ${count(analysts)} analysts` : ""}`
      : "No searches were run in this period.")),
    ...(searches ? [savedPanel(metrics.saved), searchedPanel(metrics), foundPanel(metrics.found), trends(metrics), counting(metrics)] : []));
}

/// A number to notice, and what it means
const stat = (value, label, detail, exact) => el("div", { className: "stat" },
  el("p", { className: "stat-label" }, label),
  el("p", { className: "stat-value", data: exact && exact !== value ? { tip: exact } : {} }, value),
  detail && el("p", { className: "sub" }, detail));

function savedPanel({ queries, minutes, timeouts, setting }) {
  const [value, unit] = duration(minutes);
  const input = el("input", {
    type: "number", min: 1, max: 60, value: setting.minutes_per_query, ariaLabel: "Minutes for one query by hand",
    onchange: () => act(input, async () => {
      await api("metrics", { minutes_per_query: Number(input.value) });
      await drawMetrics();
    }),
  });
  return el("section", { className: "saved" },
    el("div", {},
      el("h2", {}, "Analyst time saved ", el("span", { className: "estimate" }, "Estimate")),
      el("p", { className: "hero" }, value, el("span", {}, ` ${unit}`)),
      minutes >= 16 * 60 && el("p", { className: "sub" }, `About ${count(Math.round(minutes / 480))} working days of 8 hours`)),
    el("div", {},
      el("p", { className: "formula" },
        el("strong", {}, count(queries)), ` ${queries === 1 ? "query" : "queries"} nobody had to run by hand × `, input, " minutes each"),
      !queries && el("p", { className: "sub" }, "No search was too large for one query."),
      el("p", { className: "sub" }, `${plural(timeouts, "timeout")} split into smaller searches.`,
        setting.set_by && ` Minutes set by ${setting.set_by}.`)));
}

function searchedPanel({ searches, searched, left_out }) {
  const { events, bytes, indices, iocs, different_iocs } = searched;
  const order = ({ tier }) => TIERS.indexOf(tier.split("+")[0]);
  const tiers = [...searched.tiers].sort((a, b) => order(a) - order(b));
  const missing = left_out.too_old + left_out.filtered;
  // Not recorded is not the same as none
  const unknown = missing >= searches;
  // Without any sizes, compare events
  const shares = tiers.map((tier) => ({ ...tier, bytes: bytes ? tier.bytes : tier.events }));
  return el("section", {},
    el("h2", {}, "Searched"),
    el("div", { className: "stats" },
      unknown ? stat("–", "Events covered", "not recorded for these searches")
        : stat(short(events), "Events covered", `in ${plural(indices, "index", "indices")}`, count(events)),
      stat(bytes ? size(bytes) : "–", "Data covered", bytes ? "in the time ranges searched" : unknown ? "not recorded for these searches" : "size not known"),
      stat(short(iocs), "IOCs checked", `${count(different_iocs)} different`, count(iocs)),
      stat(short(searches), "Searches run", missing ? `${count(missing)} not in events and data` : null, count(searches))),
    tiers.length > 0 && el("div", { className: "tiers" }, core(shares, () => [["", 1]]),
      table(["Tier", num("Events covered", "th"), num("Data covered", "th"), num("Indices", "th")],
        tiers.map((tier) => [el("td", {}, tierName(tier.tier)), num(count(tier.events)), num(tier.bytes ? size(tier.bytes) : ""), num(count(tier.indices))]))));
}

function foundPanel({ iocs, events, searches, hidden_searches }) {
  return el("section", {},
    el("h2", {}, "Found"),
    el("div", { className: "stats matched" },
      stat(short(iocs), "Different IOCs with a match", null, count(iocs)),
      stat(short(events), "Matching events", null, count(events)),
      stat(short(searches), "Searches with a match", null, count(searches))),
    hidden_searches > 0 && el("p", { className: "sub" },
      `${plural(hidden_searches, "search is", "searches are")} not counted, because you may have no access to their data.`));
}

const CHARTS = [
  ["searches", "Searches run", (n) => plural(n, "search", "searches")],
  ["events", "Events covered", (n) => plural(n, "event")],
  ["queries_avoided", "Queries nobody had to run", (n) => plural(n, "query", "queries")],
];

const barName = ({ from }, unit) => unit === "month" ? from.slice(0, 7) : unit === "week" ? `Week of ${from}` : from;

/// Bars for one of the numbers in the steps. `words(n)` says what a bar stands for.
function barChart({ steps, unit }, key, words, unknown = false) {
  const most = Math.max(...steps.map((step) => step[key]));
  const rest = unknown ? "Not recorded for these searches" : most ? `Most in a ${unit}: ${short(most)}` : "None in this period";
  const readout = el("p", { className: "sub" }, rest);
  const bars = el("div", { className: "bars", ariaHidden: "true", onpointerleave: () => { readout.textContent = rest; } },
    steps.map((step) => {
      const bar = el("i");
      // Small amounts must not look like none
      bar.style.height = step[key] ? `max(2px, ${100 * step[key] / most}%)` : "0";
      return el("span", { onpointerenter: () => { readout.textContent = `${barName(step, unit)}: ${words(step[key])}`; } }, bar);
    }));
  return [readout, bars, el("div", { className: "axis" }, el("span", {}, steps[0]?.from), el("span", {}, steps.at(-1)?.from))];
}

function trends(metrics) {
  const { steps, unit, searches, left_out } = metrics;
  if (!steps.length) return null;
  const unknown = left_out.too_old + left_out.filtered >= searches;
  const chart = ([key, title, words]) =>
    el("div", { className: "chart" }, el("h3", {}, title), barChart(metrics, key, words, key === "events" && unknown));
  return el("section", {},
    el("h2", {}, "Over time"),
    el("div", { className: "charts" }, CHARTS.map(chart)),
    el("details", {}, el("summary", {}, "Show as a table"),
      table([upper(unit), num("Searches run", "th"), num("Events covered", "th"), num("IOCs checked", "th"), num("Queries nobody had to run", "th")],
        steps.filter((step) => step.searches).reverse().map((step) =>
          [barName(step, unit), num(count(step.searches)), num(count(step.events)), num(count(step.iocs)), num(count(step.queries_avoided))]))));
}

function counting({ left_out: { too_old, filtered, undated } }) {
  const notes = [
    "Queries nobody had to run are the fewest extra ones that it would take to cover the same time by hand, without repeating one that was too large for lauger.",
    "Covered means that a search of the index finished. Elasticsearch can rule out much of the data without reading it.",
    "An event or IOC counts once for each search that covered it. Work done again after resuming a search counts once.",
    "Matching events count once for each IOC and search.",
    "Time saved assumes that a query which is too large for lauger is also too large by hand. It leaves out combining exports, and repeating queries that failed for other reasons.",
    too_old && `${plural(too_old, "search", "searches")} made by an older version did not record events, data or timeouts.`,
    filtered && `${plural(filtered, "search", "searches")} with filters ${filtered === 1 ? "is" : "are"} left out of events and data, because the number of events that passed is not recorded.`,
    undated && `${plural(undated, "search has", "searches have")} no date, and count only in the totals.`,
  ];
  return el("details", { className: "counting" }, el("summary", {}, "How this is counted"),
    el("ul", {}, notes.filter(Boolean).map((note) => el("li", {}, note))));
}
