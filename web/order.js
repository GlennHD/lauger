// When each IOC matched, one below the other: from first to last in an investigation, and how
// often in a search.
// Uses the helpers in app.js, once both have loaded.
"use strict";

const ORDER_SHOWN = 15;

/// One line for each IOC from its first match to its last. Nothing says what was in between.
function orderOfMatches(results) {
  const rows = results.filter((row) => row.first_match && row.last_match)
    .map((row) => ({ ...row, from: Date.parse(row.first_match), to: Date.parse(row.last_match) }))
    .sort((a, b) => a.from - b.from || a.to - b.to);
  if (rows.length < 2) return [];
  const start = rows[0].from;
  const end = Math.max(...rows.map(({ to }) => to));
  const at = (time) => (end > start ? ((time - start) / (end - start)) * 100 : 0);
  const line = (row) => {
    const mark = row.mark?.mark || "";
    const when = row.from === row.to ? `${clock(row.from)} ${zoneName()}` : `${clock(row.from)} to ${clock(row.to)} ${zoneName()}`;
    const more = row.coverage !== "complete" ? "\nThere may be more: not everything was searched" : "";
    const bar = el("i", { className: mark });
    bar.style.left = `${at(row.from)}%`;
    bar.style.width = `${at(row.to) - at(row.from)}%`;
    return el("li", { data: { tip: `${when}${more}` } },
      el("span", { className: "mono" }, bare(row.ioc)), el("span", { className: "span" }, bar),
      el("span", { className: "hint" }, mark || plural(row.events, row.events_minimum ? "or more event" : "event")), el("span", { className: "unseen" }, `${when}.${more}`));
  };
  const [first, rest] = [rows.slice(0, ORDER_SHOWN), rows.slice(ORDER_SHOWN)];
  const all = rest.length > 0 && el("button", { type: "button", onclick: () => { list.append(...rest.map(line)); all.remove(); } }, icon("chevrons-down"), `Show ${plural(rest.length, "more IOC")}`);
  const list = el("ol", {}, first.map(line));
  return [el("section", { className: "order" }, el("h2", {}, "Order of matches"),
    el("p", { className: "sub" }, "From the first to the last match of each IOC."), list,
    el("p", { className: "axis" }, el("span", {}, `${clock(start).slice(0, 16)} ${zoneName()}`), el("span", {}, `${clock(end).slice(0, 16)} ${zoneName()}`)), all)];
}

const stepText = (ms) => {
  const [n, unit] = ms >= 86_400_000 ? [ms / 86_400_000, "day"] : ms >= 3_600_000 ? [ms / 3_600_000, "hour"] : [ms / 60_000, "minute"];
  return n === 1 ? `a${unit === "hour" ? "n" : ""} ${unit}` : `${n} ${unit}s`;
};

/// How many events each IOC of a search has, in steps of time. One that keeps coming back can be
/// a beacon. IOCs with one event are left out, because the results have its time.
function matchesOverTime({ over_time: times, complete }) {
  if (!times) return [];
  const sum = (counts) => counts.reduce((total, n) => total + n, 0);
  const rows = times.iocs.filter(({ counts }) => sum(counts) > 1);
  if (!rows.length) return [];
  const start = Date.parse(times.from);
  const at = (i) => clock(start + i * times.step_ms).slice(0, 16);
  const line = ({ ioc, counts, unplaced }) => {
    const most = Math.max(...counts);
    const active = counts.filter(Boolean).length;
    const said = `${plural(sum(counts), "saved event")}, in ${count(active)} of ${plural(counts.length, "step")}${unplaced ? `. ${count(unplaced)} more without a usable time` : ""}`;
    return el("li", {}, el("span", { className: "mono", data: { tip: bare(ioc) } }, bare(ioc)),
      el("span", { className: "steps", role: "img", ariaLabel: said }, counts.map((n, i) => {
        const bar = el("i");
        if (n) bar.style.height = `${Math.max(20, (n / most) * 100)}%`;
        return el("span", { data: { tip: `${at(i)} to ${at(i + 1)} ${zoneName()}\n${plural(n, "event")}` } }, bar);
      })),
      el("span", { className: "hint", data: { tip: said } }, plural(sum(counts), "event")));
  };
  const [first, rest] = [rows.slice(0, ORDER_SHOWN), rows.slice(ORDER_SHOWN)];
  const all = rest.length > 0 && el("button", { type: "button", onclick: () => { list.append(...rest.map(line)); all.remove(); } }, icon("chevrons-down"), `Show ${plural(rest.length, "more IOC")}`);
  const list = el("ol", {}, first.map(line));
  const end = start + rows[0].counts.length * times.step_ms;
  return [el("section", { className: "order over-time" }, el("h2", {}, "Matches over time"),
    el("p", { className: "sub" }, `Saved events in steps of ${stepText(times.step_ms)}.${complete ? "" : " There may be more."}`), list,
    el("p", { className: "axis" }, el("span", {}, `${clock(start).slice(0, 16)} ${zoneName()}`), el("span", {}, `${clock(end).slice(0, 16)} ${zoneName()}`)), all)];
}
