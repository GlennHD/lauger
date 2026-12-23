// When each IOC of an investigation matched, one below the other, to see what came first.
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
