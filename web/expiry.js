// Saved events that expire: when that is, keeping them longer, and the limit that an
// admin sets. Uses the helpers in app.js and formDialog in investigations.js.
"use strict";

/// Keep the events of one search, or of all in an investigation, until a date.
function askToKeep(path, what, kept, after) {
  const date = (days) => new Date(Date.now() + days * 86_400_000).toISOString().slice(0, 10);
  const until = el("input", { type: "date", required: true, min: date(1), max: date(365), value: kept ? day(kept.until) : date(90) });
  const reason = el("input", { type: "text", maxLength: 300, required: true, autocomplete: "off", value: kept?.reason ?? "" });
  formDialog(`Keep the events of ${what}`, "Keep them", [
    labelled("Until", until, "Up to 12 months. You can do this again later"),
    labelled("Reason", reason, "Admins see this, so don't write what was found"),
  ], async () => {
    await api(`${path}/keep`, { until: `${until.value}T00:00:00Z`, reason: reason.value });
    await after();
  });
}

/// The buttons to keep events, and what was chosen before
function keptNodes(path, what, kept, after) {
  const end = el("button", { type: "button", onclick: () => act(end, async () => {
    await api(`${path}/keep`, { until: null });
    await after();
  }) }, "Don't keep them longer");
  return [
    kept && el("p", {}, `Kept until ${day(kept.until)}${kept.by ? ` by ${kept.by}` : ""}: ${kept.reason}`),
    el("p", { className: "buttons" }, el("button", { type: "button", onclick: () => askToKeep(path, what, kept, after) }, icon("archive"), kept ? "Change until when" : "Keep them longer"), kept && end),
  ].filter(Boolean);
}

/// On the page of a search: what was removed, and what will be
function expiryNotices({ id, report, expiry }) {
  const out = [];
  const removed = (report?.results ?? []).reduce((sum, row) => sum + (row.events_removed ?? 0), 0);
  if (removed) {
    out.push(el("div", { className: "notice" },
      el("p", {}, el("strong", {}, `${plural(removed, "saved event")} expired and ${removed === 1 ? "was" : "were"} removed${report.events_removed_at ? ` by ${day(report.events_removed_at)}` : ""}. `),
        `${removed === 1 ? "It" : "They"} did match. The results, counts and coverage are from when the data was searched, and have not changed.`),
      el("p", {}, "To see such events, look in Kibana, or use Change and search again.")));
  }
  if (expiry) {
    out.push(el("div", { className: "notice" },
      el("p", {}, expiry.in_open_investigation ? "This search is in an open investigation, so its saved events are not removed."
        : [el("strong", {}, `Saved events are removed on ${day(expiry.removal)}. `), "Results, counts and coverage stay."]),
      ...(expiry.in_open_investigation && !expiry.kept ? [] : keptNodes(`searches/${id}`, "this search", expiry.kept, refresh))));
  }
  return out;
}

/// On the page of a closed investigation
const invExpiry = ({ id, status, expiry, searches }) => (expiry && status === "closed" && searches.length
  ? [el("div", { className: "notice" },
    el("p", {}, `Saved events of these searches are removed ${expiry.days} days after they were read, but not in the first ${expiry.days_after_closing} days after closing. The results and this report stay.`),
    ...keptNodes(`investigations/${id}`, "these searches", expiry.kept, refreshInvestigation))] : []);

// ---- Admin ----

/// The section on the admin page. It loads by itself, and again after a change.
async function drawExpiry(part, days = null) {
  const state = await api(`admin/expiry${days ? `?days=${days}` : ""}`);
  const { preview, last, kept } = state;
  const again = () => drawExpiry(part);
  const input = el("input", { type: "number", id: "expiry-days", min: 1, max: 3650, required: true, value: days ?? state.days ?? 365 });
  input.setAttribute("aria-describedby", "hint-expiry");
  const look = el("button", {}, icon("search-check"), "Show what this would remove");
  const off = el("button", { type: "button", onclick: () => act(off, async () => {
    await api("admin/expiry", { days: null });
    await again();
  }) }, "Never remove events");
  const problems = last?.problem_count > 0 && el("div", { className: "notice bad" },
    el("p", {}, el("strong", {}, `The events of ${plural(last.problem_count, "search", "searches")} could not be removed. `), `Last tried on ${utc(last.time)} UTC, and again every hour.`),
    ...last.problems.slice(0, 5).map((problem) => el("p", {}, problem)));
  part.replaceChildren(...[
    el("h2", {}, "Expiry of saved events"),
    el("p", { className: "sub" }, "Results files hold copies of the events that matched. After a limit, lauger can remove these copies. What was searched, which IOCs matched, how often and when all stay. Nothing in Elasticsearch changes."),
    problems,
    el("p", {}, el("strong", {}, state.days ? `Events are removed ${plural(state.days, "day")} after lauger read them` : "Events are never removed"),
      state.days ? `${Date.parse(state.starts) > Date.now() ? `, starting on ${utc(state.starts)} UTC` : ""}. ` : ". ",
      state.set_at && el("span", { className: "hint" }, `Set by ${state.set_by} on ${utc(state.set_at)} UTC`)),
    el("form", { onsubmit: (event) => {
      event.preventDefault();
      act(look, () => drawExpiry(part, Number(input.value)));
    } },
    el("div", { className: "field" }, el("div", { className: "label" }, el("label", { htmlFor: input.id }, "Remove events after this many days")), input,
      el("p", { className: "hint", id: "hint-expiry" }, "Counted from when lauger read them. Searches in open investigations, and those that someone chose to keep, are left alone.")),
    el("p", { className: "actions" }, look, state.days && off)),
    ...(days ? expiryPreview(preview, state, days, again) : []),
    ...(kept.length ? [el("h3", { className: "kept" }, "Kept longer"), table(["What", "Until", "Reason", "By", el("th", {}, el("span", { className: "unseen" }, "Actions"))], kept.map((one) => {
      const path = `${one.kind === "search" ? "searches" : "investigations"}/${one.id}`;
      const end = iconButton("trash-2", "Let its events expire as usual", () => act(end, async () => {
        await api(`${path}/keep`, { until: null });
        await again();
      }), { label: `Let the events of ${one.kind} ${one.id} expire as usual` });
      return [el("a", { href: `#/${one.kind}/${one.id}` }, `${upper(one.kind)} ${one.id}`), time(one.until), one.reason, one.by ?? "", el("td", {}, end)];
    }))] : []),
  ].filter(Boolean));
}

/// What a limit would remove, and the button to set it
function expiryPreview(preview, state, days, again) {
  const { searches, events, bytes, hidden_searches: hidden, kept_searches: kept, oldest } = preview;
  const problem = el("p", { className: "r-bad", role: "alert", hidden: true });
  const set = el("button", { type: "button", className: searches ? "danger" : "primary", onclick: async () => {
    set.disabled = true;
    try {
      await api("admin/expiry", { days, seen: searches });
      await again();
    } catch (error) {
      problem.textContent = `${upper(error.message)}.`;
      problem.hidden = false;
      set.disabled = false;
    }
  } }, icon("check"), `Remove events after ${plural(days, "day")}`);
  return [el("div", { className: `notice ${searches ? "warn" : ""}` },
    el("p", {}, el("strong", {}, searches ? `${plural(searches, "search is", "searches are")} past this limit on ${day(preview.first_removal)}. ` : `Nothing is past this limit on ${day(preview.first_removal)}. `),
      searches - hidden > 0 && `This would remove ${plural(events, "event")} (${size(bytes)})${hidden ? " of those whose data you can read" : ""}. `,
      hidden > 0 && `You have no access to the data of ${hidden === searches ? "these" : count(hidden)}, so lauger can't tell you whether they have events. Those would be removed too. `,
      kept > 0 && `${plural(kept, "other is", "others are")} kept, or in an open investigation.`),
    el("p", {}, "Removed events can't be brought back. ", Date.parse(preview.first_removal) - Date.now() > 3_600_000 && `Until ${day(preview.first_removal)} nothing is removed, so that analysts can keep what they need.`),
    oldest.length > 0 && el("details", {}, el("summary", {}, searches > oldest.length ? `The oldest ${oldest.length}` : "Which searches"),
      table(["Made (UTC)", "Analyst", "Data", num("Events", "th"), num("Size", "th")], oldest.map((one) => [
        time(one.created), one.owner ?? "", el("td", {}, el("a", { href: `#/search/${one.id}`, className: "mono", data: { tip: one.target.replaceAll(",", "\n") } }, targetName(one.target))),
        num(one.events === null ? "hidden" : count(one.events)), num(one.bytes === null ? "" : size(one.bytes))]))),
    problem, el("p", { className: "buttons" }, state.days === days ? el("span", { className: "hint" }, "This is the limit now.") : set))];
}
