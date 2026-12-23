// Reminders to search up to now again every few days. Nothing runs by itself: what is due is on
// the home page. Uses the helpers in app.js, once both have loaded.
"use strict";

const OFTEN = new Map([[1, "Every day"], [7, "Every week"], [14, "Every 2 weeks"], [30, "Every 30 days"]]);
const howOften = (days) => OFTEN.get(days) ?? `Every ${days} days`;

const setReminder = async (id, days) => (await api(`searches/${id}/reminder`, { days })).reminder;

/// Choose when to be reminded of the search on the page, or change that.
function openReminder() {
  const { id, reminder } = search;
  const choices = new Map([...OFTEN, ...(reminder ? [[reminder.days, howOften(reminder.days)]] : [])]);
  const often = el("select", { id: "remind-every" }, reminder && el("option", { value: "" }, "Never"),
    [...choices].map(([days, text]) => el("option", { value: days, selected: days === (reminder?.days ?? 7) }, text)));
  formDialog("Remind me to search again", "Save", "check", [
    el("div", { className: "field" }, el("div", { className: "label" }, el("label", { htmlFor: "remind-every" }, "Remind me")), often,
      el("p", { className: "hint" }, "Your home page then offers to search up to now. Nothing is searched by itself.")),
  ], async () => {
    const saved = await setReminder(id, Number(often.value) || null);
    if (search?.id !== id) return;
    search.reminder = saved;
    drawHead();
  });
}

/// For the head of a search. Days are whole days in UTC.
const reminderLine = ({ reminder }) => reminder && el("p", { className: "hint" },
  `${howOften(reminder.days)}: next ${Date.parse(reminder.due) <= Date.now() ? "now" : `on ${utcDay(reminder.due)}`}. `,
  el("button", { type: "button", className: "link", onclick: openReminder }, "Change reminder"));

/// What to repeat now, for the home page
function dueList(due) {
  return el("section", { className: "due" }, el("div", { className: "head" }, el("h2", {}, "Time to search again")),
    el("ul", { className: "rows" }, due.map((one) => {
      const label = searchLabel(one);
      const again = el("button", { type: "button", ariaLabel: `Search up to now: ${label}`, onclick: () => act(again, async () => {
        location.hash = `#/search/${(await api(`searches/${one.id}/again`, {})).id}`;
      }) }, icon("search-check"), "Search up to now");
      const skip = el("button", { type: "button", ariaLabel: `Skip this time: ${label}`, onclick: () => act(skip, async () => {
        await setReminder(one.id, one.reminder.days);
        await loadHome();
      }) }, "Skip this time");
      return el("li", { className: "line" },
        el("div", {}, el("p", {}, el("a", { href: `#/search/${one.id}`, className: one.name ? "" : "untitled" }, searchName(one))),
          el("p", { className: "hint" }, joined([howOften(one.reminder.days), `searched up to ${clock(one.to).slice(0, 16)} ${zoneName()}`]))),
        el("div", { className: "buttons" }, again, skip));
    })));
}
