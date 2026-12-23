// What happened in an incident, in order. Analysts write it, by hand or from an event of a
// search. Uses the helpers in app.js, once both have loaded.
"use strict";

const ENTRY_LENGTH = 300;

/// A dialog for one entry. `save` gets its time and text.
function entryDialog(title, old, more, save, compare) {
  const shown = clock(old.time).replace(" ", "T");
  const time = el("input", { type: "datetime-local", step: 1, required: true, value: shown });
  const text = el("input", { type: "text", maxLength: ENTRY_LENGTH, autocomplete: "off", value: old.text, placeholder: "Such as: ann opened the attachment" });
  const at = labelled("Time", time, zoneName());
  formDialog(title, "Save", "check", [...more, at, labelled("What happened", text), el("p", { className: "hint" }, old.id ? "Empty the text to remove the entry." : "Others can read this, like a note.")], () => {
    // Without the milliseconds, it would move when only the text was changed
    const when = time.value === shown ? old.time : fromInput(time.value);
    return save({ time: new Date(when).toISOString(), text: text.value });
  }, compare);
  text.focus();
}

function newEntry() {
  entryDialog("Add to the timeline", { time: new Date(Math.floor(Date.now() / 60_000) * 60_000).toISOString(), text: "" }, [], async (entry) => {
    await api(`investigations/${inv.id}/timeline`, entry);
    await refreshInvestigation();
  });
}

function editEntry(entry) {
  let { version } = entry;
  entryDialog("Change entry", entry, [], async (now) => {
    await api(`investigations/${inv.id}/timeline/${entry.id}`, { version, ...now });
    await refreshInvestigation();
  }, (current) => {
    version = current.version;
    return [el("p", {}, el("strong", {}, "Someone else changed this entry in the meantime. "), "Nothing of yours is saved yet. Theirs:"),
      el("p", { className: "note-text" }, `${clock(current.time)} ${zoneName()}: ${current.text}`)];
  });
}

function drawEntries() {
  if (!inv.timeline) {
    const how = inv.can_change_people ? "Add yourself to see it." : "Ask one of them or an admin to add you.";
    return invParts.timeline.replaceChildren(el("h2", {}, "What happened"), empty(`Only the people on this investigation can see its timeline. ${how}`));
  }
  const open = inv.status === "open";
  const add = open && el("button", { type: "button", onclick: newEntry }, icon("plus"), "Add to the timeline");
  invParts.timeline.replaceChildren(...(open || inv.timeline.length ? [
    el("div", { className: "head" }, el("h2", {}, "What happened"), add),
    inv.timeline.length ? table([zoned("Time (UTC)"), "What happened", "Written by", ...(open ? [actionsHead()] : [])], inv.timeline.map((entry) => [
      time(entry.time), el("td", { className: "entry" }, entry.text), person(entry.author),
      ...(open ? [el("td", { className: "tools" }, iconButton("pencil", "Change entry", () => editEntry(entry), { label: `Change entry: ${entry.text}` }))] : [])]))
      : empty("Nothing yet. An event of a search can be added with its time."),
  ] : []));
}

// ---- From an event ----

// The open investigations with the search on the page
let openWith = { search: null, investigations: [] };

/// Next to an event, if its search is in an investigation. The text begins with what stands out.
function entryButton(ioc, found) {
  const stamp = found.get("@timestamp")?.[0];
  const { investigations } = openWith;
  if (openWith.search !== search.id || !investigations.length || Number.isNaN(Date.parse(stamp))) return null;
  return iconButton("clock", "Add to the timeline of the investigation", () => {
    const first = (...fields) => fields.map((field) => found.get(field)?.[0]).find(Boolean);
    const text = [first("host.name", "host.hostname", "source.ip"), first("user.name"), first("event.action"), defanged({ ioc: bare(ioc), ioc_type: "domain" })].filter(Boolean).join(", ");
    const where = el("select", {}, investigations.map(({ id, title }) => el("option", { value: id }, title)));
    entryDialog("Add to the timeline", { time: new Date(stamp).toISOString(), text: text.slice(0, ENTRY_LENGTH) }, [labelled("Investigation", where)],
      (entry) => api(`investigations/${where.value}/timeline`, entry));
  });
}
