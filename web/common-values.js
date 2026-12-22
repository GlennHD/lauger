// Values that are in nearly every log, such as 8.8.8.8: the warning for an IOC that would
// find one, and the list that admins keep. Uses the helpers in app.js and admin.js.
"use strict";

const commonText = ({ value, what }) =>
  `Very common: ${what} (${value}). It can match a huge number of events. It is still searched, unless you remove it.`;

function drawCommonValues() {
  const list = adminState.common_values;
  const problem = el("p", { className: "r-bad", role: "alert", hidden: true });
  const value = el("input", { type: "text", id: "common-value", autocomplete: "off", spellcheck: false, required: true, placeholder: "*.corp.example" });
  const what = el("input", { type: "text", id: "common-what", autocomplete: "off", required: true, maxLength: 300, placeholder: "Our own domain" });
  const save = el("button", { className: "primary" }, icon("check"), "Save");
  const field = (input, label) => el("div", { className: "field" }, el("div", { className: "label" }, el("label", { htmlFor: input.id }, label)), input);
  const rows = list.map((entry) => {
    const change = iconButton("pencil", "Change", () => {
      value.value = entry.value;
      what.value = entry.what;
      what.focus();
    }, { label: `Change ${entry.value}` });
    const remove = iconButton("trash-2", "Remove from the list", () => act(remove, async () => {
      await api("admin/common-values/remove", { value: entry.value });
      await refreshAdmin();
    }), { label: `Remove ${entry.value} from the list` });
    return [mono(entry.value), entry.what, entry.time ? `${entry.by} on ${day(entry.time)}` : "Came with lauger", el("td", { className: "tools" }, change, remove)];
  });
  const top = adminParts.common.querySelector(".preview")?.scrollTop ?? 0;
  adminParts.common.replaceChildren(
    el("h2", {}, "Very common values"),
    el("p", { className: "sub" }, "Analysts get a warning before they search for an IOC that would find one of these. It is still searched and reported like any other. Add your own domain and public addresses."),
    el("form", { className: "audit-filters", onsubmit: async (event) => {
      event.preventDefault();
      save.disabled = true;
      problem.hidden = true;
      try {
        await api("admin/common-values", { value: value.value, what: what.value });
        await refreshAdmin();
      } catch (error) {
        problem.textContent = `${error.message[0].toUpperCase()}${error.message.slice(1)}.`;
        problem.hidden = false;
      }
      save.disabled = false;
    } }, field(value, "IP, range, domain or hash"), field(what, "What it is"), save),
    el("p", { className: "hint" }, "corp.example is only that name. *.corp.example is every name below it too."),
    problem,
    ...(rows.length ? [el("div", { className: "preview" }, table(["Value", "What it is", "Added by", actionsHead()], rows))]
      : [empty("The list is empty, so nobody gets a warning.")]));
  const box = adminParts.common.querySelector(".preview");
  if (box) box.scrollTop = top;
}
