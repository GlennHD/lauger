// Checklists that the team saves, to add their steps to an investigation. Uses the helpers in
// app.js and investigations.js, once both have loaded.
"use strict";

async function openChecklists() {
  const { checklists } = await api("checklists");
  const use = (one) => {
    const button = el("button", { type: "button", ariaLabel: `Add the steps of ${one.name}`, onclick: () => act(button, async () => {
      $("dialog").close();
      await api(`investigations/${inv.id}/checklist`, { checklist: one.id });
      await refreshInvestigation();
    }) }, icon("plus"), "Add");
    return button;
  };
  const row = (one) => [
    el("td", { data: { tip: one.steps.join("\n") } }, one.name, one.owner && el("span", { className: "why" }, person(one.owner))), num(count(one.steps.length)),
    el("td", { className: "tools" }, el("div", { className: "buttons" }, use(one),
      one.can_change && iconButton("pencil", "Change", () => editChecklist(one), { label: `Change ${one.name}` }),
      one.can_change && iconButton("trash-2", "Delete", () => deleteChecklist(one), { label: `Delete ${one.name}` }))),
  ];
  openDialog("Checklists",
    checklists.length ? el("div", { className: "preview" }, table(["Name", num("Steps", "th"), actionsHead()], checklists.map(row)))
      : el("p", { className: "sub" }, "Steps that you take every time, such as for phishing. Everyone can use them."),
    el("p", { className: "buttons" }, el("button", { type: "button", onclick: () => editChecklist() }, icon("list-plus"), "New checklist")));
}

/// A new one starts with the steps of this investigation.
function editChecklist(old) {
  let version = old?.version;
  const name = el("input", { type: "text", required: true, maxLength: 100, value: old?.name ?? "", autocomplete: "off" });
  const steps = el("textarea", { rows: 10, required: true, value: (old?.steps ?? [...inv.steps].sort((a, b) => a.id - b.id).map(({ text }) => text)).join("\n") });
  $("dialog").close();
  formDialog(old ? "Change checklist" : "New checklist", "Save", "check", [labelled("Name", name), labelled("Steps", steps, "One on each line")], async () => {
    await api(old ? `checklists/${old.id}` : "checklists", { name: name.value, steps: steps.value.split("\n"), ...(old && { version }) });
    setTimeout(() => openChecklists().catch(showError)); // once this dialog has closed
  }, (current) => {
    version = current.version;
    return [el("p", {}, el("strong", {}, "Someone else changed this in the meantime. "), "Nothing of yours is saved yet. Theirs:"),
      el("p", { className: "note-text" }, `${current.name}\n${current.steps.join("\n")}`)];
  });
}

function deleteChecklist(one) {
  $("dialog").close();
  formDialog(`Delete the checklist ${one.name}?`, user ? "Delete for everyone" : "Delete", "trash-2",
    [el("p", {}, "Steps that it added stay as they are. This can't be undone.")], async () => {
      await api(`checklists/${one.id}/delete`, {});
      setTimeout(() => openChecklists().catch(showError));
    });
}
