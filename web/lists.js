// Lists of IOCs that the team saves, to use in a new search. Uses the helpers in app.js and
// `addRows`, once both have loaded.
"use strict";

let usedList = null; // the one that the table was filled from, to save changes to it
const filledRows = () => iocRows().filter((row) => !isBlank(rowRecord(row)));

async function openLists() {
  const { lists } = await api("ioc-lists");
  const records = iocRecords().filter((row) => !isBlank(row));
  // With other rows in the table, saving them under its name would be a mistake
  if (!usedList?.rows.some((row) => row.isConnected)) usedList = null;
  const problem = el("p", { className: "r-bad", role: "alert", hidden: true });
  const run = async (button, work) => {
    button.disabled = true;
    problem.hidden = true;
    try {
      await work();
    } catch (error) {
      problem.textContent = `${upper(error.message)}.`;
      problem.hidden = false;
    }
    button.disabled = false;
  };
  const use = (list) => {
    const button = el("button", { type: "button", ariaLabel: `Add ${list.name}`, onclick: () => run(button, async () => {
      const { iocs, version } = await api(`ioc-lists/${list.id}`);
      $("dialog").close();
      addList(list.name, iocs);
      usedList = records.length ? null : { id: list.id, version, name: list.name, rows: filledRows() };
    }) }, icon("plus"), "Add");
    return button;
  };
  const row = (list) => [
    list.name, num(count(list.count)),
    el("td", {}, `${clock(list.changed).slice(0, 10)}`, ...(list.owner ? [" by ", person(list.owner)] : [])),
    el("td", { className: "tools" }, el("div", { className: "buttons" }, use(list),
      list.can_change && iconButton("trash-2", "Delete", () => askToDeleteList(list), { label: `Delete ${list.name}` }))),
  ];

  const name = el("input", { type: "text", maxLength: 100, value: usedList?.name ?? "", placeholder: "Name of the list", ariaLabel: "Name of the list", autocomplete: "off" });
  const save = el("button", { type: "submit" });
  const taken = () => lists.find((list) => list.name.toLowerCase() === name.value.trim().toLowerCase());
  const label = () => {
    const old = taken();
    save.replaceChildren(icon("list-plus"), old ? "Replace the list" : "Save as a list");
    save.disabled = !name.value.trim() || Boolean(old && !old.can_change);
    hint.textContent = !old ? "" : old.can_change ? `Its ${plural(old.count, "IOC")} will be replaced.` : "This name is taken.";
  };
  const hint = el("p", { className: "hint", ariaLive: "polite" });
  name.addEventListener("input", label);
  const form = el("form", { className: "tools-row", onsubmit: (event) => {
    event.preventDefault();
    const old = taken();
    run(save, async () => {
      const iocs = records;
      // If someone changed the list since it was put in the table, their change must not get lost
      const version = old && (usedList?.id === old.id ? usedList.version : old.version);
      const saved = await api(old ? `ioc-lists/${old.id}` : "ioc-lists", { name: name.value, iocs, ...(old && { version }) });
      usedList = { id: saved.id, version: saved.version, name: saved.name, rows: filledRows() };
      $("dialog").close();
      $("pasted").textContent = `Saved as the list ${saved.name}.`;
    });
  } }, name, save);
  label();
  openDialog("Lists of IOCs", problem,
    lists.length ? el("div", { className: "preview" }, table(["Name", num("IOCs", "th"), "Changed", actionsHead()], lists.map(row)))
      : el("p", { className: "sub" }, "Save IOCs that you search for often. Everyone can use the lists."),
    ...(records.length ? [el("h3", {}, `Save the ${plural(records.length, "IOC")} in the table`), form, hint] : lists.length ? [] : [el("p", { className: "hint" }, "Fill in the table first.")]));
}

function askToDeleteList(list) {
  const problem = el("p", { className: "r-bad", role: "alert", hidden: true });
  const remove = el("button", { type: "button", className: "danger", onclick: async () => {
    remove.disabled = true;
    try {
      await api(`ioc-lists/${list.id}/delete`, {});
      $("dialog").close();
      await openLists();
    } catch (error) {
      problem.textContent = `${upper(error.message)}.`;
      problem.hidden = false;
      remove.disabled = false;
    }
  } }, icon("trash-2"), user ? "Delete for everyone" : "Delete");
  $("dialog").close();
  openDialog(`Delete the list ${list.name}?`, el("p", {}, "Searches made with it stay as they are. This can't be undone."), problem, el("p", { className: "buttons" }, remove));
}

function addList(name, iocs) {
  const rows = iocs.map(({ ioc, type, fields, comment }) => ({
    ioc: bare(ioc), comment, fields: fields.join() === "*" ? null : fields,
    type: { "domain+exact": "", "domain+subdomains": "" }[type] ?? (type === "cidr" ? "ip" : type),
    match: { "domain+exact": "exact", "domain+subdomains": "subdomains" }[type] ?? "",
  }));
  addRows({ rows, summary: `Added ${plural(rows.length, "row")} from the list ${name}.` }, iocRows().at(-1));
}

$("ioc-lists").addEventListener("click", () => { showError(null); openLists().catch(showError); });
