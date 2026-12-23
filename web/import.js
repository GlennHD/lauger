// Import IOCs from a CSV, MISP or STIX file, or from the text of a report. The server reads the file, so that
// the page and the command line agree. Uses the helpers in app.js.
"use strict";

const MAX_FILE = 10 * 1024 * 1024;
const USES = { ioc: "IOC", type: "Type", comment: "Comment", ignore: "Leave out" };
let importing = 0; // only the newest request counts

async function importFile(file, columns) {
  const number = ++importing;
  if (file.size > MAX_FILE) throw new Error(`${file.name} is larger than ${size(MAX_FILE)}.`);
  let text;
  try {
    text = new TextDecoder("utf-8", { fatal: true }).decode(await file.arrayBuffer());
  } catch {
    throw new Error(`${file.name} is not UTF-8 text. CSV and JSON files are supported.`);
  }
  const reply = await api("import", { text, columns });
  if (number === importing && !$("new").hidden) showImport(file, reply);
}

/// Paste the text of a report, and lauger picks out what could be an IOC
function askForText() {
  showError(null);
  const input = el("textarea", { id: "report-text", rows: 12, required: true, spellcheck: false, placeholder: "Paste the text of a report, an email or a web page" });
  const problem = el("p", { className: "r-bad", role: "alert", hidden: true });
  const button = el("button", { className: "primary" }, icon("file-search"), "Find IOCs");
  openDialog("IOCs from text", el("form", { onsubmit: async (event) => {
    event.preventDefault();
    button.disabled = true;
    problem.hidden = true;
    const number = ++importing;
    try {
      const reply = await api("import", { text: input.value, report: true });
      if (number === importing) showImport({ name: "the text" }, reply);
    } catch (error) {
      problem.textContent = `${upper(error.message)}.`;
      problem.hidden = false;
      button.disabled = false;
    }
  } }, el("label", { className: "unseen", htmlFor: input.id }, "Text"), input, problem, el("p", { className: "buttons" }, button)));
  $("dialog").classList.add("wide");
  input.focus();
}
$("read-report").addEventListener("click", askForText);

/// What was understood and what was not, before anything goes into the table
function showImport(file, { format, iocs, problems, notes, columns }) {
  const boxes = iocs.map((found) => el("input", { type: "checkbox", checked: found.selected, ariaLabel: `Add ${found.ioc}` }));
  const all = el("input", { type: "checkbox", ariaLabel: "Select all" });
  const add = el("button", { type: "button", className: "primary" });
  const counted = () => {
    const chosen = boxes.filter((box) => box.checked).length;
    add.replaceChildren(icon("plus"), `Add ${plural(chosen, "IOC")} to the table`);
    add.disabled = !chosen;
    all.checked = chosen > 0 && chosen === boxes.length;
    all.indeterminate = chosen > 0 && chosen < boxes.length;
  };
  all.addEventListener("change", () => { boxes.forEach((box) => { box.checked = all.checked; }); counted(); });
  boxes.forEach((box) => box.addEventListener("change", counted));
  add.addEventListener("click", () => {
    addImported(file.name, iocs.filter((_, i) => boxes[i].checked), iocs.length, problems.length);
    $("dialog").close();
  });

  const off = iocs.filter((found) => !found.selected).length;
  const choices = columns.map((column) => {
    const select = el("select", { ariaLabel: `${column.name} is` }, Object.entries(USES).map(([value, label]) => el("option", { value }, label)));
    select.value = column.used_as;
    return select;
  });
  choices.forEach((select) => select.addEventListener("change", () =>
    importFile(file, choices.map((choice) => choice.value)).catch((error) => { $("dialog").close(); showError(error); })));

  const text = (value, className = "text") => el("td", { className }, value);
  openDialog(format === "text" ? "IOCs from text" : `Import ${file.name}`, ...[
    el("p", { role: "status" }, `${format === "text" ? "Found" : `Read as ${format}:`} ${plural(iocs.length, "IOC")}`,
      off ? `, ${count(off)} of them not selected` : "",
      problems.length ? `. ${plural(problems.length, "entry", "entries")} could not be imported.` : "."),
    ...notes.map((note) => el("p", { className: "sub" }, note)),
    columns.length > 1 && table(["Column", "First value", "Read as"],
      columns.map((column, i) => [text(column.name), text(column.example, "mono"), choices[i]])),
    problems.length > 0 && el("details", { open: true },
      el("summary", {}, `Not imported (${count(problems.length)})`),
      el("div", { className: "preview" }, table(["Where", "What", "Why"],
        problems.map(({ at, text: what, reason }) => [text(at), text(what, "mono"), text(reason)])))),
    iocs.length > 0 && el("div", { className: "preview" }, table([el("th", {}, all), "IOC", "Type", "Note", "Comment"],
      iocs.map((found, i) => [boxes[i], text(bare(found.ioc), "mono"), TYPES[found.ioc_type], text(found.mark, "mark text"), text(found.comment)]))),
    el("p", { className: "buttons" }, add),
  ].filter(Boolean));
  // A change of columns draws the dialog again while it is open
  $("dialog").classList.add("wide");
  counted();
}

/// Add rows as if they had been typed, so that each can still be changed
function addImported(name, chosen, found, problems) {
  const rows = chosen.map(({ ioc, ioc_type, comment, mark }) => iocRow({
    ioc: bare(ioc),
    type: { "domain+exact": "", "domain+subdomains": "" }[ioc_type] ?? (ioc_type === "cidr" ? "ip" : ioc_type),
    match: { "domain+exact": "exact", "domain+subdomains": "subdomains" }[ioc_type] ?? "",
    comment: [comment, mark].filter(Boolean).join("; "),
  }));
  iocRows().filter((row) => isBlank(rowRecord(row))).forEach((row) => row.remove());
  $("iocs").append(...rows);
  iocsChanged();
  rows.at(-1).scrollIntoView({ block: "nearest" });
  $("pasted").textContent = [
    `Added ${plural(rows.length, "row")} from ${name}.`,
    found > rows.length && `${plural(found - rows.length, "IOC")} ${found - rows.length === 1 ? "was" : "were"} left unselected.`,
    problems && `${plural(problems, "entry", "entries")} could not be imported.`,
  ].filter(Boolean).join(" ");
}

function startImport(files) {
  showError(null);
  if (files.length > 1) return showError(new Error("Import one file at a time."));
  if (files.length) importFile(files[0]).catch(showError);
}

$("import-iocs").addEventListener("click", () => $("import-file").click());
$("import-file").addEventListener("change", () => {
  startImport([...$("import-file").files]);
  $("import-file").value = ""; // so that the same file can be chosen again
});
$("dialog").addEventListener("close", () => {
  $("dialog").classList.remove("wide");
  importing += 1;
});

const hasFiles = (event) => event.dataTransfer?.types.includes("Files");
// A file dropped beside the table must not replace the page with the file
for (const type of ["dragover", "drop"]) {
  document.addEventListener(type, (event) => {
    if (!hasFiles(event)) return;
    event.preventDefault();
    const onTable = !$("dialog").open && $("ioc-section").contains(event.target);
    event.dataTransfer.dropEffect = onTable ? "copy" : "none";
    $("ioc-section").classList.toggle("dropping", onTable && type === "dragover");
    if (onTable && type === "drop") startImport([...event.dataTransfer.files]);
  });
}
document.addEventListener("dragleave", (event) => {
  if (!event.relatedTarget) $("ioc-section").classList.remove("dropping");
});
