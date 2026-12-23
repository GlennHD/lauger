// Quick find: Ctrl+K opens a box that finds searches, investigations, people, templates, pages and
// what is known about an IOC. Uses the helpers in app.js, once both have loaded.
"use strict";

const onMac = /Mac|iPhone|iPad/.test(navigator.platform);
const QUICK_KEYS = onMac ? "⌘K" : "Ctrl+K";

/// A line in the list. `go` is an address on this page, or what to do.
const quickLine = (picture, text, hint, go) => ({ picture, text, hint, go });

function quickPages() {
  return [quickLine("house", "Home", "", "#/"), quickLine("plus", "New search", "", "#/new"), quickLine("history", "Searches", "", "#/searches"),
    quickLine("bookmark", "Templates", "", "#/templates"), quickLine("folder-open", "Investigations", "", "#/investigations"),
    quickLine("chart-column", "Metrics", "", "#/metrics"), admin && quickLine("shield", "Admin", "", "#/admin"),
    quickLine("settings-2", "Preferences", "", () => openPreferences().catch(showError)), quickLine("info", "About lauger", "", "#/about")].filter(Boolean);
}

/// If the text is an IOC: who searched for it, and a way to search for it now
async function quickIoc(text) {
  const { iocs } = await api("iocs", { iocs: [{ ioc: text }] });
  if (iocs.length !== 1) return [];
  const [ioc] = iocs;
  const problem = await findPast([ioc]);
  if (problem) throw new Error(problem);
  const known = past.get(pastKey(ioc))?.found;
  const times = known && known.searches + known.related_searches;
  return [
    known && quickLine("history", bare(ioc.ioc), `Searched ${times === 1 ? "once" : `${count(times)} times`}`, historyLink(ioc)),
    quickLine("search", `Search for ${bare(ioc.ioc)}`, "", () => { $("look-up-iocs").value = text; searchThese().catch(showError); }),
  ].filter(Boolean);
}

/// Everything that fits the text, and the names of lists that couldn't be read
async function quickFind(text) {
  const has = (name) => name.toLowerCase().includes(text.toLowerCase());
  const from = {
    IOCs: quickIoc(text),
    searches: api(`searches?${new URLSearchParams({ find: text, limit: 6 })}`).then(({ searches }) => searches.map((one) =>
      quickLine("history", searchName(one), joined([one.owner && shortNames([one.owner])(one.owner), ago(one.created)].filter(Boolean)), `#/search/${one.id}`))),
    investigations: api(`investigations?${new URLSearchParams({ text, status: "all", limit: 4 })}`).then(({ investigations }) => investigations.map((one) =>
      quickLine("folder-open", one.title, one.status === "closed" ? "Closed investigation" : "Investigation", `#/investigation/${one.id}`))),
    people: api("people").then((reply) => {
      learnPeople(reply);
      return reply.people.filter(({ names, role }) => [...names, role ?? ""].some(has)).slice(0, 4).map((one) => quickLine("circle-user-round", one.name, one.role ?? "Person", () => openPerson(one)));
    }),
    templates: api("templates").then(({ templates: all }) => all.filter(({ name }) => has(name)).slice(0, 4).map((one) =>
      quickLine("bookmark", one.name, "Template", `#/template/${one.id}`))),
  };
  const replies = await Promise.allSettled(Object.values(from));
  return {
    lines: [...replies.flatMap(({ value }) => value ?? []), ...quickPages().filter((line) => has(line.text))],
    failed: Object.keys(from).filter((_, i) => replies[i].status === "rejected"),
  };
}

function openQuickFind() {
  if ($("nav").hidden || $("dialog").open) return;
  past.clear(); // someone may have searched since
  let lines = [];
  let chosen = 0;
  let number = 0; // only the newest text counts
  let timer;
  const list = el("ul", { id: "quick-list", className: "quick", role: "listbox", ariaLabel: "Found" });
  const note = el("p", { className: "hint", role: "status" });
  const box = el("input", { type: "search", placeholder: "Find a search, IOC, investigation, person, template or page", ariaLabel: "Quick find", role: "combobox", autocomplete: "off", spellcheck: false });
  box.setAttribute("aria-controls", "quick-list");
  box.setAttribute("aria-expanded", "true");

  const choose = (i) => {
    chosen = i;
    [...list.children].forEach((row, at) => { row.ariaSelected = String(at === i); });
    if (lines.length) box.setAttribute("aria-activedescendant", `quick-${i}`); else box.removeAttribute("aria-activedescendant");
    list.children[i]?.scrollIntoView({ block: "nearest" });
  };
  const go = (line) => {
    if (!line) return;
    $("dialog").close();
    if (typeof line.go === "string") location.hash = line.go; else line.go();
  };
  const show = (found, said = "") => {
    lines = found;
    list.replaceChildren(...lines.map((line, i) => el("li", { id: `quick-${i}`, role: "option", onclick: () => go(line), onpointermove: () => { if (chosen !== i) choose(i); } },
      icon(line.picture), el("span", {}, line.text), line.hint && el("span", { className: "hint" }, line.hint))));
    list.hidden = !lines.length;
    note.textContent = said;
    choose(0);
  };
  const look = async () => {
    const mine = ++number;
    const text = box.value.trim();
    if (!text) return show(quickPages());
    const { lines: found, failed } = await quickFind(text);
    if (mine !== number) return;
    show(found, failed.length ? `Could not look in: ${failed.join(", ")}.` : found.length ? "" : "Nothing found.");
  };
  box.addEventListener("input", () => {
    clearTimeout(timer);
    number += 1; // a reply on its way is out of date
    show([]); // so that Enter can't open what an earlier text found
    timer = setTimeout(look, 200);
  });
  box.addEventListener("keydown", (event) => {
    const step = { ArrowDown: 1, ArrowUp: -1 }[event.key];
    if (step && lines.length) choose((chosen + step + lines.length) % lines.length);
    else if (event.key === "Enter") go(lines[chosen]);
    else if (event.key === "Escape") $("dialog").close(); // or the first press only empties the box
    else return;
    event.preventDefault();
  });
  openDialog("Find", box, el("div", { className: "quick-found" }, list, note));
  box.focus();
  show(quickPages());
}

document.addEventListener("keydown", (event) => {
  if (event.key.toLowerCase() !== "k" || event.shiftKey || event.altKey || !(onMac ? event.metaKey : event.ctrlKey)) return;
  event.preventDefault();
  openQuickFind();
});
$("quick-keys").textContent = QUICK_KEYS;
$("open-find").addEventListener("click", openQuickFind);
