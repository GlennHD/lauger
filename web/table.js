// Tables that sort and filter by their headings. Uses the helpers in app.js.
//
// What is chosen is a "view": text for each filter, and `sort`, with "-" in front to begin
// with the largest. It is in the address, so it survives a reload and can be shared.
"use strict";

/// The parts of the address between slashes, without the view
const addressParts = () => location.hash.split("?")[0].split("/");
/// What the address says about these, and nothing else that somebody put there
const readView = (keys) => Object.fromEntries([...new URLSearchParams(location.hash.split("?")[1] ?? "")].filter(([key, value]) => value && keys.includes(key)));

/// Put the view in the address, without a new page for the back button.
function saveView(view) {
  const text = new URLSearchParams(Object.entries(view).filter(([, value]) => value)).toString();
  window.history.replaceState(null, "", location.hash.split("?")[0] + (text ? `?${text}` : ""));
}

/// Open something below a button, inside the window.
function placeBelow(node, button) {
  const at = button.getBoundingClientRect();
  node.style.top = `${Math.max(8, Math.min(at.bottom + 6, innerHeight - node.offsetHeight - 8))}px`;
  node.style.left = `${Math.max(8, Math.min(at.left, document.documentElement.clientWidth - node.offsetWidth - 8))}px`;
}

// ---- Kinds of filters ----
//
// Each has `keys`, its places in the view, a `label`, and
// - `draw(view, set)`: its controls. `set` changes the view.
// - `text(view)`: what is chosen, in words

/// Part of a text. `whole` waits for Enter, where each look costs something.
const textFilter = (key, label, { whole = false } = {}) => ({
  keys: [key], label,
  draw(view, set) {
    const input = el("input", { type: "search", value: view[key] ?? "", placeholder: "Contains", ariaLabel: label, autocomplete: "off", spellcheck: false });
    const change = () => { if (input.value.trim() !== (view[key] ?? "")) set({ [key]: input.value.trim() }); };
    let timer;
    if (whole) input.placeholder = "Then press Enter";
    else input.oninput = () => { clearTimeout(timer); timer = setTimeout(change, 250); };
    input.onchange = change;
    return [input];
  },
  text: (view) => view[key],
});

/// Any of a few choices, as [value, text]. One value can stand for several, with commas.
const choiceFilter = (key, label, options) => {
  const chosen = (view) => {
    const parts = (view[key] ?? "").split(",");
    return options.filter(([value]) => value.split(",").every((part) => parts.includes(part)));
  };
  return {
    keys: [key], label,
    draw(view, set) {
      const boxes = options.map((option) => [option, el("input", { type: "checkbox", checked: chosen(view).includes(option), onchange: () =>
        set({ [key]: boxes.filter(([, box]) => box.checked).map(([[value]]) => value).join(",") }) })]);
      return boxes.map(([[, text], box]) => el("label", { className: "check" }, box, text));
    },
    text: (view) => chosen(view).map(([, text]) => text).join(" or ") || view[key],
  };
};

const MANY_OPTIONS = 10;

/// One of a list that `load` gives, as [value, text]. It can be long. `draw` shows a text in another way.
const listFilter = (key, label, load, draw = (value, text) => text) => {
  let options = [];
  const known = async () => { options = await load(); };
  return {
    keys: [key], label,
    async draw(view, set) {
      await known();
      // A choice that is gone stays, or the list would not fit it
      if (view[key] && !options.some(([value]) => value === view[key])) options = [...options, [view[key], view[key]]];
      const group = `list-${key}`;
      const lines = [["", "Any"], ...options].map(([value, text]) => el("label", { className: "check" },
        el("input", { type: "radio", name: group, checked: (view[key] ?? "") === value, onchange: () => set({ [key]: value }) }), value ? draw(value, text) : text));
      if (!options.length) return [el("p", { className: "sub" }, "Nothing to choose from.")];
      const find = options.length > MANY_OPTIONS && el("input", { type: "search", placeholder: "Find", ariaLabel: `Find in ${label}`, autocomplete: "off", spellcheck: false,
        oninput: () => lines.forEach((line) => { line.hidden = !line.textContent.toLowerCase().includes(find.value.trim().toLowerCase()); }) });
      return [find, ...lines].filter(Boolean);
    },
    text: (view) => view[key] && (options.find(([value]) => value === view[key])?.[1] ?? view[key]),
    /// So that the name is known when only the address has a choice
    prepare: (view) => (view[key] && !options.length ? known() : null),
  };
};

/// From one day to another, both included. Without `first` there is only a last day.
const dayFilter = (first, last, label, { quick = false } = {}) => ({
  keys: [first, last].filter(Boolean), label,
  draw(view, set) {
    const field = (key, name) => key && el("label", { className: "day" }, name,
      el("input", { type: "date", value: view[key] ?? "", onchange: ({ target }) => set({ [key]: target.value }) }));
    const from = field(first, "From");
    const to = field(last, first ? "To" : "Until");
    const since = (days, text) => el("button", { type: "button", onclick: () => {
      const start = utcDay(Date.now() - (days - 1) * 86_400_000);
      from.lastChild.value = start;
      to.lastChild.value = "";
      set({ [first]: start, [last]: "" });
    } }, text);
    return [from, to, zoneName() !== "UTC" && el("p", { className: "sub" }, "Days are in UTC."), quick && el("div", { className: "buttons" }, since(1, "Today"), since(7, "7 days"), since(30, "30 days"))].filter(Boolean);
  },
  text(view) {
    const [from, to] = [view[first], view[last]];
    return from && to ? (from === to ? from : `${from} to ${to}`) : from ? `from ${from}` : to && `until ${to}`;
  },
});

// ---- The table ----

/// A table. `columns` are { name, label, cell }, where `cell(row)` makes what is in it, and
/// - `sort`: "up" or "down", which way it goes at first
/// - `filters`: from above
/// - `num`: numbers, so to the right
/// - `when(rows)`: whether to show it
///
/// `view` is changed here, and `changed(view)` loads the rows for it, and calls `draw`.
/// `select` is for tables where several rows can be chosen: { label(row), why(row), all(),
/// actions(ids, clear) }.
/// `why` says why this one can't be, `all` gets the ids of all that fit the view, and
/// `others(n)` says what those are that fit but can't be selected.
function smartTable({ label, columns, view, usual = "", changed, select = null, nothing }) {
  const chosen = new Set();
  let rows = [];
  let more = false;
  let whole = null; // what the view holds in total, once all that fit are selected
  let last = null; // for selecting up to here
  let drawnColumns = "";
  const head = el("tr");
  const body = el("tbody");
  const chips = el("div", { className: "filters view-filters", hidden: true });
  const popovers = el("div");
  const bar = el("div", { className: "select-bar", hidden: true });
  const status = el("p", { className: "unseen", role: "status" });
  const filters = columns.flatMap((column) => column.filters ?? []);
  const isSet = (filter) => filter.keys.some((key) => view[key]);
  const heads = new Map();

  const set = (change) => {
    const filtered = Object.keys(change).some((key) => key !== "sort");
    Object.assign(view, change);
    for (const [key, value] of Object.entries(view)) if (!value) delete view[key];
    saveView(view);
    // Nothing may stay selected that is no longer in sight
    if (filtered) clear();
    drawHeads();
    changed(view);
  };
  const clearFilters = () => set(Object.fromEntries(filters.flatMap(({ keys }) => keys).map((key) => [key, ""])));

  // Which way a column is sorted now
  const wayOf = (name) => { const now = view.sort || usual; return now === name ? "up" : now === `-${name}` ? "down" : null; };

  function makeHead(column) {
    const text = zoned(column.label);
    const { name, sort, num: isNumber } = column;
    const cell = el("th", { className: isNumber ? "num" : "" });
    cell.scope = "col";
    const sorter = sort ? el("button", { type: "button", className: "sort", onclick: () => {
      const way = wayOf(name);
      const next = way ? (way === "up" ? "down" : "up") : sort;
      const chosenSort = (next === "down" ? "-" : "") + name;
      set({ sort: chosenSort === usual ? "" : chosenSort });
    } }, text) : text;
    const tip = column.filters && `Filter by ${text.replace(/ \(.*\)$/, "").toLowerCase()}`;
    const funnel = column.filters && iconButton("funnel", tip, null, { className: "icon-only funnel" });
    if (funnel) {
      const pop = el("div", { className: "column-filter", role: "dialog", ariaLabel: tip });
      pop.setAttribute("popover", "");
      funnel.popoverTargetElement = pop;
      pop.addEventListener("toggle", async (event) => {
        if (event.newState !== "open") return;
        hideTip();
        const parts = [];
        for (const filter of column.filters) {
          try {
            parts.push(el("fieldset", {}, el("legend", {}, filter.label), await filter.draw(view, set)));
          } catch (error) {
            parts.push(el("p", { className: "r-bad" }, error.message));
          }
        }
        pop.replaceChildren(...parts);
        placeBelow(pop, funnel);
        // On a phone this would open the keyboard
        if (matchMedia("(hover: hover)").matches) pop.querySelector("input:checked, input")?.focus();
      });
      pop.addEventListener("keydown", (event) => {
        const typed = ["search", "date"].includes(event.target.type);
        if (event.key === "Enter" && typed) event.target.dispatchEvent(new Event("change"));
        // By itself, the browser would also empty the field
        else if (event.key === "Escape") event.preventDefault();
        else return;
        pop.hidePopover();
      });
      popovers.append(pop);
    }
    cell.append(el("span", { className: "heading" }, sorter, funnel || ""));
    return { cell, sorter, funnel, column };
  }

  function drawHeads() {
    for (const { cell, sorter, funnel, column } of heads.values()) {
      const way = wayOf(column.name);
      if (column.sort) {
        if (way) cell.setAttribute("aria-sort", way === "up" ? "ascending" : "descending"); else cell.removeAttribute("aria-sort");
        sorter.replaceChildren(zoned(column.label), ...(way ? [icon(way === "up" ? "arrow-up" : "arrow-down")] : []));
      }
      funnel?.classList.toggle("on", column.filters.some(isSet));
    }
    const active = filters.filter(isSet);
    chips.replaceChildren(...active.map((filter) => el("span", { className: "pill" }, el("span", {}, `${filter.label}: ${filter.text(view)}`),
      iconButton("x", "Remove this filter", () => set(Object.fromEntries(filter.keys.map((key) => [key, ""]))), { label: `Remove the filter ${filter.label}` }))),
    active.length > 1 && iconButton("funnel-x", "Remove all filters", clearFilters) || "");
    chips.hidden = !active.length;
  }

  // ---- Selecting ----

  const canSelect = (row) => !select.why(row);
  const boxes = () => [...body.querySelectorAll("input[name=select]")];
  const all = select && el("input", { type: "checkbox", ariaLabel: "Select all shown", data: { tip: "Select all shown" }, onchange: () => {
    for (const row of rows.filter(canSelect)) if (all.checked) chosen.add(row.id); else chosen.delete(row.id);
    whole = null;
    drawSelection();
  } });
  const clear = () => { chosen.clear(); whole = last = null; if (select) drawSelection(); };

  function boxOf(row) {
    const why = select.why(row);
    const box = el("input", { type: "checkbox", name: "select", value: row.id, disabled: Boolean(why), ariaLabel: `Select ${select.label(row)}` });
    box.onclick = (event) => {
      const [from, to] = [last, row.id].map((id) => rows.findIndex((one) => one.id === id));
      const range = event.shiftKey && from >= 0 ? rows.slice(Math.min(from, to), Math.max(from, to) + 1).filter(canSelect) : [row];
      for (const { id } of range) if (box.checked) chosen.add(id); else chosen.delete(id);
      last = row.id;
      whole = null;
      drawSelection();
    };
    return el("td", { className: "select", data: { tip: why } }, box);
  }

  function drawSelection() {
    for (const box of boxes()) {
      box.checked = chosen.has(box.value);
      box.closest("tr").classList.toggle("selected", box.checked);
    }
    const shown = rows.filter(canSelect);
    const here = shown.filter(({ id }) => chosen.has(id)).length;
    all.checked = shown.length > 0 && here === shown.length;
    all.indeterminate = here > 0 && !all.checked;
    all.disabled = !shown.length;
    bar.hidden = !chosen.size;
    if (!chosen.size) return;
    const others = whole && whole - chosen.size;
    const rest = el("button", { type: "button", className: "quiet", onclick: () => act(rest, async () => {
      const before = JSON.stringify(view);
      const { ids, count: fits } = await select.all();
      if (JSON.stringify(view) !== before) return;
      ids.forEach((id) => chosen.add(id));
      whole = fits;
      drawSelection();
    }) }, icon("list-checks"), "Select all that fit");
    bar.replaceChildren(...[
      el("strong", {}, `${count(chosen.size)} selected`),
      others > 0 && el("span", { className: "hint" }, select.others(others)),
      more && !whole && all.checked && rest,
      el("span", { className: "buttons" }, select.actions([...chosen], clear), iconButton("x", "Clear the selection", clear)),
    ].filter(Boolean));
    status.textContent = `${count(chosen.size)} selected`;
  }

  function draw(newRows, hasMore = false) {
    [rows, more] = [newRows, hasMore];
    const shown = columns.filter(({ when }) => !when || when(rows));
    const names = shown.map(({ name }) => name).join();
    if (names !== drawnColumns) {
      drawnColumns = names;
      for (const column of shown) if (!heads.has(column.name)) heads.set(column.name, makeHead(column));
      head.replaceChildren(...(all ? [el("th", { className: "select" }, all)] : []), ...shown.map(({ name }) => heads.get(name).cell));
    }
    drawHeads();
    const width = shown.length + (all ? 1 : 0);
    body.replaceChildren(...rows.map((row) => el("tr", {}, all && boxOf(row), shown.map(({ cell, num: isNumber }) => {
      const value = cell(row);
      return value instanceof Node && value.nodeName === "TD" ? value : el("td", { className: isNumber ? "num" : "" }, value);
    }))));
    if (!rows.length) body.append(el("tr", {}, el("td", { colSpan: width, className: "sub nothing" }, nothing)));
    if (select) drawSelection();
  }

  // The names in the address can need a look first
  const waiting = filters.map((filter) => filter.prepare?.(view)).filter(Boolean);
  if (waiting.length) Promise.all(waiting).then(drawHeads).catch(() => {});

  const scroll = el("div", { className: "scroll" }, el("table", { className: "smart", ariaLabel: label }, el("thead", {}, head), body));
  return { node: el("div", {}, chips, scroll, bar, popovers, status), draw, set, clear, say: (text) => { status.textContent = text; }, isFiltered: () => filters.some(isSet) };
}
