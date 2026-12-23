// The list of searches, and deleting them. Uses the helpers in app.js and table.js.
"use strict";

// ---- The list ----

const STATES = [["planning,waiting,searching", "Running"], ["ready", "Ready"], ["complete", "Complete"], ["left_out", "Complete, without some tiers"],
  ["partial", "Partial"], ["stopped", "Stopped"], ["failed", "Failed"]];
const RESULTS = [["match", "Match"], ["no-match", "No match"], ["incomplete", "No match, not all searched"], ["none", "Nothing searched"], ["hidden", "Hidden from you"]];

/// The number of IOCs that matched. Never a plain 0 unless everything was searched.
function matchedCell({ matches, coverage, left_out }) {
  if (coverage === null) return num("");
  if (matches === null) return num("hidden");
  const more = coverage !== "complete";
  return el("td", {
    className: matches ? "num r-match" : more && !left_out ? "num r-partial" : "num",
    data: more ? { tip: left_out ? `${upper(without(left_out))} not searched` : "Not everything was searched" } : {},
  }, count(matches) + (more ? "+" : ""));
}

/// A square for each tier, filled if data in it was searched
function tiersCell({ tiers = [] }) {
  const text = tiers.length ? `Searched in ${without(TIERS.filter((tier) => tiers.includes(tier)))}` : "Nothing searched yet";
  return el("td", { data: { tip: text } }, el("span", { className: "tier-marks", role: "img", ariaLabel: text },
    TIERS.map((tier) => el("i", { className: `${tier}${tiers.includes(tier) ? "" : " out"}` }))));
}

const analystOptions = async () => {
  const { analysts } = await api("searches/analysts");
  const short = shortNames(analysts.map(({ id }) => id));
  const others = analysts.filter(({ you }) => !you).map(({ id }) => [id, short(id)]).sort(([, a], [, b]) => a.localeCompare(b, "en", { numeric: true }));
  return [...(user ? [["me", "You"]] : []), ...others];
};

const SEARCH_COLUMNS = [
  { name: "name", label: "Name", sort: "up", filters: [textFilter("name", "Name"), textFilter("data", "Data")], cell: searchCell },
  { name: "created", label: "Made (UTC)", sort: "down", filters: [dayFilter("made_from", "made_to", "Made", { quick: true })], cell: ({ created }) => minute(created) },
  // On a server with sign-in, searches have owners
  { name: "analyst", label: "Analyst", sort: "up", when: (rows) => Boolean(user) || rows.some(({ owner }) => owner), filters: [listFilter("analyst", "Analyst", analystOptions)],
    cell: ({ yours, owner }) => (yours && owner ? "You" : owner ?? "") },
  { name: "from", label: "Range (UTC)", sort: "up", filters: [dayFilter("data_from", "data_to", "Covers data")], cell: ({ from, to }) => el("td", { className: "time" }, `${day(from)} to ${day(to)}`) },
  { name: "filters", label: "Filters", when: (rows) => rows.some(({ filters }) => filters.length), cell: ({ filters }) => filters.map(filterText).join("; ") },
  { name: "iocs", label: "IOCs", num: true, sort: "down", cell: ({ ioc_count }) => count(ioc_count) },
  { name: "matched", label: "Matched", num: true, sort: "down", filters: [choiceFilter("result", "Result", RESULTS)], cell: matchedCell },
  { name: "tiers", label: "Tiers", filters: [choiceFilter("tier", "Searched in", TIERS.map((tier) => [tier, upper(tier)]))], cell: tiersCell },
  { name: "state", label: "State", sort: "up", filters: [choiceFilter("state", "State", STATES)], cell: (one) => el("td", { className: stateClass(one) }, stateText(one)) },
];

async function drawSearches() {
  const visited = visit;
  const view = readView(["find", "sort", ...SEARCH_COLUMNS.flatMap(({ filters = [] }) => filters.flatMap(({ keys }) => keys))]);
  let asked = 0;
  // Null if something else was asked for since, or the analyst has moved on
  const load = async (before) => {
    const mine = ++asked;
    const page = await api(`searches?${new URLSearchParams({ ...view, ...(before && { before }) })}`);
    return mine === asked && visited === visit ? page : null;
  };
  let searches = [];
  let next = null;
  const draw = () => {
    list.draw(searches, Boolean(next));
    more.hidden = !next;
    onlyMine.checked = view.analyst === "me";
  };
  const more = iconButton("chevrons-down", "Load more searches", () => act(more, async () => {
    const page = await load(next);
    if (!page) return;
    searches = [...searches, ...page.searches];
    next = page.next;
    draw();
  }));
  const start = async () => {
    const page = await load();
    if (page) ({ searches, next } = page);
    if (page) draw();
    return page;
  };
  const change = () => start().then(() => showError(null)).catch(showError);

  const find = el("input", { type: "search", value: view.find ?? "", placeholder: "Find by name, IOC, data or analyst", ariaLabel: "Find a search by name, IOC, data, analyst or state" });
  let findTimer;
  find.oninput = () => {
    clearTimeout(findTimer);
    findTimer = setTimeout(() => { if (visited === visit) list.set({ find: find.value.trim() }); }, 250);
  };
  const onlyMine = el("input", { type: "checkbox", onchange: () => list.set({ analyst: onlyMine.checked ? "me" : "" }) });
  const list = smartTable({
    label: "Searches", view, usual: "-created", changed: change, nothing: "No searches fit this view.",
    columns: [...SEARCH_COLUMNS, { name: "tools", label: el("span", { className: "unseen" }, "Actions"), cell: (search) => el("td", { className: "tools" },
      canDelete(search) && iconButton("trash-2", "Delete", () => askToDelete(search, start), { label: `Delete the search of ${utc(search.created)}` })) }],
    select: {
      label: (search) => `${searchLabel(search)}, of ${utc(search.created)}`,
      why: ({ yours, state }) => (yours === false ? "Only its owner can delete it" : ACTIVE.includes(state) ? "Stop it first" : ""),
      all: () => api(`searches/ids?${new URLSearchParams(view)}`),
      others: (n) => `${count(n)} more ${n === 1 ? "is" : "are"} running or someone else's`,
      actions: (ids, clear) => el("button", { type: "button", className: "danger", onclick: () => askToDeleteSeveral(ids, async (gone) => {
        clear();
        await start();
        list.say(`${plural(gone, "search", "searches")} deleted`);
      }) }, icon("trash-2"), "Delete"),
    },
  });

  // Until then, the list of an earlier visit is shown. Only its links still work: a filter set there would be lost.
  for (const old of $("searches").querySelectorAll("button, input")) old.inert = true;
  const page = await start();
  if (!page) return;
  const none = !searches.length && !Object.keys(view).some((key) => key !== "sort");
  const { active, waiting } = page.yours;
  const cut = await interruptedNotice(drawSearches);
  if (visited !== visit) return;
  $("searches").replaceChildren(el("div", { className: "head" }, el("h1", {}, "Searches"),
    !none && el("div", { className: "buttons" }, el("a", { href: "#/new", className: "button primary" }, icon("search"), "New search"))), ...(none
    ? [empty("No searches yet."), el("p", {}, el("a", { href: "#/new", className: "button primary" }, icon("search"), "New search"))]
    : [waiting > 0 && el("p", { className: "notice" }, `${count(waiting)} of your ${plural(active, "active search", "active searches")} ${waiting === 1 ? "waits" : "wait"} for a turn.`),
      cut,
      el("div", { className: "tools-row" }, find, user && el("label", { className: "check" }, onlyMine, "Only mine")),
      list.node, el("p", {}, more)].filter(Boolean)));
}

// ---- Deleting ----

const ACTIVE = ["planning", "waiting", "searching"];
const canDelete = ({ yours, state }) => yours !== false && !ACTIVE.includes(state);

/// The list stays on its page until it is loaded again, and would show a deleted search or an old name.
const forgetList = () => $("searches").replaceChildren();

const investigationLinks = (investigations) => investigations.flatMap(({ id, title }, i) =>
  [i > 0 && ", ", el("a", { className: "in-text", href: `#/investigation/${id}`, onclick: () => $("dialog").close() }, title)]);

/// Say what is lost, and delete it. `done` runs afterwards.
function askToDelete(search, done) {
  const problem = el("div", { role: "alert" });
  const remove = el("button", { type: "button", className: "danger", onclick: async () => {
    remove.disabled = true;
    try {
      await api(`searches/${search.id}/delete`, {});
      $("dialog").close();
      Promise.resolve(done()).catch(showError);
    } catch (error) {
      problem.replaceChildren(el("div", { className: "notice bad" }, el("p", {}, `${upper(error.message)}.`),
        error.investigations && el("p", {}, investigationLinks(error.investigations))));
      remove.disabled = false;
    }
  } }, icon("trash-2"), "Delete search");
  openDialog("Delete this search?",
    el("p", {}, el("strong", {}, searchLabel(search)), `, ${plural(search.ioc_count, "IOC")}, ${day(search.from)} to ${day(search.to)}`),
    el("p", {}, `${search.state === "ready" ? "It has no results yet." : `Its results are deleted${user ? " for everyone" : ""}, and no longer count in the history of its IOCs or in the metrics.`} This can't be undone.`),
    problem, el("p", { className: "buttons" }, remove, el("button", { type: "button", onclick: () => $("dialog").close() }, "Cancel")));
}

const DELETE_AT_ONCE = 25;
const STAYS = {
  investigation: ["is in an investigation", "are in investigations"], kept: ["is kept for longer", "are kept for longer"],
  running: ["is running", "are running"], continued: ["is being repeated by a running search", "are being repeated by running searches"],
  not_yours: ["is someone else's", "are someone else's"], gone: ["is gone already", "are gone already"],
};

/// Which searches stay, and why
function stayingList(staying) {
  return el("ul", { className: "staying" }, staying.map(({ why, count: n, searches }) => el("li", {},
    el("strong", {}, `${count(n)} ${STAYS[why]?.[n === 1 ? 0 : 1] ?? why}`),
    why !== "gone" && el("span", { className: "sub" }, ": ", searches.flatMap((one, i) => [i > 0 && "; ",
      el("a", { className: "in-text", href: `#/search/${one.id}`, onclick: () => $("dialog").close() }, searchLabel(one)),
      ...(one.investigations ? [" (", ...investigationLinks(one.investigations), ")"] : [])]),
    n > searches.length && ` and ${count(n - searches.length)} more`))));
}

/// Say how many go and which stay, and delete them. `done(gone)` runs afterwards.
async function askToDeleteSeveral(ids, done) {
  const close = () => $("dialog").close();
  let checked;
  try {
    checked = await api("searches/delete/check", { ids });
  } catch (error) {
    return showError(error);
  }
  const { can_delete: can, staying } = checked;
  const stays = staying.reduce((sum, one) => sum + one.count, 0);
  if (!can.length) {
    openDialog(ids.length === 1 ? "This search can't be deleted" : "None of these can be deleted", stayingList(staying), el("p", { className: "buttons" }, el("button", { type: "button", onclick: close }, "Close")));
    return;
  }
  const content = el("div");
  let going = false; // while it deletes
  const work = async () => {
    going = true;
    let gone = 0;
    const kept = new Map(); // what changed since it was checked
    const bar = el("progress", { max: can.length, value: 0, ariaLabel: "Deleted" });
    const text = el("p", { role: "status" });
    content.replaceChildren(text, bar, el("p", { className: "buttons" }, el("button", { type: "button", onclick: () => { going = false; } }, icon("square"), "Stop")));
    let problem = null;
    for (let at = 0; at < can.length && going && $("dialog").open; at += DELETE_AT_ONCE) {
      text.textContent = `Deleted ${count(gone)} of ${count(can.length)}`;
      try {
        const reply = await api("searches/delete", { ids: can.slice(at, at + DELETE_AT_ONCE) });
        gone += reply.deleted.length;
        for (const one of reply.staying) {
          const before = kept.get(one.why);
          kept.set(one.why, before ? { ...before, count: before.count + one.count } : one);
        }
      } catch (error) {
        gone += error.deleted?.length ?? 0;
        problem = error;
        break;
      }
      bar.value = at + DELETE_AT_ONCE;
    }
    going = false;
    Promise.resolve(done(gone)).catch(showError);
    if (!$("dialog").open || (!problem && !kept.size)) return close();
    content.replaceChildren(el("p", {}, `Deleted ${count(gone)} of ${count(can.length)}.`), ...(kept.size ? [stayingList([...kept.values()])] : []),
      ...(problem ? [el("div", { className: "notice bad", role: "alert" }, el("p", {}, `${upper(problem.message)}.`))] : []),
      el("p", { className: "buttons" }, el("button", { type: "button", onclick: close }, "Close")));
  };
  content.append(
    el("p", {}, `${can.length === 1 ? "Its" : "Their"} results are deleted${user ? " for everyone" : ""}, and no longer count in the history of IOCs or in the metrics. This can't be undone.`),
    ...(stays ? [el("h3", {}, `${count(stays)} ${stays === 1 ? "stays" : "stay"}`), stayingList(staying)] : []),
    el("p", { className: "buttons" },
      el("button", { type: "button", className: "danger", onclick: work }, icon("trash-2"), `Delete ${plural(can.length, "search", "searches")}`),
      el("button", { type: "button", onclick: close }, "Cancel")));
  openDialog(`Delete ${plural(can.length, "search", "searches")}?`, content);
}
