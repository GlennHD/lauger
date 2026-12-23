// The home page: look up IOCs and search for them, the latest searches, what was found
// lately and open investigations. Uses the helpers in app.js, once both have loaded.
"use strict";

// ---- Looking up IOCs ----

let lookUp = null; // what was made of the text: { text, rows, summary }
let lookUpNumber = 0; // only the newest request counts
let lookUpTimer;

/// Say what is known about the IOCs in the box: only those that someone searched for get a line.
async function drawLookUp() {
  const number = ++lookUpNumber;
  const text = $("look-up-iocs").value;
  const cells = readCells(text);
  $("look-up-search").lastElementChild.textContent = cells.length ? "Search for these" : "New search";
  const show = (summary, lines = [], warn = false) => {
    $("look-up-count").textContent = summary;
    $("look-up-count").className = warn ? "r-partial" : "sub";
    $("look-up-past").replaceChildren(...lines);
    $("look-up-past").hidden = !lines.length;
  };
  if (!cells.length) return show("");
  const pasted = await readPasted(cells);
  if (number !== lookUpNumber) return;
  lookUp = pasted && { text, ...pasted };
  if (!pasted) return show("No IOCs found.", [], true);
  const { iocs, lines, rejected } = await api("iocs", { iocs: pasted.rows });
  const problem = await findPast(lines);
  if (number !== lookUpNumber) return;
  const known = iocs.map((one) => past.get(pastKey(one))?.found).filter(Boolean);
  known.sort((a, b) => Boolean(b.latest_match) - Boolean(a.latest_match));
  const common = lines.filter((line) => line.common).length;
  show([
    iocs.length && plural(iocs.length, "IOC"),
    // Without an answer, nobody knows
    problem || (iocs.length && (known.length ? `${known.length === iocs.length ? "all" : count(known.length)} searched before` : "not searched before")),
    common && `${count(common)} very common`, rejected.length && plural(rejected.length, "problem"),
  ].filter(Boolean).join(", "), known.map((one) => el("li", {},
    el("p", { className: "mono strong" }, bare(one.ioc)), el("p", { className: "past" }, pastNote(one)))), Boolean(problem) || !iocs.length);
}

/// Take the IOCs along to the search form. Without any, only open it.
async function searchThese() {
  const text = $("look-up-iocs").value;
  const cells = readCells(text);
  if (cells.length) {
    clearTimeout(lookUpTimer);
    lookUpNumber += 1;
    const pasted = lookUp?.text === text ? lookUp : await readPasted(cells);
    // The form shows what is wrong with a line, so nothing is dropped
    addRows(pasted ?? { rows: cells.flat().map((ioc) => ({ ioc })), summary: "" }, iocRows().at(-1));
    $("look-up-iocs").value = "";
    drawLookUp();
  }
  location.hash = "#/new";
  window.scrollTo(0, 0);
}

$("look-up-iocs").addEventListener("input", () => {
  clearTimeout(lookUpTimer);
  lookUpNumber += 1; // a reply on its way is out of date
  lookUpTimer = setTimeout(() => drawLookUp().then(() => showError(null)).catch(showError), 300);
});
$("look-up-iocs").addEventListener("keydown", (event) => {
  if (event.key === "Enter" && (event.ctrlKey || event.metaKey)) { event.preventDefault(); $("look-up").requestSubmit(); }
});
$("look-up").addEventListener("submit", (event) => {
  event.preventDefault();
  act($("look-up-search"), searchThese);
});

// ---- The lists ----

const HOME_TEAM = "home-team"; // in localStorage: "true" or "false", once chosen
let homeDrawn = "";

async function openHome() {
  // So that IOCs can be pasted right away. On a phone this would open the keyboard.
  if (matchMedia("(hover: hover)").matches) $("look-up-iocs").focus({ preventScroll: true });
  // Someone may have searched for them since
  past.clear();
  if ($("look-up-iocs").value) drawLookUp().catch(showError);
  await loadHome();
}

/// Get the lists now, and then again and again while this page is open.
async function loadHome(byItself = false) {
  const mine = visit;
  clearTimeout(pollTimer);
  const later = (wait) => { if (mine === visit) pollTimer = setTimeout(() => loadHome(true), wait); };
  if (byItself && document.hidden) return later(3_000);
  const team = user && localStorage.getItem(HOME_TEAM);
  try {
    const home = await api(`home${team ? `?team=${team}` : ""}`, undefined, byItself ? { "X-Lauger-By-Itself": "1" } : {});
    if (mine !== visit) return;
    drawHome(home);
    later(home.searches.some(({ state }) => ACTIVE.includes(state)) ? 3_000 : 30_000);
  } catch (error) {
    if (mine !== visit) return;
    later(30_000);
    if (!byItself) throw error;
  }
}

/// How a search is doing. Partial must never sound as if everything was searched.
function homeState(search) {
  const { state, matches, message, progress } = search;
  if (ACTIVE.includes(state)) {
    const { done, total } = progress ?? {};
    // Rounded down, so that it never says 100% while something is left
    const share = state === "searching" && total > 0 ? ` ${Math.min(99, Math.floor((done / total) * 100))}%` : "";
    return `${state === "waiting" ? "Waiting for a turn" : upper(state)}${share}${matches > 0 ? `, ${plural(matches, "IOC")} matched so far` : ""}`;
  }
  if (state === "ready" && !message) return "Ready to start";
  if (state === "stopped" && matches > 0) return `Stopped, ${plural(matches, "IOC")} matched so far`;
  return newsText({ kind: state, search });
}

function homeSearch(search, whose = true) {
  const { progress, state } = search;
  const hint = searchHint(search) || plural(search.ioc_count, "IOC");
  return el("li", {},
    el("p", { className: "line" },
      el("a", { href: `#/search/${search.id}`, className: search.name ? "" : "untitled" }, searchName(search)),
      el("span", { className: newsColor({ kind: state, search }) }, homeState(search))),
    state === "searching" && progress?.total > 0 && el("progress", { max: progress.total, value: progress.done, ariaLabel: `Progress of ${searchLabel(search)}` }),
    el("p", { className: "hint" }, [whose && user && (search.yours ? "You" : search.owner), hint,
      search.created && el("span", { data: { tip: `${utc(search.created)} UTC` } }, ago(search.created))]
      .filter(Boolean).flatMap((part, i) => [i > 0 && " · ", part])));
}

const homeInvestigation = ({ id, title, owner, search_count: searches, updated }) => el("li", {},
  el("p", { className: "line" }, el("a", { href: `#/investigation/${id}` }, title)),
  el("p", { className: "hint" }, [owner?.name !== user && owner?.name, plural(searches, "search", "searches"), `changed ${ago(updated)}`].filter(Boolean).join(" · ")));

const homeList = (title, all, href, rows) => el("section", {},
  el("div", { className: "head" }, el("h2", {}, title), el("a", { href }, all)), el("ul", { className: "rows" }, rows));

/// What someone new does first
function firstSteps({ templates: ready }) {
  const step = (picture, done, ...text) => el("li", { className: done ? "done" : "" }, icon(done ? "circle-check" : picture), el("span", {}, ...text));
  return el("section", { className: "steps" },
    el("div", { className: "head" }, el("h2", {}, "Your first search")),
    el("ol", {},
      ready ? step("bookmark", true, el("a", { href: "#/templates" }, `${plural(ready, "template")} ready`))
        : step("bookmark-plus", false, el("a", { href: "#/templates" }, "Make a template")),
      step("search", false, el("a", { href: "#/new" }, "Add IOCs and choose data")),
      step("search-check", false, "Check coverage, then start")));
}

function drawHome(home) {
  const { team, made, searches, found, investigations } = home;
  const views = user && el("div", { className: "segments home-view", role: "group", ariaLabel: "Whose" }, [[false, "Mine"], [true, "Team"]].map(([value, label]) =>
    el("button", { type: "button", ariaPressed: String(value === team), onclick: () => {
      localStorage.setItem(HOME_TEAM, value);
      loadHome().then(() => showError(null)).catch(showError);
    } }, label)));
  const side = [
    found.length > 0 && homeList("Found lately", "All matches", "#/searches?result=match", found.map((one) => homeSearch(one))),
    investigations.length > 0 && homeList("Open investigations", "All investigations", "#/investigations", investigations.map(homeInvestigation)),
  ].filter(Boolean);
  const nodes = [
    !made && firstSteps(home),
    (made || !team || searches.length > 0 || side.length > 0) && views,
    el("div", { className: "home" },
      searches.length > 0 ? homeList("Searches", "All searches", team || !user ? "#/searches" : "#/searches?analyst=me", searches.map((one) => homeSearch(one, team))) : made && empty("No searches yet."),
      side.length > 0 && el("div", {}, side)),
  ].filter(Boolean);
  // Leave the page alone when nothing changed, so that it can be read and clicked
  const drawn = nodes.map((node) => node.outerHTML).join("");
  const lists = $("home-lists");
  if (drawn === homeDrawn && lists.childNodes.length) return;
  homeDrawn = drawn;
  const active = lists.contains(document.activeElement) ? document.activeElement : null;
  lists.replaceChildren(...nodes);
  if (active) [...lists.querySelectorAll("a, button")].find((one) => one.textContent === active.textContent && one.hash === active.hash)?.focus();
}
