// The search page. It only talks to the lauger server that serves it.
// Log data is untrusted: it is always added as text, never as HTML.
"use strict";

const $ = (id) => document.getElementById(id);
const TIERS = ["hot", "warm", "cold", "frozen"];

/// Make an element: el("a", { href: "#/" }, "text", child, ...)
function el(tag, props = {}, ...children) {
  const { data, ...rest } = props;
  const node = Object.assign(document.createElement(tag), rest);
  Object.assign(node.dataset, data);
  node.append(...children.flat().filter((child) => child !== null && child !== undefined && child !== false));
  return node;
}

/// An icon from icons.svg
function icon(name) {
  const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
  const use = document.createElementNS("http://www.w3.org/2000/svg", "use");
  use.setAttribute("href", `/icons.svg#${name}`);
  svg.setAttribute("class", "icon");
  svg.setAttribute("aria-hidden", "true");
  svg.append(use);
  return svg;
}

/// A button that is only an icon. Its name shows on hover and on keyboard
/// focus, and screen readers read it. `label` says more, where many look alike.
function iconButton(name, tip, onclick, { data, label = tip, ...props } = {}) {
  return el("button", { type: "button", className: "icon-only", ariaLabel: label, onclick, ...props, data: { ...data, tip } }, icon(name));
}

function setIcon(button, name, tip) {
  button.replaceChildren(icon(name));
  button.dataset.tip = button.ariaLabel = tip;
}

// ---- Hover text ----

let tipFor = null;
let tipTimer;

function showTip(node) {
  tipFor = node;
  const tip = $("tip");
  tip.textContent = node.dataset.tip;
  // Above everything, even an open dialog
  if (tip.matches(":popover-open")) tip.hidePopover();
  tip.showPopover();
  placeTip();
}

function placeTip() {
  const tip = $("tip");
  const at = tipFor.getBoundingClientRect();
  const below = at.bottom + 6 + tip.offsetHeight <= innerHeight;
  tip.style.top = `${below ? at.bottom + 6 : Math.max(4, at.top - 6 - tip.offsetHeight)}px`;
  tip.style.left = `${Math.max(4, Math.min(at.left + (at.width - tip.offsetWidth) / 2, document.documentElement.clientWidth - tip.offsetWidth - 4))}px`;
}

function hideTip() {
  clearTimeout(tipTimer);
  tipFor = null;
  if ($("tip").matches(":popover-open")) $("tip").hidePopover();
}

document.addEventListener("pointerover", (event) => {
  if (event.pointerType === "touch" || event.target.closest("#tip")) return;
  const node = event.target.closest("[data-tip]");
  if (node === tipFor) return;
  hideTip();
  if (node?.dataset.tip) tipTimer = setTimeout(() => { if (node.isConnected) showTip(node); }, 250);
});
document.addEventListener("focusin", (event) => {
  const node = event.target.closest("[data-tip]");
  hideTip();
  // Later, because the focus also moves while a menu opens or closes, when nothing else may open
  if (node?.dataset.tip && node.matches(":focus-visible")) tipTimer = setTimeout(() => { if (document.activeElement === node) showTip(node); });
});
document.addEventListener("focusout", hideTip);
document.addEventListener("pointerdown", hideTip);
document.addEventListener("scroll", () => { if (tipFor) placeTip(); }, true);
document.addEventListener("keydown", (event) => { if (event.key === "Escape") hideTip(); });
document.documentElement.addEventListener("pointerleave", hideTip);

// ---- Menus ----

/// A button that opens a short list of more buttons and links, each with its name
function menuButton(tip, items) {
  const list = el("div", { className: "menu" }, items);
  list.setAttribute("popover", "");
  const button = iconButton("ellipsis", tip, null, { popoverTargetElement: list });
  list.addEventListener("click", () => list.hidePopover());
  list.addEventListener("toggle", (event) => {
    if (event.newState !== "open") return;
    hideTip();
    const at = button.getBoundingClientRect();
    list.style.top = `${at.bottom + 6}px`;
    list.style.left = `${Math.max(8, at.right - list.offsetWidth)}px`;
    list.querySelector("button, a").focus();
  });
  return el("span", {}, button, list);
}

function table(headings, rows) {
  const cell = (tag) => (value) => {
    if (value instanceof Node && /^T[DH]$/.test(value.nodeName)) return value;
    return el(tag, {}, value);
  };
  return el("div", { className: "scroll" },
    el("table", {},
      el("thead", {}, el("tr", {}, headings.map((heading) => cell("th")(zoned(heading))))),
      el("tbody", {}, rows.map((row) => el("tr", {}, row.map(cell("td")))))));
}
const num = (text, tag = "td") => el(tag, { className: "num" }, text);
const mono = (text) => el("td", { className: "mono" }, text);
const time = (text) => el("td", { className: "time" }, text ? clock(text) : "");

/// To the minute, because a table with both ends of a range is wide. Hover shows the rest.
const minute = (text) => el("td", { className: "time", data: { tip: text ? bothClocks(text) : "" } }, text ? clock(text).slice(0, 16) : "");

const count = (n) => n.toLocaleString("en-US");
const plural = (n, one, many = one + "s") => `${count(n)} ${n === 1 ? one : many}`;
const utc = (text) => new Date(text).toISOString().slice(0, 19).replace("T", " ");
const utcDay = (text) => utc(text).slice(0, 10);

function size(bytes) {
  const units = ["B", "KB", "MB", "GB", "TB", "PB"];
  let i = 0;
  while (bytes >= 1024 && i < units.length - 1) { bytes /= 1024; i += 1; }
  return `${i === 0 ? bytes : bytes.toFixed(1)} ${units[i]}`;
}

/// The heading of a column of buttons, for screen readers only
const actionsHead = () => el("th", {}, el("span", { className: "unseen" }, "Actions"));
/// What a page or table says when it has nothing to show
const empty = (...text) => el("p", { className: "sub" }, ...text);

/// What to call a search. Many have no name, so `searchHint` tells those apart.
const searchName = ({ name }) => name || "Untitled";
const searchData = ({ target, templates: from = [] }) => (from.length ? unique(from.map(({ name }) => name)).join(", ") : target ? targetName(target) : "");
function searchHint({ name, first_ioc, ioc_count = 1 }) {
  if (name || !first_ioc) return "";
  const ioc = bare(first_ioc);
  return `${ioc.length > 32 ? `${ioc.slice(0, 24)}…` : ioc}${ioc_count > 1 ? ` and ${count(ioc_count - 1)} more` : ""}`;
}
/// The same as one text
const searchLabel = (one) => [searchName(one), searchHint(one)].filter(Boolean).join(", ");

const listed = (names) => new Intl.ListFormat("en").format(names);

/// How a search ended, in one word. What the analyst left out by choice is no fault, so then
/// it is completed too. Always show `tierMarks` and `typesLeftOut` with it, or that would hide what was left out.
const stateText = ({ state, left_out }) => (state === "complete" || (state === "partial" && left_out) ? "completed" : state);
const stateClass = (one) => ({ failed: "r-bad", partial: "r-partial" }[stateText(one)] ?? "");
/// The same for one IOC, which also needs `tierMarks` if it has `left_out`
const resultText = ({ result, reasons, left_out }) => (result !== "partial" ? result : reasons?.join() === "not chosen" ? "not searched" : left_out ? "no match" : result);
/// Types of IOC that no data was chosen for, as text to put after how a search ended
const typesLeftOut = ({ left_out }) => {
  const types = (left_out ?? []).filter((name) => Object.values(CLASS_NAMES).includes(name));
  return types.length ? `, ${listed(types)} not searched` : "";
};

const STATE_ICONS = { planning: "search", searching: "search", waiting: "pause", ready: "play", stopped: "square", partial: "circle-alert", failed: "x", completed: "circle-check" };

/// The state of a search as a symbol and a word, and `more` text after it
function stateMark(one, more = "") {
  const { state, progress } = one;
  // Rounded down, so that it never says 100% while something is left
  const share = state === "searching" && progress?.total > 0 ? ` ${Math.min(99, Math.floor((progress.done / progress.total) * 100))}%` : "";
  const text = stateText(one);
  return el("span", { className: `state ${text} ${stateClass(one)}` }, STATE_ICONS[text] && icon(STATE_ICONS[text]), `${upper(text)}${share}`, el("span", {}, typesLeftOut(one), more));
}

/// The tiers in which data was searched. Some of a tier that was left out may have been
/// searched before that, which must not look like all of it.
function searchedTiers({ tiers, left_out }) {
  const out = (left_out ?? []).map((tier) => tier.split("+").at(-1));
  return TIERS.filter((tier) => tiers?.includes(tier) && !out.includes(tier));
}

/// A square for each tier, filled if data in it was searched
function tierMarks(one) {
  const tiers = searchedTiers(one);
  const text = [tiers.length ? `Searched: ${tiers.join(", ")}` : one.left_out ? "No tier was searched in full" : "Nothing searched yet",
    one.left_out && `Left out by choice: ${listed(one.left_out)}`].filter(Boolean).join("\n");
  return el("span", { className: "tier-marks", role: "img", ariaLabel: text, data: { tip: text } },
    TIERS.map((tier) => el("i", { className: `${tier}${tiers.includes(tier) ? "" : " out"}` })));
}

/// The same from the report of a search
const tiersOf = (report) => (report?.tiers ?? []).filter(({ searched, partial }) => searched + partial > 0).flatMap(({ tier }) => tier.split("+"));

/// A number of events. Often there can be more, which is said on hover.
const eventCount = ({ events, events_minimum }) => (events_minimum ? el("span", { data: { tip: "At least this many" } }, count(events)) : count(events));

/// A search in a table: its name with a link, and below it what tells it apart
function searchCell(one) {
  const names = one.target.split(",");
  const from = one.templates ?? [];
  const hint = searchHint(one);
  return el("td", { className: "data" },
    el("a", { href: `#/search/${one.id}`, className: one.name ? "" : "untitled" }, searchName(one)),
    el("span", { className: "less", data: { tip: names.length > 1 || from.length ? names.join("\n") : "" } },
      hint && `${hint} in `,
      from.length ? searchData(one) : el("span", { className: "mono" }, names[0], names.length > 1 && ` and ${count(names.length - 1)} more`)));
}

/// A search can cover hundreds of data streams, so name only the first few.
function targetName(target) {
  const names = target.split(",");
  return names.length > 4 ? `${names.slice(0, 3).join(", ")} and ${names.length - 3} more` : names.join(", ");
}

async function api(path, body, headers = {}, signal = undefined) {
  const options = body === undefined ? { headers, signal } : {
    method: "POST", headers: { "Content-Type": "application/json", ...headers }, body: JSON.stringify(body), signal,
  };
  let reply;
  try {
    reply = await fetch("/api/" + path, options);
  } catch {
    throw new Error("Can't reach the lauger server. Searches carry on while it is running.");
  }
  noticeUpdate(reply.headers.get("X-Lauger-Page"));
  const json = await reply.json().catch(() => ({}));
  if (reply.status === 401 && path !== "sign-in") {
    showSignIn();
    throw new Error("Sign in to go on. Running searches carry on.");
  }
  if (!reply.ok) throw Object.assign(new Error(json.error || `The server replied ${reply.status}`), json);
  return json;
}

// ---- After an update of lauger ----

let newPage = null; // the page that the server has now, if it isn't this one
let startData = "[[],[]]"; // the data that the form began with
const writing = new Set(); // what someone typed in, outside the search form

document.addEventListener("input", ({ target }) => {
  if (target.type !== "search" && !target.closest("#new, #sign-in, .column-filter")) writing.add(target);
});

const formData = () => JSON.stringify([[...picked], [...used]]);

/// Would loading the page again lose something?
function isWriting() {
  for (const field of writing) if (!field.isConnected || !field.value) writing.delete(field);
  const [, page = "", id, edit] = addressParts();
  return $("dialog").open || writing.size > 0 || !iocRecords().every(isBlank) || $("search-name").value.trim() !== "" || searchFilters.length > 0
    || (page === "new" && formData() !== startData) || (page === "template" && (id === "new" || Boolean(edit)));
}

/// Every reply names the page that belongs to the server.
function noticeUpdate(page) {
  if (!page || page === document.documentElement.dataset.page) return;
  newPage = page;
  $("updated").hidden = false;
  if (document.hidden) loadNewPage();
}

/// Load the new page after an update, if nobody would notice. Returns whether it does.
function loadNewPage() {
  // Only once for each, or a proxy that keeps the old page would make this go on forever
  if (!newPage || sessionStorage.getItem("loaded-page") === newPage || isWriting()) return false;
  sessionStorage.setItem("loaded-page", newPage);
  location.reload();
  return true;
}

/// An error in plain words, and Elasticsearch's own message if it is one of those
function plainError(message) {
  const [, status, reason] = message.match(/Elasticsearch returned (\d+): (.*)/s) ?? [];
  if (!status) return [upper(message.replace(/\.$/, "")), null];
  const [, index] = reason.match(/no such index \[([^\]]+)\]/) ?? [];
  const [, unknown] = reason.match(/no such remote cluster: \[([^\]]+)\]/) ?? [];
  const [, down] = reason.match(/Unable to connect to \[([^\]]+)\]/) ?? [];
  const short = index ? `${index} does not exist`
    : unknown ? `There is no cluster called ${unknown}`
    : down ? `The cluster ${down} can't be reached`
    : { 401: "Elasticsearch did not accept the sign-in", 403: "No access to this data", 404: "The data does not exist", 429: "Elasticsearch was too busy" }[status]
      ?? (Number(status) >= 500 ? "Elasticsearch was not available" : "Elasticsearch refused the request");
  return [short, message];
}
const errorNodes = (message) => {
  const [short, detail] = plainError(message);
  return [el("p", {}, el("strong", {}, `${short}.`)), detail && el("details", {}, el("summary", {}, "Elasticsearch's message"), el("p", { className: "mono" }, detail))].filter(Boolean);
};

function showError(error) {
  $("error").replaceChildren(...(!error ? [] : plainError(error.message)[1] ? errorNodes(error.message) : [error.message]));
  $("error").hidden = !error;
}

/// Run something a button started, showing any error and blocking double clicks.
async function act(button, work) {
  const focused = document.activeElement === button;
  button.disabled = true;
  showError(null);
  try { await work(); } catch (error) { showError(error); }
  button.disabled = false;
  // A button loses the keyboard focus when it is blocked, so give it back
  if (focused && $("dialog").open) returnTo = button; else if (focused) refocus(button);
}
let returnTo = null; // the button that opened the dialog
function refocus(button) {
  const at = document.activeElement;
  // Just after closing, the browser can still name something in the dialog
  if (at === document.body || at?.closest("dialog:not([open])")) button.focus({ preventScroll: true });
}
$("dialog").addEventListener("close", () => {
  if (returnTo) refocus(returnTo);
  returnTo = null;
});

// ---- Signing in ----

const PAGES = ["home", "new", "searches", "search", "ioc", "templates", "template", "investigations", "investigation", "metrics", "admin", "about"];
let user = null; // stays null on a server without sign-in
let admin = false; // only decides what to show: the server checks each request
let running = null; // the version of the server, such as "build-57"

function showSignIn() {
  if (loadNewPage()) return;
  clearTimeout(pollTimer);
  visit += 1;
  for (const id of ["nav", "user", "version", ...PAGES]) $(id).hidden = true;
  $("sign-in").hidden = false;
  if ($("user-menu").matches(":popover-open")) $("user-menu").hidePopover();
  $("team-links").replaceChildren();
  stopNews();
  stopLooking();
}

function showUser({ user: name, id, admin: isAdmin, version }) {
  // Nothing of the analyst before may stay on the page
  if (user && name !== user) return location.reload();
  if (loadNewPage()) return;
  user = name;
  admin = isAdmin === true;
  running = version;
  $("admin-link").hidden = !admin;
  // Without sign-in, the menu only has links
  $("user-name").replaceChildren(person(name, id), el("span", { className: "hint" }, "Profile"), icon("chevron-right"));
  $("user-name").hidden = $("sign-out").hidden = !name;
  $("user-button").dataset.tip = name ?? "Menu";
  $("user-button").replaceChildren(name ? face(name, id) : icon("circle-user-round"));
  $("user-button").ariaLabel = name ? `Menu of ${name}` : "Menu";
  $("user").hidden = false;
  // An old page must not say that it is the new version
  if (version && !newPage) $("version").textContent = `lauger ${version}`;
  $("version").hidden = !version;
  $("nav").hidden = false;
  $("sign-in").hidden = true;
  route();
  loadTeamLinks().catch(showError);
  checkNews();
  if (name) lookAround();
}

const drawWay = () => {
  const byKey = $("sign-in-form").elements.way.value === "key";
  $("way-key").hidden = !byKey;
  $("way-password").hidden = byKey;
};

async function signIn() {
  const byKey = $("sign-in-form").elements.way.value === "key";
  const session = await api("sign-in", byKey
    ? { api_key: $("api-key").value }
    : { username: $("username").value, password: $("password").value });
  $("password").value = $("api-key").value = "";
  await loadPreferences();
  showUser(session);
}

/// Go to the company's sign-in page. It comes back to this one.
async function singleSignOn(name) {
  const { redirect } = await api("sso", { name });
  location.assign(redirect);
}

function drawSso(realms) {
  const buttons = realms.map(({ name, label }) => {
    const button = el("button", { type: "button", className: "primary", onclick: () => act(button, () => singleSignOn(name)) },
      icon("log-in"), `Sign in with ${label}`);
    return button;
  });
  $("sso").replaceChildren(...buttons);
  $("sso").hidden = !buttons.length;
}

const SSO_PROBLEMS = {
  failed: "Single sign-on did not work. Your account may not have access to Elasticsearch.",
  again: "That sign-in took too long or started somewhere else. Try again from here.",
};

async function signOut() {
  await api("sign-out", {});
  location.reload();
}

async function begin() {
  const session = await api("session");
  drawSso(session.sso);
  if (session.sign_in && !session.user) showSignIn();
  else {
    await loadPreferences();
    showUser(session);
  }
  const problem = SSO_PROBLEMS[new URLSearchParams(location.search).get("sso")];
  if (location.search) history.replaceState(null, "", `/${location.hash}`);
  if (problem && !session.user) showError(new Error(problem));
}

// ---- New search ----

let targets = [];
const picked = new Set();
let checkTimer;
let fieldsTimer;
let checkNumber = 0;

let targetsLoaded = false;
/// How many IOCs of each type are in the table
let askedFor = {};
const listsAny = () => Object.values(askedFor).some(Boolean);
/// What there is to search, and the templates
async function loadData() {
  const found = await api("targets");
  targets = [
    ...found.data_streams.map((name) => ({ name, note: "" })),
    ...found.patterns.map(({ pattern, indices }) => ({ name: pattern, note: plural(indices, "index", "indices") })),
  ];
  targetsLoaded = true;
}

/// For the search form, each time it opens
async function loadForm() {
  const isFirst = !formLoaded;
  formLoaded = true;
  // Others may have changed the templates since
  await Promise.all([loadTemplates(), targetsLoaded || loadData()]);
  drawTargets();
  if (isFirst && !chosenFor) {
    await pickAsLastTime();
    startData = formData();
  }
}
let formLoaded = false;

/// Begin with the data of the analyst's last search, as far as it is still there.
async function pickAsLastTime() {
  if (picked.size || used.size) return;
  const { searches: [last] } = await api("searches?mine=true&limit=1");
  if (!last || picked.size || used.size) return;
  // Fields that were changed only for that search are not kept, but those of a template are
  chooseAs(last.templates.length ? last : { ...last, fields: noRules() });
  if (changedSince) await useTemplatesNow(changedSince);
  notListed([...picked]).forEach((name) => picked.delete(name));
  drawTargets();
}

function shownTargets(text) {
  const find = text.toLowerCase();
  // With a * it is a pattern, otherwise any part of the name matches
  const parts = find.split("*").map((part) => part.replace(/[.+?^${}()|[\]\\]/g, "\\$&"));
  const pattern = new RegExp(find.includes("*") ? `^${parts.join(".*")}$` : parts[0]);
  return targets.filter((target) => pattern.test(target.name.toLowerCase()));
}

/// Everything about the data in the form: the templates, and below them the data streams
/// and indices, which stay out of the way until someone asks for them
function drawTargets() {
  const { names: all } = wholeChoice();
  drawTemplateChoices();
  drawRaw();

  // Hundreds of names would push the rest of the page away
  const some = allChips || picked.size <= MAX_CHIPS + 1 ? [...picked] : [...picked].slice(0, MAX_CHIPS);
  const chips = some.map((name) => el("button", {
    type: "button", ariaLabel: `Remove ${name}`, data: { tip: "Remove" }, onclick: () => { picked.delete(name); drawTargets(); },
  }, name, icon("x")));
  if (picked.size > MAX_CHIPS + 1) {
    chips.push(el("button", { type: "button", className: "more", onclick: () => { allChips = !allChips; drawTargets(); } },
      allChips ? "Show fewer" : `and ${count(picked.size - MAX_CHIPS)} more`));
  }
  $("picked").replaceChildren(...chips);
  if (known.key !== fieldsKey(wholeChoice())) {
    known = NOTHING_KNOWN;
    clearTimeout(fieldsTimer);
    fieldsTimer = setTimeout(() => loadFields().then(iocsChanged).catch(() => {}), 500);
  }
  drawFields();
  $("target-count").textContent = [used.size && plural(used.size, "template"), picked.size && plural(picked.size, "data stream or index", "data streams and indices")].filter(Boolean).join(", ");
  const missing = notListed(all);
  $("not-listed").hidden = !missing.length;
  $("not-listed").textContent = missing.length
    ? `Not found: ${missing.slice(0, 5).join(", ")}${missing.length > 5 ? ` and ${missing.length - 5} more` : ""}. Remove what does not exist, or the search fails.` : "";
  // Templates as they are need no other one
  $("save-template").hidden = !all.length || (!picked.size && !rulesText(rules));
  if (!all.length) changedSince = null;
  $("template-notes").replaceChildren(...templateNotes());
}

/// The list of data streams and indices, once it is open
function drawRaw() {
  const open = !$("raw").hidden;
  $("show-raw").ariaExpanded = String(open);
  $("show-raw").lastElementChild.textContent = `${open ? "Hide" : "Show"} data streams and indices`;
  if (!open) return;
  const text = $("find").value.trim();
  const shown = shownTargets(text);
  const toggle = (name) => (event) => {
    if (event.target.checked) picked.add(name); else picked.delete(name);
    drawTargets();
  };
  const pattern = coveredBy([...picked]);
  // What a template has is only for its type, so it can still be added for all of them
  const inTemplates = Map.groupBy(usedTemplates().flatMap((one) => splitNames(one.target).map((name) => [name, one])), ([name]) => name);
  const rows = shown.map(({ name, note }) => {
    const by = !picked.has(name) && pattern(name);
    const from = by ? [] : [...inTemplates].filter(([data]) => wildcard(data).test(name)).flatMap(([, all]) => all.map(([, one]) => one));
    const hint = by ? `in ${by}` : from.length ? `for ${listed(typesOf(from))}: ${unique(from.map((one) => one.name)).join(", ")}` : note;
    return el("label", {},
      el("input", { type: "checkbox", checked: picked.has(name) || Boolean(by), disabled: Boolean(by), onchange: toggle(name) }),
      el("span", {}, name), hint && el("span", { className: "hint" }, hint));
  });
  if (text && !picked.has(text)) rows.unshift(el("button", { type: "button", className: "more", onclick: addTyped }, icon("plus"), `Add ${text}`));
  if (!shown.length) rows.push(el("p", {}, targets.length ? "Nothing in the list matches." : targetsLoaded ? "Your Elasticsearch access has no data to search." : "Loading."));
  const top = $("targets").scrollTop;
  $("targets").replaceChildren(...rows);
  $("targets").scrollTop = top;
  setIcon($("select-all"), "list-checks", text ? `Select the ${count(shown.length)} shown` : `Select all ${count(shown.length)}`);
  $("select-all").disabled = shown.every(({ name }) => picked.has(name) || pattern(name));
  $("select-none").disabled = !picked.size && !used.size;
}
const MAX_CHIPS = 8;
let allChips = false;

const wildcard = (pattern) => new RegExp(`^${pattern.split("*").map((part) => part.replace(/[.+?^${}()|[\]\\]/g, "\\$&")).join("[^:]*")}$`);

/// Finds the pattern in a list of names that includes a name, if there is one.
function coveredBy(names) {
  const patterns = names.filter((name) => name.includes("*") && !name.startsWith("-")).map((name) => [name, wildcard(name)]);
  const without = names.filter((name) => name.startsWith("-")).map((name) => wildcard(name.slice(1)));
  return (name) => (without.some((one) => one.test(name)) ? undefined : patterns.find(([, one]) => one.test(name))?.[0]);
}

/// Names that fit nothing in the list, such as ones from a template of someone who can
/// read more. Elastic's own are never listed.
function notListed(names) {
  if (!targets.length) return [];
  return names.filter((name) => !/^[-.*]/.test(name)
    && !targets.some((target) => wildcard(name).test(target.name) || wildcard(target.name).test(name)));
}

function addTyped() {
  for (const name of $("find").value.split(/[\s,]+/).filter(Boolean)) picked.add(name);
  $("find").value = "";
  drawTargets();
}

// The IOC table. The server works out and checks each row, so that the page
// and the command line always agree. The analyst can then change any of it.

const TYPES = {
  ip: "IP", cidr: "IP range", domain: "Domain", "domain+exact": "Domain (exact)", "domain+subdomains": "Domain + subdomains",
  md5: "MD5", sha1: "SHA-1", sha256: "SHA-256", email: "Email", filename: "File name",
};
const TYPE_CHOICES = ["ip", "domain", "md5", "sha1", "sha256", "email", "filename"];
// Other names for the types in people's spreadsheets, without spaces and dashes
const TYPE_WORDS = {
  ip: "ip", ipv4: "ip", ipv6: "ip", ipaddress: "ip", ipaddr: "ip", cidr: "cidr", iprange: "cidr", subnet: "cidr",
  domain: "domain", domainname: "domain", hostname: "domain", fqdn: "domain", md5: "md5", sha1: "sha1", sha256: "sha256",
  email: "email", emailaddress: "email", emailsrc: "email", emaildst: "email", sender: "email", filename: "filename", file: "filename",
};
const COMMENT_WORDS = ["comment", "comments", "note", "notes", "description", "context"];
const plain = (text) => text.toLowerCase().replace(/[^a-z0-9]/g, "");
const typeNamed = (text) => TYPE_WORDS[plain(text)] ?? "";
/// "*.bad.example" is a row for bad.example, which includes subdomains unless Exact is chosen
const bare = (ioc) => ioc.replace(/^\*\./, "");

const iocRows = () => [...$("iocs").rows];
const cell = (row, name) => row.querySelector(`[name=${name}]`);

function iocRow({ ioc = "", type = "", match = "", fields = null, comment = "" } = {}) {
  const text = (name, value, label) =>
    el("input", { type: "text", name, value, ariaLabel: label, autocomplete: "off", spellcheck: false });
  const row = el("tr", {},
    num(""),
    el("td", {}, text("ioc", ioc, "IOC"), el("p", { className: "note" }), el("p", { className: "past" })),
    el("td", {}, el("select", { name: "type", ariaLabel: "Type" },
      el("option", { value: "" }, "Auto"), TYPE_CHOICES.map((name) => el("option", { value: name }, TYPES[name])))),
    el("td", {}, el("select", { name: "match", ariaLabel: "Match", hidden: true },
      el("option", { value: "subdomains" }, "With subdomains"), el("option", { value: "exact" }, "Exact")),
      el("span", { className: "fixed" })),
    el("td", {}, el("button", { type: "button", name: "fields", hidden: true })),
    el("td", {}, text("comment", comment, "Comment")),
    el("td", {}, iconButton("x", "Remove row", null, { name: "remove" })));
  cell(row, "type").value = type;
  // What the analyst chose. Empty means that lauger decides.
  row.chosen = { match, fields };
  row.found = null; // what the server made of it
  return row;
}

function rowRecord(row) {
  const { match, fields } = row.chosen;
  const type = cell(row, "type").value;
  const domain = ["", "domain"].includes(type) && { exact: "domain+exact", subdomains: "domain+subdomains" }[match];
  return { ioc: cell(row, "ioc").value.trim(), type: domain || type, fields: fields ?? [], comment: cell(row, "comment").value.trim() };
}
const isBlank = ({ ioc, comment }) => !ioc && !comment;
const iocRecords = () => iocRows().map(rowRecord);

/// Call after any change. There is always an empty row at the end to type in.
function iocsChanged() {
  const last = iocRows().at(-1);
  if (!last || !isBlank(rowRecord(last))) $("iocs").append(iocRow());
  iocRows().forEach((row, i) => { row.cells[0].textContent = i + 1; });
  checkNumber += 1; // a check on its way is out of date
  clearTimeout(checkTimer);
  checkTimer = setTimeout(() => checkIocs().catch(showError), 250);
}

/// Check the table and fill in each row. Returns the number of rows with
/// problems, or null if the table changed meanwhile.
async function checkIocs() {
  const number = ++checkNumber;
  const records = iocRecords();
  // Blank rows are sent too, so that line numbers are row numbers
  const reply = await api("iocs", { iocs: records.map((row) => (isBlank(row) ? { ioc: "" } : row)) });
  if (number !== checkNumber) return null;
  const before = JSON.stringify(askedFor);
  askedFor = Object.fromEntries(Object.keys(CLASSES).map((name) => [name, reply.iocs.filter(({ ioc_type }) => classOf(ioc_type) === name).length]));
  if (JSON.stringify(askedFor) !== before && formLoaded) drawTargets();
  const found = new Map(reply.lines.map((line) => [line.line, line]));
  const reasons = new Map(reply.rejected.map((line) => [line.line, line.reason]));
  const first = new Map(); // IOC -> the row it is first on
  let same = 0;
  const common = reply.lines.filter((line) => line.common).length;
  iocRows().forEach((row, i) => {
    const line = found.get(i + 1) ?? null;
    const key = line && `${line.ioc_type} ${line.ioc}`;
    const earlier = first.get(key);
    if (line && !earlier) first.set(key, i + 1);
    same += Boolean(earlier);
    drawRow(row, line, reasons.get(i + 1), earlier);
  });
  $("ioc-count").textContent = [
    plural(reply.iocs.length, "IOC"), same && plural(same, "duplicate"), common && `${count(common)} very common`, reasons.size && plural(reasons.size, "problem"),
  ].filter(Boolean).join(", ");
  $("remove-common").hidden = !common;
  const wide = reply.lines.some((line) => line.ioc_type === "domain+subdomains");
  $("match-all").hidden = !reply.lines.some((line) => bareType(line) === "domain");
  $("match-all").value = wide ? "exact" : "subdomains";
  if (wide) setIcon($("match-all"), "equal", "Match all domains exactly");
  else setIcon($("match-all"), "network", "Include subdomains of all domains");
  $("remove-problems").hidden = !reasons.size;
  $("clear-iocs").hidden = records.every(isBlank);
  $("pasted").classList.toggle("done", !records.every(isBlank) && $("pasted").textContent === pasteHint);
  lookUpPast(reply.lines);
  return reasons.size;
}

function drawRow(row, line, reason, earlier) {
  row.found = line;
  row.className = reason ? "bad" : earlier ? "same" : "";
  const ioc = cell(row, "ioc");
  ioc.ariaInvalid = String(Boolean(reason));
  ioc.dataset.tip = line?.ioc.length > 40 ? line.ioc : "";
  row.querySelector(".note").textContent =
    reason ?? (earlier ? `Same as row ${earlier}. Searched once.`
      : line?.common ? commonText(line.common)
      : line && findsMore(line) ? "Not exact: registered domain fields also find subdomains."
      : line && notChosen(classOf(line.ioc_type)) ? `Not searched: no data is chosen for ${CLASS_NAMES[classOf(line.ioc_type)]}.`
      : line && isUnmapped(line) ? "This data has no fields for it."
      : line && $("message").checked && !inText(line) ? `Not searched in raw message text${bareType(line) === "domain" ? ". Choose Exact for that" : ""}.` : "");
  row.classList.toggle("unmapped", Boolean(line && (line.common || findsMore(line) || notChosen(classOf(line.ioc_type)) || isUnmapped(line))));
  cell(row, "type").options[0].textContent = line ? `${TYPES[bareType(line)]} (auto)` : "Auto";
  const domain = Boolean(line?.ioc_type.startsWith("domain"));
  const match = cell(row, "match");
  match.hidden = !domain;
  if (domain) match.value = line.ioc_type === "domain+exact" ? "exact" : "subdomains";
  row.querySelector(".fixed").textContent = !line || domain ? "" : line.ioc_type === "cidr" ? "Whole range" : "Exact";
  const fields = cell(row, "fields");
  fields.hidden = !line;
  if (!line) return;
  fields.textContent = fieldsText(line);
  fields.dataset.tip = line.automatic_fields ? (foundFor(line.ioc_type).join("\n") || "The ones lauger finds in each index") : line.fields.join("\n");
  fields.classList.toggle("changed", !line.automatic_fields);
  // Tidy up what was typed, but never under the analyst's hands
  if (!row.contains(document.activeElement)) {
    ioc.value = bare(line.ioc);
    cell(row, "comment").value = line.comment;
  }
}
const bareType = ({ ioc_type }) => ioc_type.replace(/^domain\+.*/, "domain");
/// The server looks for these in raw message text, if asked to
const inText = ({ ioc_type }) => !["cidr", "domain+subdomains"].includes(ioc_type);
/// "*" stands for the fields that lauger finds in each index
function fieldsText({ fields }) {
  const own = fields.filter((name) => name !== "*");
  if (!own.length) return "Automatic";
  if (own.length < fields.length) return `Automatic, plus ${own.join(", ")}`;
  return own.length > 4 ? `Only ${own.length} chosen` : `Only ${own.join(", ")}`;
}
/// A registered domain field holds the parent of the name that was seen
const findsMore = ({ ioc_type, fields }) =>
  ioc_type === "domain+exact" && fields.some((name) => name.endsWith("registered_domain"));
/// Nothing can be found in fields the data does not have, so warn before the search.
function isUnmapped(line) {
  if (!known.fields || ($("message").checked && inText(line))) return false;
  const has = (name) => (name.includes("*") ? Object.keys(known.fields).some((one) => wildcard(name).test(one)) : known.fields[name]);
  return !(line.fields.includes("*") && foundFor(line.ioc_type).length) && !line.fields.some((name) => name !== "*" && has(name));
}

function removeRows(rows) {
  rows.forEach((row) => row.remove());
  iocsChanged();
}

/// Split copied spreadsheet cells or CSV text into rows of cells.
function readCells(text) {
  const separator = ["\t", ",", ";"].find((c) => text.includes(c));
  const rows = [[""]];
  let quoted = false;
  for (let i = 0; i < text.length; i += 1) {
    const c = text[i];
    const row = rows.at(-1);
    const end = row.length - 1;
    if (quoted) {
      if (c !== '"') row[end] += /\s/.test(c) ? " " : c;
      else if (text[i + 1] === '"') { row[end] += c; i += 1; } else quoted = false;
    } else if (c === '"' && row[end] === "") quoted = true;
    else if (c === separator) row.push("");
    else if (c === "\n") rows.push([""]);
    else if (c !== "\r") row[end] += c;
  }
  const cells = rows.map((row) => row.map((value) => value.trim())).filter((row) => row.some(Boolean));
  // A single line such as "a.example, b.example" is a list
  return cells.length === 1 && separator !== "\t" ? cells[0].filter(Boolean).map((value) => [value]) : cells;
}

/// Make sense of pasted cells. Columns that hold IOCs become rows, a column of types is
/// used as such, and everything else goes into the comment. Null if there is no IOC.
async function readPasted(cells) {
  const columns = Array.from({ length: Math.max(...cells.map((line) => line.length)) }, (_, i) => cells.map((line) => line[i] ?? ""));
  const checks = await Promise.all(columns.map((column) => api("iocs", { iocs: column.map((ioc) => ({ ioc })) })));
  const known = checks.map(({ lines }) => new Set(lines.map((line) => line.line - 1)));
  // Headings are words. Anything else on the first line could be a mistyped IOC.
  const heading = cells.length > 1 && known.every((lines) => !lines.has(0)) && known.some((lines) => lines.size)
    && cells[0].every((text) => !text || (/^\p{L}[\p{L}\p{N} _#()/-]*$/u.test(text) && !/^[0-9a-f]{6,}$/i.test(text)));
  const body = heading ? 1 : 0;
  const filled = columns.map((column) => column.slice(body).filter(Boolean).length);
  const all = columns.map((_, i) => i);
  // Next to other IOCs, a column of email addresses or file names says more about those
  const about = checks.map(({ lines }) => lines.filter(({ ioc_type }) => ["email", "filename"].includes(ioc_type)).length * 2 > lines.length);
  const fit = all.length === 1 ? all : all.filter((i) => known[i].size && known[i].size * 2 >= filled[i]);
  const used = fit.some((i) => !about[i]) ? fit.filter((i) => !about[i]) : fit;
  if (!used.length) return null;
  const others = all.filter((i) => !used.includes(i) && filled[i]);
  const types = used.length === 1
    ? others.find((i) => columns[i].slice(body).filter(typeNamed).length * 2 >= filled[i]) : undefined;
  const comments = others.filter((i) => i !== types);
  const comment = (line) => comments.filter((i) => line[i]).map((i) => {
    const name = heading && cells[0][i];
    return name && !COMMENT_WORDS.includes(plain(name)) ? `${name}: ${line[i]}` : line[i];
  }).join("; ");

  const rows = cells.slice(body).flatMap((line) => {
    const iocs = used.filter((i) => line[i]).map((i) => ({
      ioc: line[i], type: types === undefined ? "" : typeNamed(line[types] ?? ""), comment: comment(line),
    }));
    // Never drop a line without a word: it shows up as a row with a problem
    return iocs.length || !comment(line) ? iocs : [{ comment: comment(line) }];
  }).map((record) => ({ ...record, type: record.type === "cidr" ? "ip" : record.type }));

  const name = (i) => (heading && cells[0][i] ? `"${cells[0][i]}"` : `column ${i + 1}`);
  const names = (list) => new Intl.ListFormat("en").format(list.map(name));
  const summary = [
    `Added ${plural(rows.length, "row")}${all.length > 1 ? ` from ${names(used)}` : ""}.`,
    types !== undefined && `Types came from ${name(types)}.`,
    comments.length && `${names(comments)} went into Comment.`,
    heading && all.length === 1 && `Left out the heading ${name(0)}.`,
  ].filter(Boolean).map(upper).join(" ");
  return { rows, summary };
}

/// Put pasted cells into the table, at this row.
async function pasteCells(cells, row) {
  const pasted = await readPasted(cells);
  if (!pasted) {
    $("pasted").textContent = "No column of IOCs was found in what you pasted, so nothing was added.";
    return;
  }
  addRows(pasted, row);
}

function addRows({ rows, summary }, row) {
  const added = rows.map(iocRow);
  const target = row.isConnected ? row : iocRows().at(-1);
  if (isBlank(rowRecord(target))) target.before(...added); else target.after(...added);
  document.activeElement.blur(); // so that every row can be tidied
  iocsChanged();
  added.at(-1).scrollIntoView({ block: "nearest" });
  $("pasted").textContent = summary;
}

$("iocs").addEventListener("input", (event) => {
  const row = event.target.closest("tr");
  // With another IOC or type, earlier choices may no longer make sense
  if (event.target.name === "ioc" || event.target.name === "type") row.chosen = { match: "", fields: null };
  if (event.target.name === "match") {
    row.chosen.match = event.target.value;
    cell(row, "ioc").value = bare(cell(row, "ioc").value);
  }
  iocsChanged();
});
$("iocs").addEventListener("focusout", iocsChanged);
$("iocs").addEventListener("click", (event) => {
  const row = event.target.closest("tr");
  if (event.target.name === "fields") openFields(row);
  if (event.target.name !== "remove") return;
  const next = row.nextElementSibling ?? row.previousElementSibling;
  removeRows([row]);
  cell(next?.isConnected ? next : iocRows()[0], "ioc").focus();
});
$("iocs").addEventListener("keydown", (event) => {
  if (event.target.tagName !== "INPUT" || event.isComposing) return;
  const step = { Enter: 1, ArrowDown: 1, ArrowUp: -1 }[event.key];
  if (!step) return;
  event.preventDefault();
  const row = event.target.closest("tr");
  const next = step > 0 ? row.nextElementSibling : row.previousElementSibling;
  if (next) cell(next, event.target.name).focus();
});
$("iocs").addEventListener("paste", (event) => {
  if (event.target.name !== "ioc") return;
  const cells = readCells(event.clipboardData.getData("text/plain"));
  if (cells.length < 2 && (cells[0] ?? []).length < 2) return; // one value, so an ordinary paste
  event.preventDefault();
  showError(null);
  pasteCells(cells, event.target.closest("tr")).catch(showError);
});
$("match-all").addEventListener("click", () => {
  for (const row of iocRows()) if (row.found && bareType(row.found) === "domain") row.chosen.match = $("match-all").value;
  iocsChanged();
});
$("remove-problems").addEventListener("click", () => removeRows(iocRows().filter((row) => row.className === "bad")));
$("remove-common").addEventListener("click", () => removeRows(iocRows().filter((row) => row.found?.common)));
$("clear-iocs").addEventListener("click", () => {
  removeRows(iocRows());
  $("pasted").textContent = "";
  cell(iocRows()[0], "ioc").focus();
});

// ---- Fields ----

const CLASSES = { ip: "IPs", domain: "Domains", hash: "Hashes", email: "Email addresses", filename: "File names" };
/// Those to show in a form or a list. Few look for the last two, so only once someone does.
const typesInUse = () => Object.keys(CLASSES).filter((name) => !["email", "filename"].includes(name) || askedFor[name] || templates.some(({ type }) => type === name));
/// The same in a sentence, as the server says it
const CLASS_NAMES = { ip: "IPs", domain: "domains", hash: "hashes", email: "email addresses", filename: "file names" };
const CLASS_ICONS = { ip: "network", domain: "globe", hash: "hash", email: "mail", filename: "file" };
/// A type of IOC with its own colour and sign, which are the same everywhere
const typeBadge = (name, text = CLASSES[name]) => el("span", { className: `ioc-type ${name}` }, icon(CLASS_ICONS[name]), text);
const classOf = (type) => (["ip", "cidr"].includes(type) ? "ip" : type.startsWith("domain") ? "domain" : ["email", "filename"].includes(type) ? type : "hash");
const noRules = () => Object.fromEntries(Object.keys(CLASSES).map((name) => [name, { add: [], leave_out: [] }]));

/// What this analyst says about the fields of each class, besides the templates and
/// what lauger finds by itself. Names, and patterns such as *_ip.
let rules = noRules();

/// About the chosen data: all its fields (name -> type), and for each class the
/// ones to search and others that may be worth adding
const NOTHING_KNOWN = { key: "", fields: null, used: {}, suggested: {} };
let known = NOTHING_KNOWN;
const fieldsKey = ({ names, fields, by }) => (names.length ? JSON.stringify([names, fields, by]) : "");
/// What to look up for a choice: all of its data, and what each type is searched in
const dataOf = ({ names, fields, by }) => ({
  target: names.join(","), fields, targets: Object.fromEntries(Object.entries(by).filter(([, data]) => data.length).map(([name, data]) => [name, data.join(",")])),
});
/// Whether there is data in the form, but none for this type of IOC
function notChosen(name) {
  const { names, by } = wholeChoice();
  return names.length > 0 && !by[name].length;
}
const listFields = (fields) => $("known-fields").replaceChildren(...Object.entries(fields).map(([name, type]) => el("option", { value: name }, type)));

/// Look up the fields of the chosen data. Searches work without it.
async function loadFields() {
  const choice = wholeChoice();
  const key = fieldsKey(choice);
  if (!key || known.key === key) return;
  known = { ...NOTHING_KNOWN, key };
  try {
    const reply = await api("fields", dataOf(choice));
    if (known.key !== key) return;
    known = { key, ...reply };
    listFields(known.fields);
    drawFields();
  } catch (error) {
    if (known.key === key) known = NOTHING_KNOWN; // try again next time
    drawFields("The fields could not be looked up. lauger tries again when it searches.");
    throw error;
  }
}

/// The fields in the chosen data that a type of IOC is searched in
function foundFor(type) {
  const names = (known.used[classOf(type)] ?? []).map(({ field }) => field);
  if (classOf(type) !== "hash") return names;
  // A field named after one kind of hash is not searched for the others
  const kinds = ["md5", "sha1", "sha224", "sha256", "sha384", "sha512"];
  return names.filter((name) => {
    const text = name.toLowerCase().replace(/[_-]/g, "");
    return text.includes(type) || !kinds.some((kind) => text.includes(kind));
  });
}

/// How the fields differ from what lauger finds by itself, or "" if they don't
function rulesText(rules) {
  return Object.entries(CLASSES).flatMap(([name, title]) => {
    const { add, leave_out } = rules[name];
    const text = [add.length && `plus ${add.join(", ")}`, leave_out.length && `without ${leave_out.join(", ")}`].filter(Boolean).join(", ");
    return text ? [`${title}: ${text}.`] : [];
  }).join(" ");
}

/// The fields in the search form, and what else is set there, because that can be closed
function drawFields(problem) {
  const lines = typesInUse().map((name) => {
    const title = CLASSES[name];
    const found = known.used[name] ?? [];
    const names = found.slice(0, 4).map(({ field }) => field).join(", ");
    return el("p", { data: { tip: found.length > 4 ? found.map(({ field }) => field).join("\n") : "" } }, el("span", { className: "key" }, title), " ",
      found.length ? el("span", { className: "mono" }, names, found.length > 4 && ` and ${found.length - 4} more`)
        : notChosen(name) ? el("span", { className: askedFor[name] ? "r-partial" : "hint" }, "no data chosen")
        : el("span", { className: "r-partial" }, "no fields for these in the chosen data"));
  });
  const own = rulesText(rules);
  $("fields").replaceChildren(...(known.fields ? lines
    : [el("p", { className: "hint" }, problem ?? (picked.size || used.size ? "Looking up the fields." : "Choose data first."))]),
  own && el("p", { className: "hint" }, `Changed for this search. ${own}`));
  drawOptions();
}

function drawOptions() {
  const set = [rulesText(rules) && "fields changed", searchFilters.length && plural(searchFilters.length, "filter"), $("message").checked && "raw message text"].filter(Boolean);
  $("options-set").textContent = set.length ? `: ${set.join(", ")}` : "";
}

/// Change the fields for the whole search. Templates stay as they are.
function openRules() {
  const { names, by, fields } = wholeChoice();
  const draft = structuredClone(fields);
  const about = { ...known };
  let timer;
  const look = () => {
    editor.update(names.join(","), draft);
    if (names.length) api("fields", dataOf({ names, by, fields: draft })).then((reply) => { Object.assign(about, reply); listFields(reply.fields); editor.draw(); }).catch(() => {});
  };
  const editor = coverageView({ about: () => about, changed: () => { clearTimeout(timer); timer = setTimeout(look, 500); } }, () => ({ types: typesInUse(), by }));
  const done = el("button", { type: "button", className: "primary" }, icon("check"), "Use these fields");
  const problem = el("p", { className: "r-bad", role: "alert", hidden: true });
  done.addEventListener("click", async () => {
    editor.finish();
    clearTimeout(timer);
    const before = rules;
    rules = rulesOver(draft, usedTemplates(), [...picked]);
    done.disabled = true;
    problem.hidden = true;
    try {
      // The server checks the names, and finds what the patterns match
      await loadFields();
      $("dialog").close();
      drawTargets();
      iocsChanged();
    } catch (error) {
      rules = before;
      problem.textContent = `${upper(error.message)}.`;
      problem.hidden = false;
      loadFields().catch(() => {});
    }
    done.disabled = false;
  });
  openDialog("Fields to search",
    el("p", { className: "sub" }, "For this search only."),
    editor.node, problem,
    el("p", { className: "buttons" }, done, iconButton("rotate-ccw", "Back to what lauger finds", () => { Object.assign(draft, noRules()); look(); })));
  $("dialog").classList.add("wide");
  look();
}

/// Let the analyst choose which fields to search for one IOC, or for all of its type.
function openFields(row) {
  const { ioc, ioc_type } = row.found;
  const type = TYPES[bareType(row.found)];
  let standard = foundFor(ioc_type);
  const wide = row.found.fields.includes("*");
  const own = row.found.fields.filter((name) => name !== "*");
  const chosen = new Set(wide ? [...standard, ...own] : own);
  const names = [...new Set([...standard, ...own])];
  const list = el("div", { className: "choices" });
  const add = el("input", { type: "text", placeholder: "Add a field", ariaLabel: "Add a field", autocomplete: "off", spellcheck: false });
  add.setAttribute("list", "known-fields");
  const all = el("input", { type: "checkbox" });
  const done = el("button", { type: "button", className: "primary" }, icon("check"), "Use these fields");
  const draw = () => {
    list.replaceChildren(...names.map((name) => el("label", { className: "check" },
      el("input", { type: "checkbox", checked: chosen.has(name), onchange: (event) => {
        if (event.target.checked) chosen.add(name); else chosen.delete(name);
        done.disabled = !chosen.size;
      } }),
      el("span", { className: "mono" }, name),
      known.fields && !known.fields[name] && el("span", { className: "hint" }, "not in the chosen data"))));
    done.disabled = !chosen.size;
  };
  const addField = () => {
    const name = add.value.trim();
    if (!name) return;
    if (!names.includes(name)) names.push(name);
    chosen.add(name);
    add.value = "";
    draw();
  };
  add.addEventListener("keydown", (event) => { if (event.key === "Enter") { event.preventDefault(); addField(); } });
  done.addEventListener("click", () => {
    addField();
    // With all of them and more, indices added later keep being searched by their own fields
    const all_found = standard.every((name) => chosen.has(name));
    const extra = [...chosen].filter((name) => !standard.includes(name));
    const same = all_found && !extra.length;
    const rows = all.checked ? iocRows().filter((other) => other.found && bareType(other.found) === bareType(row.found)) : [row];
    for (const other of rows) other.chosen.fields = same ? null : all_found && standard.length ? ["*", ...extra] : [...chosen];
    $("dialog").close();
    iocsChanged();
  });
  draw();
  openDialog(`Fields to search for ${bare(ioc)}`,
    el("p", { className: "sub" }, "For this IOC only."),
    list,
    el("p", { className: "row" }, add, iconButton("plus", "Add this field", addField)),
    el("label", { className: "check" }, all, el("span", {}, `Use for every ${type} in the table`)),
    el("p", { className: "buttons" }, done,
      iconButton("rotate-ccw", "Back to what lauger finds", () => { chosen.clear(); standard.forEach((name) => chosen.add(name)); draw(); })));
  loadFields().then(() => {
    // The dialog can open before the fields are known
    const now = foundFor(ioc_type);
    if (now.join() === standard.join()) return draw();
    standard = now;
    for (const name of now) {
      if (!names.includes(name)) names.push(name);
      if (wide) chosen.add(name);
    }
    draw();
  }).catch(() => {});
}

function openDialog(title, ...content) {
  $("dialog").classList.remove("wide");
  $("dialog").replaceChildren(el("div", { className: "head" }, el("h2", {}, title),
    iconButton("x", "Close", () => $("dialog").close())), ...content);
  $("dialog").showModal();
}

// ---- Filters, as in Kibana ----

const OPERATORS = { is: "is", is_not: "is not", exists: "exists", not_exists: "does not exist" };
const hasValues = (operator) => operator === "is" || operator === "is_not";
function filterText({ field, operator, values = [] }) {
  if (!hasValues(operator)) return `${field} ${OPERATORS[operator]}`;
  return `${field} ${OPERATORS[operator]}${values.length > 1 ? " one of" : ""} ${values.join(", ")}`;
}
const sameFilter = (a) => (b) => filterText(a) === filterText(b);

/// A row of filter pills, with a form to add or change one. Changes the list it is given.
function filterBar(filters, changed) {
  const bar = el("div", { className: "filters" });
  let editing = null; // the position of the filter in the form
  const draw = () => {
    const pills = filters.map((filter, i) => el("span", { className: filter.operator.includes("not") ? "pill not" : "pill" },
      el("button", { type: "button", data: { tip: "Change this filter" }, onclick: () => { editing = i; draw(); } }, filterText(filter)),
      iconButton("x", "Remove this filter", () => {
        filters.splice(i, 1);
        editing = null;
        draw();
        changed();
      }, { label: `Remove ${filterText(filter)}` })));
    const add = iconButton("funnel-plus", "Add a filter", () => { editing = filters.length; draw(); });
    bar.replaceChildren(...pills, ...(editing === null ? [add] : [form(filters[editing])]));
    if (editing !== null) bar.querySelector("input").focus();
  };
  const form = (filter = { field: "", operator: "is", values: [] }) => {
    const field = el("input", { type: "text", value: filter.field, placeholder: "Field, such as host.name", ariaLabel: "Field", autocomplete: "off", spellcheck: false });
    field.setAttribute("list", "known-fields");
    const operator = el("select", { ariaLabel: "Operator" }, Object.entries(OPERATORS).map(([value, label]) => el("option", { value }, label)));
    operator.value = filter.operator;
    const values = el("input", { type: "text", value: filter.values.join(", "), placeholder: "Value, or several with commas", ariaLabel: "Value", autocomplete: "off", spellcheck: false });
    const unknown = el("span", { className: "r-partial" });
    const check = () => {
      values.hidden = !hasValues(operator.value);
      const name = field.value.trim();
      unknown.textContent = name && known.fields && !known.fields[name] ? "This field is not in the chosen data." : "";
    };
    const save = () => {
      const next = {
        field: field.value.trim(), operator: operator.value,
        values: hasValues(operator.value) ? values.value.split(",").map((value) => value.trim()).filter(Boolean) : [],
      };
      if (!next.field) return field.focus();
      if (hasValues(next.operator) && !next.values.length) return values.focus();
      filters[editing] = next;
      editing = null;
      draw();
      changed();
    };
    const cancel = () => { editing = null; draw(); };
    const node = el("span", { className: "edit" }, field, operator, values,
      iconButton("check", "Apply this filter", save), iconButton("x", "Cancel", cancel), unknown);
    node.addEventListener("input", check);
    node.addEventListener("keydown", (event) => {
      if (event.key === "Enter" && event.target.tagName !== "BUTTON") { event.preventDefault(); save(); }
      if (event.key === "Escape") cancel();
    });
    loadFields().then(check).catch(() => {});
    check();
    return node;
  };
  draw();
  bar.draw = draw;
  bar.editing = () => editing !== null;
  return bar;
}

const searchFilters = [];
const searchFilterBar = filterBar(searchFilters, () => drawOptions());
$("filters").append(searchFilterBar);

function drawRange() {
  $("days").hidden = $("range").value !== "days";
  $("dates").hidden = $("range").value !== "dates";
  $("dates-zone").textContent = zoneName();
  const days = Number($("range").value === "days" ? $("days").value : $("range").value);
  const start = new Date(Date.now() - days * 86_400_000);
  $("range-hint").textContent = days >= 1 && !isNaN(start) ? `From ${clock(`${utcDay(start)}T00:00Z`).slice(0, 16)} ${zoneName()} until now.` : "";
}

function readRange() {
  const choice = $("range").value;
  if (choice !== "dates") return { last: `${choice === "days" ? $("days").value : choice}d` };
  if (!$("from").value) throw new Error("Choose a start.");
  const at = (id) => fromInput($(id).value);
  const range = { from: new Date(at("from")).toISOString() };
  if ($("to").value && at("to") < Date.now()) range.to = new Date(at("to")).toISOString();
  return range;
}

/// Fill in the form from the open search, to change it and search again.
function searchAgain(moreFilters = []) {
  // Older searches list all the fields that lauger used then. Now it finds them.
  const automatic = ({ fields, automatic_fields }) => automatic_fields || (search.report && !search.report.fields && fields.length > 4);
  $("iocs").replaceChildren(...search.iocs.map(({ ioc, ioc_type, comment, ...row }) => iocRow({
    ioc: bare(ioc), comment, fields: automatic(row) ? null : row.fields,
    match: { "domain+exact": "exact", "domain+subdomains": "subdomains" }[ioc_type] ?? "",
  })));
  iocsChanged();
  $("search-name").value = search.name ?? "";
  $("pasted").textContent = "";
  // The form may not have been open yet
  const choose = () => { chooseAs(search); drawTargets(); };
  chosenFor = true;
  choose();
  if (search.templates.length && !templates.length) loadTemplates().then(choose).catch(showError);
  $("range").value = "dates";
  const minute = 60_000;
  $("from").value = toInput(Date.parse(search.from));
  $("to").value = toInput(Math.ceil(Date.parse(search.to) / minute) * minute);
  $("message").checked = search.search_message;
  const filters = [...search.filters];
  for (const filter of moreFilters) if (!filters.some(sameFilter(filter))) filters.push(filter);
  searchFilters.splice(0, Infinity, ...structuredClone(filters));
  searchFilterBar.draw();
  drawRange();
  drawOptions();
  location.hash = "#/new";
  window.scrollTo(0, 0);
}

const pasteHint = $("pasted").textContent;
/// Make the search. Its page then shows what it covers, and starts it.
async function createSearch() {
  if (!$("raw").hidden && $("find").value.trim()) addTyped();
  if (iocRecords().every(isBlank)) throw new Error("Add at least one IOC.");
  if (searchFilterBar.editing()) {
    $("options").open = true;
    throw new Error("Apply or cancel the filter you are adding.");
  }
  clearTimeout(checkTimer);
  const problems = await checkIocs();
  if (problems === null) throw new Error("The IOC table changed just now. Try again.");
  if (problems) {
    iocRows().find((row) => row.className === "bad")?.scrollIntoView({ block: "nearest" });
    throw new Error("Fix or remove the IOC rows marked in red.");
  }
  if (!picked.size && !used.size) throw new Error(templates.length ? "Choose at least one template, or show the data streams and indices." : "Choose some data: make a template, or show the data streams and indices.");
  const search = await api("searches", {
    name: $("search-name").value, target: [...picked].join(","), templates: usedTemplates().map(({ id, version }) => ({ id, version })), iocs: iocRecords().filter((row) => !isBlank(row)), filters: searchFilters,
    fields: rules, search_message: $("message").checked, ...readRange(),
  }).catch(async (error) => {
    // A template may have changed or gone since. Show it as it is now.
    if (used.size) await loadTemplates().then(drawTargets, () => {});
    throw error;
  });
  await joinInvestigation(search.id);
  past.clear(); // these have an earlier search now
  // Yesterday's IOCs and filters must not slip into the next search. The data and the
  // range stay, and "Search again" brings everything back.
  $("iocs").replaceChildren();
  $("search-name").value = "";
  $("pasted").textContent = pasteHint;
  $("message").checked = false;
  searchFilters.splice(0, Infinity);
  searchFilterBar.draw();
  drawOptions();
  location.hash = `#/search/${search.id}`;
}

// ---- One search ----

let search = null;
let drawn = "";
let choices = {}; // tier -> true to search it
let gapsOpen = false;
let shardsOpen = null; // until someone chooses, only open if a shard failed
let fieldsOpen = false;
let earlierOpen = false;

const parts = { head: el("div"), part: el("div"), notes: el("div"), choose: el("div"), report: el("div"), events: el("div") };

function drawSearch(latest) {
  // Leave the page alone when nothing changed, so it can be read and clicked
  const text = JSON.stringify(latest);
  if (text === drawn) return;
  const newState = !search || search.id !== latest.id || search.state !== latest.state || search.name !== latest.name || !search.plan !== !latest.plan;
  drawn = text;
  if (tipFor) setTimeout(() => { if (tipFor && !tipFor.isConnected) hideTip(); });
  search = latest;
  const order = ({ tier }) => TIERS.indexOf(tier.split("+")[0]);
  for (const part of [search.plan, search.report]) part?.tiers?.sort((a, b) => order(a) - order(b));
  if (newState) {
    drawHead();
    drawChoices();
  }
  drawReport();
  drawTitle();
  if (newState) checkNews();
}

const downloadLink = (name, tip, href = "") =>
  el("a", { href, download: "", className: "button icon-only", ariaLabel: tip, data: { tip } }, icon(name));

function drawHead() {
  const link = (path, name, tip) => downloadLink(name, tip, `/api/searches/${search.id}/${path}`);
  const stop = el("button", {
    onclick: () => act(stop, async () => {
      await api(`searches/${search.id}/stop`, {});
      stop.replaceChildren(icon("square"), "Stopping");
      await refresh();
    }),
  }, icon("square"), "Stop");
  const ways = waysToSearchAgain(search);
  const begun = !["planning", "ready"].includes(search.state);
  const again = el("button", {
    className: ways.includes("rest") ? "primary" : "",
    data: { tip: ways.length > 1 ? "" : "Opens the form, filled in from this search" },
    onclick: () => (ways.length > 1 ? openAgain(ways) : searchAgain()),
  }, icon(begun ? "repeat" : "pencil"), begun ? "Search again" : "Change search");
  const query = el("button", { type: "button", onclick: () => act(query, openQuery) }, icon("code"), "Show query");
  const more = menuButton("More", [
    search.report?.results && !ACTIVE.includes(search.state) && el("button", { type: "button", onclick: openSummary }, icon("copy"), "Summary for a ticket"),
    waysToSearchAgain(search).includes("now") && el("button", { type: "button", onclick: openReminder }, icon("clock"), "Remind me to search again"),
    query,
    search.report?.results && el("a", { href: `/api/searches/${search.id}/file`, download: "", className: "button" }, icon("file-down"), "Download results file"),
    admin && el("a", { href: `#/admin/audit/${search.id}`, className: "button" }, icon("shield"), "Audit log"),
    canDelete(search) && el("button", { type: "button", className: "danger", onclick: () => askToDelete(search, () => { forgetList(); location.hash = "#/searches"; }) }, icon("trash-2"), "Delete"),
  ].filter(Boolean));
  parts.head.replaceChildren(
    el("div", { className: "head" },
      el("div", {},
        el("h1", { className: search.name ? "" : "untitled" }, searchName(search), " ", search.yours !== false && iconButton("pencil", "Rename", () => renameSearch(search))),
        search.templates.length > 0 && el("div", { className: "from" }, [...Map.groupBy(search.templates, ({ type }) => type)].map(([type, all]) =>
          el("span", {}, type ? typeBadge(type) : icon("bookmark"), el("span", {}, all.flatMap(({ id, version, name }, i) => [i > 0 && ", ",
            el("a", { href: `#/template/${id}`, data: { tip: `Version ${version}. The search keeps its own copy.` } }, name)]))))),
        el("p", { className: "sub mono", data: { tip: search.target.replaceAll(",", "\n") } }, targetName(search.target)),
        el("p", { className: "sub" },
          `${plural(search.ioc_count, "IOC")}, ${clock(search.from).slice(0, 16)} to ${clock(search.to).slice(0, 16)} ${zoneName()}`, ...(search.owner ? [", by ", person(search.owner)] : []), ". ",
          el("strong", {}, stateMark(search)), " ", search.report?.tiers?.length > 0 && tierMarks({ tiers: tiersOf(search.report), left_out: search.report.left_out })),
        reminderLine(search), hereToo()),
      el("div", { className: "buttons" },
        ACTIVE.includes(search.state) && (search.yours !== false ? stop
          : admin && el("button", { onclick: () => askToStop(search, refresh) }, icon("square"), "Stop as admin")),
        again,
        followButton(search),
        investigationButton(search),
        search.report?.results && link("events.csv", "file-spreadsheet", "Download events (CSV)"),
        more)));
}

/// Only for people, so it can change at any time.
function renameSearch({ id, name }) {
  const input = el("input", { type: "text", maxLength: 100, value: name ?? "", placeholder: "Untitled", autocomplete: "off" });
  formDialog("Rename this search", "Save", "check", [labelled("Name", input)], async () => {
    const saved = await api(`searches/${id}/name`, { name: input.value });
    if (search?.id !== id) return;
    search.name = saved.name;
    forgetList();
    drawHead();
    drawTitle();
  });
}

/// The ways to search again that work for this search, the one that reads least first:
/// "rest" goes on with it, "now" repeats it up to now without what has not changed, and
/// "change" fills in the form.
function waysToSearchAgain(search) {
  const ended = ["stopped", "partial", "complete", "failed"].includes(search.state);
  return [
    ended && search.state !== "complete" && search.can_start !== false && !nothingLeft(search) && "rest",
    ended && search.can_read !== false && "now",
    "change",
  ].filter(Boolean);
}

/// Choose how to search again. Each way says what it reads.
function openAgain(ways) {
  const { id, report, can_start } = search;
  const others = can_start === false && !report?.outdated;
  const problem = el("p", { className: "r-bad", role: "alert", hidden: true });
  // Errors go in the dialog, because it covers the usual place
  const run = async (button, work) => {
    button.disabled = true;
    problem.hidden = true;
    try {
      await work();
      $("dialog").close();
    } catch (error) {
      problem.textContent = `${upper(error.message)}.`;
      problem.hidden = false;
    }
    button.disabled = false;
  };
  const { done, total } = report?.progress ?? {};
  const left = report?.not_searched_count ? `: ${plural(report.not_searched_count, "part")}`
    : total > done ? `: ${count(total - done)} of ${plural(total, "index", "indices")}` : "";
  const now = el("button", { type: "button", className: ways[0] === "now" ? "primary" : "", onclick: () => run(now, async () => {
    const made = await api(`searches/${id}/again`, {});
    location.hash = `#/search/${made.id}`;
  }) }, icon("search-check"), "Search up to now");
  const change = el("button", { type: "button", onclick: () => { $("dialog").close(); searchAgain(); } }, icon("pencil"), "Fill in the form");
  const way = {
    rest: () => ["Only the rest", `Same dates. Searches only what is missing${left}.`, startPanel(run)],
    now: () => ["Up to now", others
      ? "A new search of your own, with your access. Skips data that has not changed."
      : "A new search for the same. Skips data that has not changed.", [now]],
    change: () => ["With changes", "Opens the form, filled in from this search. Searches everything again.", [change]],
  };
  openDialog("Search again", problem, ...ways.map((name) => {
    const [title, text, content] = way[name]();
    return el("section", { className: "way" }, el("h3", {}, title), el("p", { className: "sub" }, text), ...content);
  }));
}

/// The search as one request, for those who want to check it or run it in Kibana
async function openQuery() {
  const { request, body } = await api(`searches/${search.id}/query`);
  const text = `${request}\n${JSON.stringify(body, null, 2)}`;
  openDialog("Elasticsearch query",
    el("p", { className: "sub" }, "Paste it into Dev Tools in Kibana. lauger runs it in smaller pieces."),
    codeBlock(text));
}

/// Code with a copy button in its corner
function codeBlock(text) {
  const code = el("pre", { tabIndex: 0 }, text);
  const status = el("span", { role: "status" });
  const block = el("div", { className: "code" }, code,
    el("div", { className: "copy" }, status, iconButton("copy", "Copy", async () => {
        try {
          await navigator.clipboard.writeText(text);
          status.textContent = "Copied";
        } catch {
          getSelection().selectAllChildren(code);
          // The older way works where a browser refuses the first one
          const copied = document.execCommand("copy");
          if (copied) getSelection().removeAllRanges();
          status.textContent = copied ? "Copied" : "Press Ctrl+C to copy";
        }
        block.classList.add("copied");
        clearTimeout(timer);
        timer = setTimeout(() => { status.textContent = ""; block.classList.remove("copied"); }, 2500);
      })));
  let timer;
  return block;
}


/// The tiers left to search. An index can be spread over two, such as cold+frozen.
function planTiers() {
  const names = new Set((search.plan?.left ?? search.plan)?.tiers.flatMap(({ tier }) => tier.split("+")));
  return TIERS.filter((tier) => names.has(tier));
}

const isOut = (tier) => tier.split("+").some((name) => choices[name] === false);

function tierClass(tier) {
  const names = tier.split("+").filter((name) => TIERS.includes(name));
  return names.at(-1) ?? "other";
}
const tierName = (tier) => el("span", { className: `tier ${tierClass(tier)}` }, tier);

/// One band per tier, as wide as its share of the data (or of the indices, if
/// sizes are not known any more). Each band is split into
/// what was searched, what was not, and what is still to do.
function core(tiers, split) {
  const all = tiers.reduce((sum, tier) => sum + tier.bytes, 0) || 1;
  return el("div", { className: "core", ariaHidden: "true" }, tiers.map((tier) => {
    const band = el("span", { className: tierClass(tier.tier) }, split(tier).map(([className, share]) => {
      const part = el("i", { className });
      part.style.flex = `${share} 1 0`;
      return part;
    }));
    band.style.flex = `${tier.bytes / all} 1 0`;
    return band;
  }));
}

/// An hour in UTC
const hour = (n) => `${String(n).padStart(2, "0")}:00`;

/// A search can be partial with everything searched, for example when the data has
/// no fields for an IOC. Searching again would not change that.
function nothingLeft({ state, report }) {
  return state === "partial" && report && !report.not_searched_count && report.undated_events != null
    && report.progress.done === report.progress.total;
}

/// Before a search starts, what it covers and what to leave out. To search again later,
/// that is in a dialog.
function drawChoices() {
  parts.choose.replaceChildren();
  if (search.state !== "ready" || search.can_start === false) return;
  const { common = [] } = search;
  if (common.length) {
    parts.choose.append(el("div", { className: "notice warn" },
      el("p", {}, el("strong", {}, `${plural(common.length, "IOC is", "IOCs are")} very common. `), "Expect many matches."),
      ...common.slice(0, 5).map(({ ioc, common: { value, what } }) => el("p", {}, el("span", { className: "mono" }, bare(ioc)), `: ${what}${bare(ioc) === bare(value) ? "" : ` (${value})`}`)),
      common.length > 5 && el("p", {}, `And ${count(common.length - 5)} more.`)));
  }
  parts.choose.append(...startPanel(act));
}

/// `run` does what a button starts, and shows any error.
function startPanel(run) {
  const { plan, state } = search;
  const out = [];
  const before = search.report?.tiers ?? [];
  const asked = new Set(before.flatMap((t) => t.tier.split("+")));
  const excluded = new Set(before.filter((t) => t.excluded).flatMap((t) => t.tier.split("+")));
  const ask = plan?.needs_choice ?? [];
  // Gaps by choice come last in this list
  const onlyExcluded = state === "partial" && search.report?.not_searched?.[0]?.reason === "excluded" && search.report.undated_events != null;
  // Heavy tiers are left out until the analyst ticks them once. After that, keep the last choice.
  choices = Object.fromEntries(planTiers().map((tier) =>
    [tier, asked.has(tier) ? !excluded.has(tier) : !ask.includes(tier)]));

  const start = el("button", {
    className: "primary",
    onclick: () => run(start, async () => {
      const tiers = Object.fromEntries(
        Object.entries(choices).map(([tier, search]) => [tier, search ? "search" : "exclude"]));
      await api(`searches/${search.id}/start`, { tiers });
      await refresh();
    }),
  }, icon("play"), state === "ready" ? "Start search" : "Search the rest");
  const picture = el("div");
  const warning = el("p");
  // What an earlier search covered is not searched again
  const { left = plan } = plan ?? {};
  const leftOn = (name) => left.tiers.find(({ tier }) => tier === name) ?? { indices: 0, events: 0, bytes: 0 };
  const draw = () => {
    const excludedNow = left.tiers.filter(({ tier }) => isOut(tier));
    const add = (tiers, name) => tiers.reduce((total, tier) => total + (tier[name] ?? 0), 0);
    const sum = (tiers) => sizeOf({ bytes: add(tiers, "bytes"), unsized_indices: add(tiers, "unsized_indices") });
    const share = shareOf(plan);
    picture.replaceChildren(core(plan.tiers.map((tier) => ({ ...tier, bytes: share(tier) })), ({ tier, bytes }) =>
      [["todo", bytes - share(leftOn(tier))], [isOut(tier) ? "out" : "", share(leftOn(tier))]].filter(([, share]) => share || !bytes)));
    warning.textContent = excludedNow.length
      ? `Leaves out ${listed(excludedNow.map(({ tier }) => tier))}${sum(excludedNow) === "unknown" ? "" : ` (${sum(excludedNow)})`}.`
      : state !== "ready" || !plan.earlier?.indices ? ""
      : left.total.indices ? "Only data that is new or has changed."
      : "Nothing new to search. Start it to get the results up to now.";
    const { frozen_hours: hours } = search;
    if (hours && choices.frozen && leftOn("frozen").indices) warning.textContent += ` Frozen is only searched from ${hour(hours.from)} to ${hour(hours.to)} UTC.`;
    for (const [row, input] of boxes) input.checked = !isOut(row);
    // Without one of the excluded tiers, there would be nothing to do
    const idle = onlyExcluded && ![...excluded].some((tier) => choices[tier]);
    if (idle) warning.textContent = `Tick ${listed([...excluded])} to search it too.`;
    start.disabled = plan.total.indices === 0 || excludedNow.length === plan.tiers.length || idle;
  };
  // One for each row of tiers. A row can be two of them, such as cold+frozen.
  const boxes = new Map();
  const box = (row, name) => {
    const tiers = row.split("+").filter((tier) => tier in choices);
    if (!tiers.length) return name;
    const input = el("input", { type: "checkbox", ariaLabel: `Search ${row}`, onchange: () => {
      if (input.checked) tiers.forEach((tier) => { choices[tier] = true; }); else choices[tiers.at(-1)] = false;
      draw();
    } });
    boxes.set(row, input);
    return el("label", { className: "check" }, input, name, tiers.some((tier) => ask.includes(tier)) && el("span", { className: "hint" }, "slow and heavy"));
  };

  if (!plan) return [start];
  const { total } = plan;
  if (state !== "ready") {
    out.push(el("div", { className: "notice buttons" }, planTiers().map((tier) => box(tier, el("span", {}, `Search ${tier}`))), start), warning);
  } else {
    const cells = (t) => [count(t.indices), count(t.events), sizeOf(t)].map((text) => num(text));
    const fields = fieldsFound(plan.fields, true);
    out.push(
      el("h2", {}, "Coverage"),
      picture,
      plan.earlier?.indices
        ? table(["Tier", num("Indices", "th"), num("Not changed", "th"), num("To search", "th"), num("Events to search", "th"), num("Size to search", "th")],
          [...plan.tiers.map((t) => [box(t.tier, tierName(t.tier)), t, leftOn(t.tier)]), ["Total", total, left.total]].map(([name, all, t]) =>
            [name, num(count(all.indices)), num(count(all.indices - t.indices)), ...cells(t)]))
        : table(["Tier", num("Indices", "th"), num("Events in range", "th"), num("Size", "th")],
          [...plan.tiers.map((t) => [box(t.tier, tierName(t.tier)), ...cells(t)]), ["Total", ...cells(total)]]),
      ...quietData(plan.quiet),
      ...fields,
      el("div", { className: "actions" }, start, warning));
  }
  draw();
  return out;
}

/// How wide a tier is in the picture: its size, or its events if some sizes are not known
const shareOf = (plan) => (plan.total.unsized_indices ? ({ events }) => events : ({ bytes }) => bytes);

/// The size of a tier. Another cluster doesn't say how large its indices are.
function sizeOf({ bytes, unsized_indices: unknown }) {
  if (!unknown) return size(bytes);
  return bytes ? `over ${size(bytes)}` : "unknown";
}

/// Data without any events in part of the range, which no search can say anything about
function quietData(quiet, was = null) {
  if (!quiet?.count) return [];
  const details = el("details", { open: was?.open ?? false }, el("summary", {}, `No events for part of the range: ${count(quiet.with_holes)} of ${plural(quiet.data, "source", "sources")}`),
    table(["Data", "No events from (UTC)", "To (UTC)"], quiet.holes.map(({ data, from, to }) => [mono(data), minute(from), minute(to)])),
    quiet.holes.length < quiet.count && el("p", { className: "sub" }, `The longest ${count(quiet.holes.length)} of ${count(quiet.count)}.`));
  if (was) details.ontoggle = () => { was.open = details.open; };
  return [details];
}
const quietShown = { open: false };

/// Which fields were found for each type of IOC, and in how much of the data
function fieldsFound(found, before = false) {
  if (!found?.types.length) return [];
  // Reports from before each type had its own data don't have "indices" for it
  const rows = found.types.map(({ ioc_type, asked, fields, not_searchable, indices: total = found.indices, indices_without, without, without_count }) => {
    if (search.not_chosen?.includes(classOf(ioc_type))) return [TYPES[ioc_type], el("td", { className: "r-partial" }, "Not searched: no data chosen"), ""];
    const shown = fields.slice(0, 6).flatMap(({ field, indices }, i) =>
      [i > 0 && ", ", el("span", { className: "mono" }, field), indices < total && el("span", { className: "hint" }, ` in ${count(indices)}`)]);
    const all = fields.map(({ field, type, indices }) => `${field} (${type}): ${plural(indices, "index", "indices")}`).join("\n");
    const bad = not_searchable.slice(0, 3).map(({ detail, indices }) => el("span", { className: "why wide-why r-bad" }, `Can't be searched in ${plural(indices, "index", "indices")}: ${detail}`));
    const names = without.slice(0, 3).join(", ");
    const none = indices_without > 0 && el("span", { className: "why wide-why" }, `${names}${without_count > 3 ? ` and ${count(without_count - 3)} more` : ""}`);
    return [
      el("td", {}, TYPES[ioc_type], asked.join() !== "*" && el("span", { className: "why" }, fieldsText({ fields: asked }))),
      el("td", { data: { tip: all } }, fields.length ? shown : el("span", { className: "r-partial" }, "None"), fields.length > 6 && ` and ${fields.length - 6} more`, bad),
      el("td", { data: { tip: without.join("\n") } }, indices_without ? `${count(indices_without)} of ${plural(total, "index", "indices")}` : "None", none),
    ];
  });
  const suggested = Object.values(found.suggested).flat().map(({ field }) => field);
  const notes = [
    found.missing.length && el("p", { className: "r-partial" }, `Not in any index: ${found.missing.join(", ")}. Check the spelling.`),
    found.unread > 0 && el("p", { className: "r-partial" }, `The fields of ${plural(found.unread, "index", "indices")} could not be read yet.`),
    before && suggested.length > 0 && el("p", { className: "sub", data: { tip: suggested.join("\n") } }, `Not searched, but may hold IOCs: ${suggested.slice(0, 6).join(", ")}${suggested.length > 6 ? ` and ${suggested.length - 6} more` : ""}.`),
  ].filter(Boolean);
  return [
    before ? el("div", { className: "head" }, el("h2", {}, "Fields"), iconButton("pencil", "Change fields", () => { searchAgain(); openRules(); }))
      : el("h2", {}, "Fields"),
    table(["IOC type", "Fields", "Missing from"], rows),
    ...(notes.length ? [el("div", { className: "field-notes" }, notes)] : []),
  ];
}

// Why an IOC was not searched for everywhere. Red is for what went wrong, amber
// for what was left out by choice or is not in the data.
const REASONS = {
  "timed out": "some requests timed out", failed: "some requests failed",
  "not searchable": "some fields can't be searched", "not checked": "events without a time were not checked",
  excluded: "excluded by choice", "limited by a role": "a role hides some events or fields",
  unmapped: "the data has no fields for it", "no @timestamp": "a match has no @timestamp",
  "older version": "an older lauger missed some ways to log this", "not chosen": "no data was chosen for this type",
};
const WENT_WRONG = ["timed out", "failed", "not searchable", "not checked"];

/// Why there may be more for an IOC, or "" if there is no more to say than its tiers do
const whyIncomplete = ({ reasons, left_out }) =>
  (left_out ? "" : (reasons ?? []).map((reason) => REASONS[reason] ?? reason).join("; "));

function resultCell(row) {
  const { result, reasons, left_out } = row;
  // Still running, so this is no cause for concern yet
  if (search.state === "searching" && result === "partial") return el("td", { className: "r-wait" }, resultText(row));
  if (left_out) return el("td", { className: result === "match" ? "r-match" : "r-none" }, resultText(row), " ", tierMarks({ tiers: tiersOf(search.report), left_out }));
  // Searches from before reasons were saved don't have them
  const wrong = reasons ? reasons.some((reason) => WENT_WRONG.includes(reason)) : search.state === "failed";
  const kind = { match: "r-match", "no match": "r-none" }[result] ?? (wrong ? "r-bad" : "r-partial");
  const why = whyIncomplete(row);
  return el("td", { className: kind }, resultText(row),
    why && el("span", { className: "why" }, result === "match" ? `There may be more: ${why}` : upper(why)));
}

/// What this search took from an earlier one, and why that is right
function comparedWith(earlier) {
  if (!earlier) return [];
  if (earlier.problem) {
    return [el("div", { className: "notice" }, el("p", {}, `Everything is searched again: ${earlier.problem}.`))];
  }
  const link = ({ search, created }) => el("a", { className: "in-text", href: `#/search/${search}` }, created ? `${clock(created)} ${zoneName()}` : search);
  const carriedOn = earlier.owner && el("p", {}, el("strong", {}, "Carries on from "), el("a", { className: "in-text", href: `#/search/${search.earlier}` }, "a search"), " by ", person(earlier.owner), ".");
  const from = earlier.from.flatMap((search, i) => [i > 0 && ", ", link(search), earlier.from.length > 1 && ` (${count(search.indices)})`]);
  const parts = [[earlier.new, "new"], [earlier.changed, "changed, or could have"], [earlier.unfinished, "not finished then"]].filter(([n]) => n);
  const rest = parts.reduce((sum, [n]) => sum + n, 0);
  const details = el("details", { open: earlierOpen, ontoggle: () => { earlierOpen = details.open; } },
    el("summary", {}, "How this is checked"),
    el("p", {}, `An index is skipped only if nothing was written to it since, and its fields${earlier.owner ? "" : ", the user name and the roles"} are the same. Events that arrive late are found.`),
    el("p", {}, "Two changes can go unnoticed: a new script in a runtime field, and a role that shows other events, but as many. Search again, With changes, reads everything."));
  return [el("div", { className: "notice" },
    carriedOn,
    el("p", {}, el("strong", {}, `${count(earlier.indices)} of ${plural(earlier.indices + rest, "index", "indices")} not searched again. `),
      ...(earlier.indices ? ["Not changed since the search of ", ...from, ". "] : []),
      parts.length ? `The rest (${count(rest)}): ${parts.map(([n, what]) => `${count(n)} ${what}`).join("; ")}.` : ""),
    earlier.gone > 0 && el("p", {}, `${plural(earlier.gone, "index", "indices")} of the earlier search ${earlier.gone === 1 ? "has" : "have"} no data in this range any more, and ${earlier.gone === 1 ? "is" : "are"} not covered here.`),
    details)];
}

function drawReport() {
  const { plan, report, state, message } = search;
  const focus = parts.report.contains(document.activeElement) ? document.activeElement.dataset.ioc : null;
  const noDataBefore = plan?.no_data_before ?? report?.no_data_before;
  const out = [];
  const add = (...nodes) => out.push(...nodes);
  const finding = document.activeElement === find;

  if (search.filters.length) {
    add(el("div", { className: "notice" },
      el("p", {}, "Only events that pass these filters:"),
      el("p", { className: "filters" }, search.filters.map((filter) =>
        el("span", { className: "pill" }, el("span", {}, filterText(filter)))))));
  }

  const { stopped_by, low_priority, yours, can_start } = search;
  if (report?.outdated) {
    add(el("div", { className: "notice warn" }, el("p", {}, `An older lauger ran this search, and missed some ways to log these IOCs. ${search.can_read ? "Use Search again to be sure." : ""}`)));
  } else if (yours && !can_start && !["complete", "planning", "waiting", "searching"].includes(state)) {
    add(el("div", { className: "notice" }, el("p", {}, "Made under an old user name. Use Search again for the rest.")));
  }
  if (stopped_by) {
    add(el("div", { className: "notice warn" }, el("p", {}, el("strong", {}, "Stopped by ", person(stopped_by.by), `, an admin, on ${clock(stopped_by.time)} ${zoneName()}. `), stopped_by.reason),
      can_start && el("p", {}, "Use Search again for the rest.")));
  }
  if (low_priority && state !== "complete") {
    add(el("div", { className: "notice" }, el("p", {}, el("strong", {}, "Low priority, set by ", person(low_priority.by), ", an admin. "), low_priority.reason),
      el("p", {}, "Other searches go first.")));
  }
  if (search.rests_until != null) {
    add(el("div", { className: "notice" }, el("p", {}, el("strong", {}, `Waiting until ${hour(search.rests_until)} UTC. `), "Only frozen data is left. The search goes on by itself.")));
  }
  add(...expiryNotices(search));
  if (search.not_chosen?.length) {
    const names = listed(search.not_chosen.map((name) => CLASS_NAMES[name]));
    add(el("div", { className: "notice warn not-chosen" }, el("p", {}, search.not_chosen.map((name) => typeBadge(name)), el("strong", {}, state === "ready" ? "Will not be searched." : "Not searched."),
      ` No data was chosen for ${names}: ${count(search.iocs.filter(({ ioc_type }) => search.not_chosen.includes(classOf(ioc_type))).length)} of ${plural(search.ioc_count, "IOC")}.`)));
  }
  const noData = plan?.total.indices === 0;
  if (message && !(noData && state === "ready")) add(el("div", { className: `notice ${state === "failed" ? "bad" : "warn"}` }, errorNodes(message)));
  if (plan?.failed_indices) {
    add(el("div", { className: "notice bad" },
      el("p", {}, `${plural(plan.failed_indices, "index", "indices")} could not be looked up, so ${plan.failed_indices === 1 ? "it is" : "they are"} not searched.`)));
  }
  if (state === "planning") add(el("p", {}, "Looking up indices, tiers and sizes."), el("progress"));
  if (noData) {
    add(el("div", { className: "notice warn" }, el("p", {}, "No data in this time range.")));
  } else if (noDataBefore) {
    add(el("div", { className: "notice warn" },
      el("p", {}, `No data before ${clock(noDataBefore).slice(0, 16)} ${zoneName()}.`)));
  }
  add(...comparedWith(report?.earlier ?? plan?.earlier));
  parts.notes.replaceChildren(...out.splice(0));
  if (report) {
    if (state === "searching") {
      const { done, total } = report.progress;
      add(el("progress", { max: total || 1, value: done }),
        el("p", { className: "sub" }, `${count(done)} of ${plural(total, "index", "indices")} done. ${search.rests_until == null ? timeLeft(report.progress.ends) : ""}You can close this page.`));
    }
    if (["stopped", "failed"].includes(state)) {
      const { done, total } = report.progress;
      add(el("p", { className: "sub" }, total === null ? `${plural(done, "index", "indices")} done before it stopped.`
        : `${count(done)} of ${plural(total, "index", "indices")} done before it stopped.`));
    }
    if (report.results) {
      add(...results(report));
      if (!ACTIVE.includes(state) && report.results.some((row) => row.events_saved)) add(searchAffected.show(`searches/${search.id}/affected`, `${search.id} ${JSON.stringify(report.results)}`));
    }
    else add(el("div", { className: "notice" }, el("p", {}, "You have no access to this data, so the results are hidden. Use Search again to search with your own access.")));
    add(...coverage(report));
  }
  parts.report.replaceChildren(...out);
  if (finding) find.focus();
  if (focus) [...parts.report.querySelectorAll("button")].find((b) => b.dataset.ioc === focus)?.focus();
}

/// "About 12 min left. ", or nothing if it can't be known or took longer than that
function timeLeft(ends) {
  const minutes = ends ? (Date.parse(ends.time) - Date.now()) / 60_000 : -1;
  if (minutes < 0) return "";
  const time = minutes < 1 ? "Less than a minute" : `About ${minutes < 90 ? `${Math.ceil(minutes)} min` : minutes < 2880 ? `${Math.round(minutes / 60)} hours` : `${Math.round(minutes / 1440)} days`}`;
  return `${time} left${ends.without.length ? `, not counting ${listed(ends.without)} data` : ""}. `;
}

const ORDER = { match: 0, partial: 1, "not searched": 2, "no match until": 3, "no match": 4 };
const view = { sort: "result", down: false, result: null };
const find = el("input", { type: "search", placeholder: "Find in results", ariaLabel: "Find in results" });
find.addEventListener("input", () => drawReport());

const COLUMNS = [
  ["result", "Result", (row) => ORDER[resultText(row)] - (row.new_events > 0 ? 0.5 : 0)],
  ["ioc", "IOC", (row) => bare(row.ioc)],
  ["type", "Type", (row) => TYPES[row.ioc_type]],
  ["fields", "Found in", (row) => Object.keys(row.matched_fields).join(", ")],
  ["comment", "Comment", (row) => row.comment],
  ["events", "Events", (row) => row.events],
  ["first", "First match (UTC)", (row) => row.first_match ?? ""],
  ["last", "Last match (UTC)", (row) => row.last_match ?? ""],
];

/// The fields that matched. If none did, say so where the analyst narrowed the search.
function foundIn(row, report) {
  const matched = Object.entries(row.matched_fields).sort(([, a], [, b]) => b - a);
  const total = report.progress.total;
  const without = row.indices_without_fields;
  return el("td", { data: { tip: matched.map(([field, events]) => `${field}: ${plural(events, "saved event")}`).join("\n") || (row.automatic_fields ? "" : row.fields.join("\n")) } },
    matched.length > 0 && el("span", { className: "mono field-names" }, matched.flatMap(([field], i) => [i > 0 && ", ", ...field.split(/(?=\.)/).flatMap((part) => [el("wbr"), part])])),
    !row.automatic_fields && el("span", { className: "why" }, `${report.fields ? fieldsText(row) : `Looked in ${plural(row.fields.length, "field")}`}`),
    without > 0 && el("span", { className: "why" }, `${count(without)} of ${plural(total, "index has", "indices have")} no ${CLASS_WORDS[classOf(row.ioc_type)]} fields`));
}
const CLASS_WORDS = { ip: "IP", domain: "domain", hash: "hash", email: "email address", filename: "file name" };

function results(report) {
  // Searches from before these existed don't have them
  const all = report.results.map((row) => ({ comment: "", fields: [], automatic_fields: true, matched_fields: {}, indices_without_fields: 0, ...row }));
  // By what is shown, because the server says "partial" for several of these
  const texts = unique([...all].sort((a, b) => ORDER[resultText(a)] - ORDER[resultText(b)]).map(resultText));
  const tally = texts.map((name) => [name, all.filter((row) => resultText(row) === name).length]);
  if (!tally.some(([name]) => name === view.result)) view.result = null;
  const text = find.value.trim().toLowerCase();
  const rows = all.filter((row) => (!view.result || resultText(row) === view.result)
    && [row.ioc, row.comment, TYPES[row.ioc_type], ...row.fields, ...Object.keys(row.matched_fields)].some((value) => value.toLowerCase().includes(text)));
  const key = COLUMNS.find(([name]) => name === view.sort)[2];
  rows.sort((a, b) => {
    const [x, y] = [key(a), key(b)];
    return (typeof x === "string" ? x.localeCompare(y) : x - y) * (view.down ? -1 : 1);
  });

  const pick = (name, label) => el("button", {
    type: "button", ariaPressed: String(view.result === name), data: { ioc: `only ${name}` },
    onclick: () => { view.result = name; drawReport(); },
  }, label);
  const shown = COLUMNS.filter(([name]) => name !== "comment" || all.some((row) => row.comment));
  const headings = shown.map(([name, label]) => el("th", {
    className: name === "events" ? "num" : "", ariaSort: view.sort !== name ? "none" : view.down ? "descending" : "ascending",
  }, el("button", { type: "button", data: { ioc: `sort ${name}` }, onclick: () => {
    view.down = view.sort === name && !view.down;
    view.sort = name;
    drawReport();
  } }, zoned(label), view.sort === name && icon(view.down ? "arrow-down" : "arrow-up"))));
  const cells = (row) => ({
    result: resultCell(row),
    ioc: mono(bare(row.ioc)),
    type: TYPES[row.ioc_type],
    fields: foundIn(row, report),
    comment: el("td", { className: "comment" }, row.comment),
    events: num([row.events ? eventCount(row) : "",
      row.new_events > 0 && el("span", { className: "why new" }, `${count(row.new_events)} new`),
      row.events_removed > 0 && el("span", { className: "why" }, `${count(row.events_removed)} expired`)]),
    first: minute(row.first_match),
    last: minute(row.last_match),
  });
  const saved = all.some((row) => row.events_saved);
  return [
    el("h2", {}, "Results"),
    el("div", { className: "tools-row" },
      el("div", { className: "segments" }, pick(null, `All ${all.length}`), tally.map(([name, n]) => pick(name, `${n} ${name}`))),
      find, saved && iconButton("list", "Show all matching events", () => openEvents(null), { data: { ioc: "all events" } })),
    rows.length ? table([...headings, actionsHead()], rows.map((row) => {
      const line = cells(row);
      return [...shown.map(([name]) => line[name]),
        el("td", { className: "tools" }, row.events_saved > 0 && iconButton("list", "Show matching events", () => openEvents(row), { data: { ioc: row.ioc }, label: `Show events matching ${row.ioc}` }),
          search.kibana && row.first_match && kibanaButton(row),
          el("a", { href: historyLink(row), className: "button icon-only", ariaLabel: `Every search for ${row.ioc}`, data: { tip: "Every search for this IOC" } }, icon("history")))];
    })) : empty("No results fit this view."),
  ];
}

/// How many shards answered, and on which nodes. Failed ones stand out.
function shardsByNode({ summary, failed, nodes, replicas }) {
  const out = failed ? [el("div", { className: "notice warn" }, el("p", {}, summary))] : [];
  if (!nodes.length) return failed ? out : [el("p", { className: "sub" }, summary)];
  const details = el("details", { open: shardsOpen ?? failed > 0, ontoggle: () => { shardsOpen = details.open; } },
    el("summary", {}, failed ? "Shards by node" : summary),
    table(["Node", num("Shards", "th"), num("Answered", "th"), num("Timed out or failed", "th")], nodes.map((node) =>
      [mono(node.node), num(count(node.shards)), num(count(node.shards - node.failed)),
        el("td", { className: node.failed ? "num r-bad" : "num" }, count(node.failed))])),
    replicas && el("p", { className: "sub" }, "A shard with replicas counts on each node that has a copy."));
  return [...out, details];
}

function coverage(report) {
  const out = [el("h2", {}, `Coverage: ${report.left_out ? (listed(searchedTiers({ ...report, tiers: tiersOf(report) })) || "partial") + typesLeftOut(report) : report.coverage}`)];
  if (report.problem && !report.left_out && search.state !== "searching") out.push(el("p", {}, `${upper(report.problem)}.`));
  if (report.tiers.length) {
    const bytes = Object.fromEntries((search.plan?.tiers ?? []).map((t) => [t.tier, shareOf(search.plan)(t)]));
    const tiers = report.tiers.map((t) => ({
      ...t, bytes: search.plan ? bytes[t.tier] ?? 0 : t.indices, left: Math.max(0, t.indices - t.searched - t.partial - t.excluded),
    }));
    out.push(
      core(tiers, (t) => [["", t.searched], ["out", t.partial + t.excluded], ["todo", t.left]].filter(([, n]) => n)),
      table(["Tier", num("Indices", "th"), num("Searched", "th"), num("Partial", "th"), num("Excluded", "th"), num("Not reached", "th")],
        tiers.map((t) => [tierName(t.tier), ...[t.indices, t.searched, t.partial, t.excluded, t.left].map((n) => num(count(n)))])));
  }
  if (report.shards) out.push(...shardsByNode(report.shards));
  out.push(...quietData(report.quiet, quietShown));
  // One line for all the types that are missing from the same number of indices
  const missing = Map.groupBy(report.unmapped ?? [], ({ indices }) => indices);
  for (const [indices, group] of missing) {
    const fields = new Intl.ListFormat("en", { type: "disjunction" }).format(group.map((g) => g.fields));
    out.push(el("p", { className: "sub" }, `${plural(indices, "index has", "indices have")} no ${fields} fields${search.filters.length ? ", or lack a field that the filters need" : ""}.`));
  }
  if (report.fields && search.state !== "ready") {
    const details = el("details", { open: fieldsOpen, ontoggle: () => { fieldsOpen = details.open; } },
      el("summary", {}, "Fields searched"), fieldsFound(report.fields).slice(1));
    out.push(details);
  }
  if (search.owner) out.push(el("p", { className: "sub" }, "Only data that ", person(search.owner), " can read."));
  if (!search.search_message) out.push(el("p", { className: "sub" }, "Raw message text was not searched."));
  else {
    const domains = search.iocs.filter((ioc) => ioc.ioc_type === "domain+subdomains").length;
    const ranges = search.iocs.filter((ioc) => ioc.ioc_type === "cidr").length;
    const left = [domains && `${plural(domains, "domain")} with subdomains`, ranges && plural(ranges, "IP range")].filter(Boolean);
    if (left.length) out.push(el("p", { className: "sub" }, `Raw message text was not searched for ${left.join(" and ")}.`));
  }
  // The problem above says so too, except in older searches
  if (report.undated_events && !report.problem?.includes("@timestamp")) {
    out.push(el("p", { className: "r-partial" }, `${plural(report.undated_events, "matching event has", "matching events have")} no @timestamp and ${report.undated_events === 1 ? "is" : "are"} not in the results.`));
  }
  if (report.not_searched_count && !report.not_searched) {
    out.push(el("p", { className: "sub" }, `Not searched: ${plural(report.not_searched_count, "part")}.`));
  } else if (report.not_searched_count) {
    const gaps = report.not_searched;
    const details = el("details", { open: gapsOpen, ontoggle: () => { gapsOpen = details.open; } },
      el("summary", {}, `Not searched: ${plural(report.not_searched_count, "part")}`),
      table(["Reason", "Index", "From (UTC)", "To (UTC)", "IOC types", "Detail"], gaps.map((gap) =>
        [el("td", { className: WENT_WRONG.includes(gap.reason) ? "r-bad" : "r-partial" }, gap.reason), mono(gap.index), time(gap.from), time(gap.to), gap.ioc_types.map((type) => TYPES[type]).join(", "),
          gap.nodes ? `${gap.detail} (on ${gap.nodes.join(" and ")})` : gap.detail])),
      gaps.length < report.not_searched_count
        && el("p", { className: "sub" }, `Showing the first ${count(gaps.length)}. The results file has all of them.`));
    out.push(details);
  }
  return out;
}

const SUMMARY = ["event.action", "host.name", "user.name", "process.name", "source.ip", "destination.ip", "dns.question.name", "url.domain", "file.name"];

/// Every field of an event with its values, whether logged as a.b or { a: { b } }
function flatten(value, path = "", found = new Map()) {
  if (Array.isArray(value)) value.forEach((item) => flatten(item, path, found));
  else if (value !== null && typeof value === "object") {
    for (const [key, inner] of Object.entries(value)) flatten(inner, path ? `${path}.${key}` : key, found);
  } else if (value !== null) found.set(path, [...(found.get(path) ?? []), String(value)]);
  return found;
}

/// Matching events of one IOC, or of all of them, to look through and filter.
function openEvents(row, filters = []) {
  const id = search.id;
  const columns = [];
  let after = null;
  let number = 0; // of the latest load, because an older reply can come late

  const query = () => new URLSearchParams({
    ...(row && { ioc: row.ioc }), ...(filters.length && { filters: JSON.stringify(filters) }),
  });
  const headings = el("tr");
  const list = el("tbody");
  const chart = el("div");
  const csv = downloadLink("file-spreadsheet", "Download these events (CSV)");
  const again = iconButton("repeat", "New search with these filters", () => searchAgain(filters));
  const more = iconButton("chevrons-down", "Load more events", () => act(more, load));
  let events = [];

  const addFilter = (field, operator, value) => {
    const same = filters.find((filter) => filter.field === field && filter.operator === operator);
    if (same) { if (!same.values.includes(value)) same.values.push(value); } else filters.push({ field, operator, values: [value] });
    bar.draw();
    reload();
  };
  const toggleColumn = (field) => {
    if (columns.includes(field)) columns.splice(columns.indexOf(field), 1); else columns.push(field);
    draw();
  };
  const details = (event) => el("table", { className: "fields" }, el("tbody", {}, [...flatten(event)].flatMap(([field, values]) =>
    values.map((value) => el("tr", {},
      el("td", { className: "tools" },
        iconButton("circle-plus", "Filter for this value", () => addFilter(field, "is", value), { label: `Filter for ${field} ${value}` }),
        iconButton("circle-minus", "Filter out this value", () => addFilter(field, "is_not", value), { label: `Filter out ${field} ${value}` }),
        iconButton("columns-3", "Show or hide as a column", () => toggleColumn(field), { label: `Show or hide ${field} as a column` }), searchForButton(field, value)),
      mono(field), mono(value))))));
  const eventRow = ({ ioc, index, event }) => {
    const found = flatten(event);
    const stamp = found.get("@timestamp")?.[0];
    const when = Number.isNaN(Date.parse(stamp)) ? stamp ?? "" : clock(stamp);
    const summary = SUMMARY.filter((path) => found.has(path)).flatMap((path) =>
      [el("span", { className: "key" }, path), ` ${found.get(path).join(", ")}  `]);
    const host = ["host.name", "host.hostname"].filter((field) => found.has(field)).map((field) => [field, found.get(field)[0]])[0];
    const open = iconButton("chevron-right", "Event details", null, { className: "icon-only open", ariaExpanded: "false" });
    const line = el("tr", {}, el("td", {}, open), el("td", { className: "time" }, when), !row && mono(bare(ioc)),
      columns.length ? columns.map((field) => mono((found.get(field) ?? []).join(", "))) : el("td", { className: "mono" }, summary.length ? summary : JSON.stringify(event).slice(0, 200)));
    open.addEventListener("click", () => {
      const shown = open.ariaExpanded === "true";
      open.ariaExpanded = String(!shown);
      if (shown) line.nextElementSibling.remove();
      else line.after(el("tr", { className: "detail" }, el("td", { colSpan: line.cells.length }, el("p", { className: "sub" }, `Index ${index} `, entryButton(ioc, found), " ", search.kibana && host && !Number.isNaN(Date.parse(stamp)) && aroundButton(host[0], host[1], new Date(stamp).toISOString(), "this event")), details(event))));
    });
    return line;
  };
  const draw = () => {
    headings.replaceChildren(...["", zoned("Time (UTC)"), !row && "IOC", ...(columns.length ? columns : ["Event"])].filter((text) => text !== false).map((text) =>
      el("th", {}, text, columns.includes(text) && iconButton("x", "Remove column", () => toggleColumn(text), { label: `Remove column ${text}` }))));
    list.replaceChildren(...events.map(eventRow));
    if (!events.length) list.append(el("tr", {}, el("td", { colSpan: headings.cells.length }, "No saved events pass these filters.")));
  };
  async function load() {
    const mine = number;
    const params = query();
    if (after !== null) params.set("after", after);
    const page = await api(`searches/${id}/events?${params}`);
    if (mine !== number) return;
    events.push(...page.events);
    after = page.next;
    more.hidden = after === null;
    draw();
  }
  function reload() {
    number += 1;
    const mine = number;
    after = null;
    events = [];
    csv.href = `/api/searches/${id}/events.csv?${query()}`;
    again.hidden = !filters.length;
    act(more, load);
    api(`searches/${id}/timeline?${query()}`).then((times) => { if (mine === number) chart.replaceChildren(...timeline(times)); }).catch(showError);
  }
  const bar = filterBar(filters, reload);

  const totals = row ? [row] : search.report.results;
  const sum = (name) => totals.reduce((total, result) => total + (result[name] ?? 0), 0);
  const heading = el("h2", { tabIndex: -1 }, row ? `Events matching ${row.ioc}` : "All matching events");
  const removed = sum("events_removed");
  const capped = sum("events_saved") + removed < sum("events");
  const open = ["planning", "searching"].includes(search.state) || search.report.not_searched_count > 0;
  parts.events.replaceChildren(el("div", {},
    el("div", { className: "head" }, heading, el("div", { className: "buttons" }, again, csv,
      iconButton("x", "Close", () => {
        parts.events.replaceChildren();
        [...parts.report.querySelectorAll("button")].find((button) => button.dataset.ioc === (row?.ioc ?? "all events"))?.focus();
      }))),
    open && el("p", { className: "sub" }, "Not everything was searched, so there may be more."),
    !row && el("p", { className: "sub" }, "An event that matches several IOCs is listed once for each."),
    capped && el("p", { className: "sub" }, `${count(sum("events_saved") + removed)} of ${count(sum("events"))} matching events were saved, and only those are shown.`),
    removed > 0 && el("p", { className: "r-partial" }, `${plural(removed, "event")} expired and ${removed === 1 ? "is" : "are"} not shown.`),
    bar, chart,
    el("div", { className: "scroll" }, el("table", { className: "events" }, el("thead", {}, headings), list)),
    el("p", {}, more)));
  reload();
  heading.focus();
  heading.scrollIntoView();
}

/// Matches over time, as bars. The list below the chart has the exact values.
function timeline({ from, step_ms, counts, events, unplaced }) {
  if (events === unplaced) return [];
  const start = Date.parse(from);
  const most = Math.max(...counts);
  // Bars of a day are days in UTC, which start at another hour elsewhere
  const label = (time) => clock(time).slice(0, step_ms >= 86_400_000 && zoneName() === "UTC" ? 10 : 16);
  const shown = el("p", { className: "sub", ariaLive: "polite" });
  const describe = (i) => `${label(start + i * step_ms)} to ${label(start + (i + 1) * step_ms)} ${zoneName()}: ${plural(counts[i], "event")}`;
  const rest = `${plural(events, "event")} over time. The tallest bar is ${count(most)}.${unplaced ? ` ${plural(unplaced, "event")} not shown, without a usable time.` : ""}`;
  shown.textContent = rest;
  const bars = el("div", { className: "bars", role: "img", ariaLabel: rest }, counts.map((n, i) => {
    const bar = el("i");
    bar.style.height = n ? `${Math.max(4, (n / most) * 100)}%` : "0";
    return el("span", { data: { tip: describe(i) }, onmouseenter: () => { shown.textContent = describe(i); } }, bar);
  }));
  bars.addEventListener("mouseleave", () => { shown.textContent = rest; });
  return [shown, bars, el("p", { className: "axis" }, el("span", {}, label(start)), el("span", {}, label(start + counts.length * step_ms)))];
}

// ---- Moving between views ----

let pollTimer;
let visit = 0;

/// Fetch the open search, and keep doing so while it is running.
async function refresh() {
  clearTimeout(pollTimer);
  const mine = ++visit;
  const id = addressParts()[2];
  let wait = 5000;
  try {
    const latest = await api(`searches/${id}`);

    if (mine !== visit) return; // the analyst moved on
    if (lost) { lost = false; showError(null); }
    drawSearch(latest);
    if (!["planning", "waiting", "searching"].includes(latest.state)) return;
    wait = latest.state === "planning" ? 700 : 1500;
  } catch (error) {
    if (mine !== visit) return;
    lost = true;
    showError(error);
    drawTitle();
  }
  pollTimer = setTimeout(refresh, wait);
}
let lost = false;

function route() {
  clearTimeout(pollTimer);
  visit += 1;
  lost = false;
  showError(null);
  const [, page = ""] = addressParts();
  if (page && (!PAGES.includes(page) || page === "home" || (page === "admin" && !admin))) return location.replace("#/");
  for (const id of PAGES) $(id).hidden = id !== (page || "home");
  document.querySelectorAll("nav a, #admin-link, #about-link").forEach((link) => {
    // The page of one search is under Searches, and so on
    const part = { new: "searches", search: "searches", ioc: "searches", template: "templates", investigation: "investigations" }[page] ?? page;
    if (link.hash === `#/${part}`) link.ariaCurrent = link.hash === addressParts().join("/") ? "page" : "true"; else link.removeAttribute("aria-current");
  });
  if (user && aroundNumber) lookAround();
  if (!iocRows().length) iocsChanged();
  if (page === "searches") {
    drawSearches().catch(showError);
  } else if (page === "ioc") {
    drawHistory().catch(showError);
  } else if (page === "investigations") {
    openInvestigations().catch(showError);
  } else if (page === "investigation") {
    openInvestigation().catch(showError);
  } else if (page === "templates") {
    openTemplates().catch(showError);
  } else if (page === "template") {
    openTemplate().catch(showError);
  } else if (page === "metrics") {
    (addressParts()[2] === "people" && user ? drawPeople : drawMetrics)().catch(showError);
  } else if (page === "admin") {
    (location.hash.startsWith("#/admin/audit") ? drawAudit : openAdmin)().catch(showError);
  } else if (page === "about") {
    drawAbout();
  } else if (page === "search") {
    search = null;
    drawn = "";
    gapsOpen = fieldsOpen = earlierOpen = quietShown.open = false;
    shardsOpen = null;
    view.result = null;
    find.value = "";
    searchAffected.forget();
    Object.values(parts).forEach((part) => part.replaceChildren());
    refresh();
  } else if (page === "") {
    openHome().catch(showError);
  } else {
    loadForm().catch(showError);
    // So that IOCs can be pasted right away. On a phone this would open the keyboard.
    if (matchMedia("(hover: hover)").matches && iocRecords().every(isBlank)) cell(iocRows()[0], "ioc").focus({ preventScroll: true });
  }
  drawTitle();
}

$("search").append(parts.head, parts.part, parts.notes, parts.choose, parts.report, parts.events);
$("form").addEventListener("submit", (event) => {
  event.preventDefault();
  act($("check"), createSearch);
});
$("find").addEventListener("input", drawTargets);
$("find-template").addEventListener("input", drawTemplateChoices);
$("find-template").addEventListener("keydown", (event) => { if (event.key === "Enter") event.preventDefault(); });
$("show-raw").addEventListener("click", () => {
  $("raw").hidden = !$("raw").hidden;
  drawTargets();
  if (!$("raw").hidden) $("find").focus();
});
$("select-all").addEventListener("click", () => {
  const pattern = coveredBy([...picked]);
  shownTargets($("find").value.trim()).filter(({ name }) => !pattern(name)).forEach(({ name }) => picked.add(name));
  drawTargets();
});
$("select-none").addEventListener("click", () => { picked.clear(); used.clear(); allChips = false; drawTargets(); });
$("save-template").addEventListener("click", saveAsTemplate);
$("change-fields").addEventListener("click", openRules);
$("find").addEventListener("keydown", (event) => {
  if (event.key === "Enter") { event.preventDefault(); if ($("find").value.trim()) addTyped(); }
});
$("range").addEventListener("change", drawRange);
$("days").addEventListener("input", drawRange);
$("message").addEventListener("change", () => { iocsChanged(); drawOptions(); });
document.addEventListener("visibilitychange", () => { if (document.hidden) loadNewPage(); });
$("reload").addEventListener("click", () => location.reload());
$("sign-in-form").addEventListener("submit", (event) => {
  event.preventDefault();
  act($("sign-in-button"), signIn);
});
$("sign-in-form").addEventListener("change", drawWay);
$("user-name").addEventListener("click", openProfile);
$("open-preferences").addEventListener("click", () => openPreferences().catch(showError));
$("sign-out").addEventListener("click", () => act($("sign-out"), signOut));
drawRange();
drawTargets();
drawWay();
// The other files hold most of the pages, and on a slow connection they arrive after this one
document.addEventListener("DOMContentLoaded", () => {
  // Until it is known who this is, nothing says which pages they have. Then showUser goes there.
  window.addEventListener("hashchange", () => { if ($("sign-in").hidden && !$("nav").hidden && !loadNewPage()) route(); });
  begin().catch(showError);
});
