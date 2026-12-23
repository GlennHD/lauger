// The bell: searches that ended, need a choice or found something, the analyst's own and
// those they follow. And what colleagues gave them in investigations. Also the title of the browser tab. Uses the helpers in app.js.
"use strict";

const NEWS_EVERY = 15_000;
let news = [];
let following = new Set();
let newsTimer;
let newsNumber = 0; // only the newest request counts

/// Ask for the news now, and then again and again.
async function checkNews() {
  clearTimeout(newsTimer);
  const mine = ++newsNumber;
  try {
    // The header says that nobody asked for this, so it does not keep the session open
    const latest = await api("notifications", undefined, { "X-Lauger-By-Itself": "1" });
    if (mine !== newsNumber) return;
    const all = [...latest.notifications, ...latest.given.map((one) => ({ ...one, id: `given ${one.id}`, given: one.id }))].sort((a, b) => Date.parse(b.time) - Date.parse(a.time));
    const known = new Set(news.map(({ id }) => id));
    const fresh = all.filter(({ id, read }) => !read && !known.has(id));
    const changed = JSON.stringify(news) !== JSON.stringify(all);
    news = all;
    following = new Set(latest.following);
    drawMessage(latest.message);
    $("bell").hidden = false;
    $("bell-button").dataset.tip = "Notifications";
    if (changed) drawNews();
    if (fresh.length) $("bell-status").textContent = `${plural(fresh.length, "new notification")}. ${fresh.map((one) => `${one.given ? one.investigation.title : searchLabel(one.search)}: ${newsText(one)}.`).join(" ")}`;
    drawFollow();
    await readOpenSearch();
  } catch {
    if (mine !== newsNumber) return; // also after `stopNews`, when the session is over
    $("bell-button").dataset.tip = "Notifications can't be loaded now";
  }
  if (mine === newsNumber) newsTimer = setTimeout(checkNews, NEWS_EVERY);
}

/// Nobody is signed in.
function stopNews() {
  clearTimeout(newsTimer);
  newsNumber += 1;
  news = [];
  following = new Set();
  $("bell").hidden = true;
  drawMessage(null);
  $("bell-status").textContent = "";
  if ($("news").matches(":popover-open")) $("news").hidePopover();
  $("news").replaceChildren();
  drawTitle();
}

const unread = () => news.filter(({ read }) => !read);

async function markRead(some) {
  if (!some.length) return;
  for (const one of some) one.read = true;
  drawCount();
  await api("notifications/read", { ids: some.filter(({ given }) => !given).map(({ id }) => id), given: some.filter(({ given }) => given).map(({ given }) => given) });
}

const openId = () => (/^#\/search\/[^/]+/.test(location.hash) ? location.hash.split("/")[2] : null);

/// Someone who is looking at a search needs no news about it.
async function readOpenSearch() {
  if (document.hidden) return;
  const [, page, id] = addressParts();
  if (page === "investigation") return markRead(unread().filter((one) => one.given && String(one.investigation.id) === id));
  if (!search || search.id !== openId()) return;
  await markRead(unread().filter((one) => one.search?.id === search.id && (one.kind === "match" || one.kind === search.state)));
}

/// What a search found, or why it could not go on. `stateMark` and `tierMarks` next to it say
/// how much was searched, and "so far" that there can be more in that.
function foundText(search) {
  const { state, matches, message, stopped_by, can_read } = search;
  const done = stateText(search) === "completed";
  if (["failed", "ready"].includes(state) && message) return plainError(message)[0];
  if (state === "stopped" && stopped_by) return `By ${stopped_by.by}`;
  if (matches > 0) return `${plural(matches, "IOC")} matched${done ? "" : " so far"}`;
  if (matches === null && !can_read && (done || state === "partial")) return "Results hidden";
  return done ? "No match" : state === "partial" ? "No match so far" : "";
}
/// All of it in words, for screen readers
function newsText({ kind, search, given, by, step }) {
  if (given) return `${by ?? "Someone"} ${GIVEN[kind]}${step ? `: ${step}` : ""}`;
  if (kind === "match") return `${plural(search.matches, "IOC")} matched so far`;
  const then = { ...search, state: kind };
  return [upper(stateText(then)) + typesLeftOut(then), foundText(then), search.left_out && `searched ${listed(searchedTiers(search))}`].filter(Boolean).join(", ");
}
const GIVEN = { step: "gave you a step", lead: "made you the lead", person: "added you" };
const foundColor = ({ state, matches }) => (state === "failed" ? "r-bad" : matches > 0 ? "r-match" : "");

/// "5 min ago", because news is recent. Hover shows the time.
function ago(time) {
  const minutes = Math.max(0, Math.floor((Date.now() - Date.parse(time)) / 60_000));
  return minutes < 1 ? "now" : minutes < 60 ? `${minutes} min ago` : minutes < 1440 ? `${Math.floor(minutes / 60)} h ago` : day(time);
}

const givenItem = ({ kind, read, time, investigation, by, step }) => el("li", { className: read ? "" : "new" },
  el("p", { className: "news-head" },
    el("a", { href: `#/investigation/${investigation.id}`, onclick: () => $("news").hidePopover() }, investigation.title),
    el("span", { className: "hint", data: { tip: `${clock(time)} ${zoneName()}` } }, ago(time))),
  step && el("p", {}, step), el("p", { className: "hint" }, person(by) || "Someone", ` ${GIVEN[kind]}`));

function drawNews() {
  drawCount();
  const items = news.map((one) => {
    if (one.given) return givenItem(one);
    const { kind, read, search, time } = one;
    const then = { ...search, state: kind }; // it can have gone on since
    return el("li", { className: read ? "" : "new" },
      el("p", { className: "news-head" },
        el("a", { href: `#/search/${search.id}`, className: search.name ? "" : "untitled", onclick: () => $("news").hidePopover() }, searchName(search)),
        el("span", { className: "hint", data: { tip: `${clock(time)} ${zoneName()}` } }, ago(time))),
      el("p", { className: "how" }, ...(kind === "match" ? [el("span", { className: "r-match" }, `${plural(search.matches, "IOC")} matched so far`)]
        : [stateMark(then), search.tiers?.length > 0 && tierMarks(then), el("span", { className: foundColor(then) }, foundText(then) || (kind === "ready" ? "Needs a choice" : ""))])),
      el("p", { className: "hint" }, joined([person(search.owner), searchHint(search) || plural(search.ioc_count, "IOC")])));
  });
  $("news").replaceChildren(el("h2", {}, "Notifications"), items.length ? el("ul", {}, items) : el("p", { className: "sub" }, "Nothing yet."));
}

function drawCount() {
  const n = unread().length;
  $("bell-count").hidden = !n;
  $("bell-count").textContent = count(n);
  $("bell-button").ariaLabel = n ? `Notifications, ${count(n)} new` : "Notifications";
  drawTitle();
}

$("news").addEventListener("toggle", ({ newState }) => {
  if (newState === "open") markRead(unread()).catch(showError);
  else drawNews(); // those just read are not new any more
});
document.addEventListener("visibilitychange", () => { if (!document.hidden && !$("bell").hidden) checkNews(); });

// ---- Following a colleague's search ----

let followNode = null;

/// A button on the page of a colleague's search that can still change, or null
function followButton({ id, yours, state }) {
  followNode = null;
  if (yours !== false || state === "complete") return null;
  const button = iconButton("bell-plus", "", () => act(button, async () => {
    const { following: now } = await api(`searches/${id}/follow`, { follow: !following.has(id) });
    if (now) following.add(id); else following.delete(id);
    drawFollow();
  }));
  followNode = { id, button };
  drawFollow();
  return button;
}

function drawFollow() {
  if (!followNode) return;
  const on = following.has(followNode.id);
  setIcon(followNode.button, on ? "bell-off" : "bell-plus", on ? "Stop telling me about this search" : "Tell me when this search ends");
}

// ---- The title of the tab ----

const TITLES = {
  "": "Home", new: "New search", searches: "Searches", ioc: "Searches of an IOC", templates: "Templates", template: "Template",
  investigations: "Investigations", investigation: "Investigation", metrics: "Metrics", admin: "Admin", about: "About",
};

/// The state of the open search comes first, because a tab shows only a few letters.
function searchTitle(one) {
  return `${lost ? "Not connected" : stateMark({ ...one, progress: one.report?.progress }).textContent}: ${searchLabel(one)}`;
}

function drawTitle() {
  const page = addressParts()[1] ?? "";
  const open = search && search.id === openId();
  const name = !$("sign-in").hidden ? "Sign in" : open ? searchTitle(search) : TITLES[page] ?? "Search";
  const n = unread().length;
  document.title = `${n ? `(${count(n)}) ` : ""}${name} - lauger`;
}

drawNews();
