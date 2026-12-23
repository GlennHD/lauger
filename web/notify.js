// The bell: searches that ended, need a choice or found something, the analyst's own and
// those they follow. Also the title of the browser tab. Uses the helpers in app.js.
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
    const known = new Set(news.map(({ id }) => id));
    const fresh = latest.notifications.filter(({ id, read }) => !read && !known.has(id));
    const changed = JSON.stringify(news) !== JSON.stringify(latest.notifications);
    news = latest.notifications;
    following = new Set(latest.following);
    $("bell").hidden = false;
    $("bell-button").dataset.tip = "Notifications";
    if (changed) drawNews();
    if (fresh.length) $("bell-status").textContent = `${plural(fresh.length, "new notification")}. ${fresh.map((one) => `${searchLabel(one.search)}: ${newsText(one)}.`).join(" ")}`;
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
  await api("notifications/read", { ids: some.map(({ id }) => id) });
}

const openId = () => (/^#\/search\/[^/]+/.test(location.hash) ? location.hash.split("/")[2] : null);

/// Someone who is looking at a search needs no news about it.
async function readOpenSearch() {
  if (document.hidden || !search || search.id !== openId()) return;
  await markRead(unread().filter((one) => one.search.id === search.id && (one.kind === "match" || one.kind === search.state)));
}

/// What happened, in a few words. Partial must never sound as if everything was searched.
function newsText({ kind, search }) {
  const { matches, message, stopped_by, left_out } = search;
  const some = matches > 0 && `${plural(matches, "IOC")} matched`;
  const hidden = matches === null && !search.can_read && "results hidden";
  switch (kind) {
    case "match": return `${some} so far`;
    case "complete": return upper(hidden ? `complete, ${hidden}` : some || "no match");
    case "partial": return left_out ? `${upper(hidden || some || "no match")}, ${without(left_out)} not searched` : `Partial, ${hidden || (some ? `${some} so far` : "no match so far")}`;
    case "failed": return `Failed${message ? `: ${plainError(message)[0]}` : ""}`;
    case "ready": return message ? plainError(message)[0] : "Needs a choice";
    case "stopped": return stopped_by ? `Stopped by ${stopped_by.by}` : "Stopped";
    default: return kind;
  }
}
const newsColor = ({ kind, search }) => kind === "failed" ? "r-bad" : search.matches > 0 ? "r-match" : kind === "partial" && !search.left_out ? "r-partial" : "";

/// "5 min ago", because news is recent. Hover shows the time.
function ago(time) {
  const minutes = Math.max(0, Math.floor((Date.now() - Date.parse(time)) / 60_000));
  return minutes < 1 ? "now" : minutes < 60 ? `${minutes} min ago` : minutes < 1440 ? `${Math.floor(minutes / 60)} h ago` : day(time);
}

function drawNews() {
  drawCount();
  const items = news.map((one) => {
    const { read, search, time } = one;
    return el("li", { className: read ? "" : "new" },
      el("p", { className: "news-head" },
        el("a", { href: `#/search/${search.id}`, className: search.name ? "" : "untitled", onclick: () => $("news").hidePopover() }, searchName(search)),
        el("span", { className: "hint", data: { tip: `${utc(time)} UTC` } }, ago(time))),
      el("p", { className: newsColor(one) }, newsText(one)),
      el("p", { className: "hint" }, [search.owner, searchHint(search) || plural(search.ioc_count, "IOC")].filter(Boolean).join(" · ")));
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
  const { state, report } = one;
  const { done, total } = report?.progress ?? {};
  // Rounded down, so that it never says 100% while something is left
  const share = state === "searching" && total > 0 ? ` ${Math.min(99, Math.floor((done / total) * 100))}%` : "";
  return `${lost ? "Not connected" : upper(stateText(one)) + share}: ${searchLabel(one)}`;
}

function drawTitle() {
  const page = addressParts()[1] ?? "";
  const open = search && search.id === openId();
  const name = !$("sign-in").hidden ? "Sign in" : open ? searchTitle(search) : TITLES[page] ?? "Search";
  const n = unread().length;
  document.title = `${n ? `(${count(n)}) ` : ""}${name} - lauger`;
}

drawNews();
