// The audit log, for admins: who did what, newest first. Uses the helpers in app.js.
"use strict";

const ACTIONS = {
  "sign-in": "Signed in",
  "sign-out": "Signed out",
  "use-api-key": "Used an API key",
  "create-search": "Made a search",
  "start-search": "Started a search",
  "stop-search": "Stopped a search",
  "name-search": "Named a search",
  "delete-search": "Deleted a search",
  "take-over-search": "Took over a search",
  "open-results": "Opened results",
  "open-history": "Saw an IOC's earlier results",
  "open-events": "Opened events",
  "export-events": "Exported events as CSV",
  "export-file": "Downloaded a results file",
  "create-template": "Added a template",
  "change-template": "Changed a template",
  "delete-template": "Deleted a template",
  "change-setting": "Changed a setting",
  "change-common-values": "Changed the very common values",
  "admin-stop-search": "Stopped a search as admin",
  "change-priority": "Changed a search's priority",
  "change-limits": "Changed the limits",
  "change-webhook": "Changed the messages to a channel",
  "create-investigation": "Made an investigation",
  "change-investigation": "Changed an investigation",
  "open-investigation": "Opened an investigation",
  "open-report": "Saw an investigation's results",
  "export-report": "Downloaded an investigation's report",
  "link-user-name": "Linked a user name",
  "unlink-user-name": "Removed a linked name",
  "change-expiry": "Changed when events expire",
  "keep-events": "Kept events longer, or stopped that",
  "remove-events": "Expired events were removed",
  "open-audit-log": "Read the audit log",
  "start-server": "The server started",
};

/// Details as short text, such as "reason: upgrade, low: true"
function detailText(value) {
  if (Array.isArray(value)) return value.map(detailText).join(", ");
  if (value === null || value === undefined || typeof value !== "object") return String(value);
  return Object.entries(value).map(([name, part]) => [name, part, part === null || part === undefined ? "" : detailText(part)])
    .filter(([, , text]) => text)
    .map(([name, part, text]) => {
      return `${name.replaceAll("_", " ")}: ${typeof part === "object" && !Array.isArray(part) ? `(${text})` : text}`;
    }).join(", ");
}

/// How to show user names, which are "<realm>/<user name>" in the log: as on other pages,
/// with the realm only where two people would look the same.
/// `keys` has the user and the name of API keys, where the log knows them.
function shortNames(ids, keys = new Map()) {
  const parts = (id) => { const at = id.indexOf("/"); return at < 0 ? ["", id] : [id.slice(0, at), id.slice(at + 1)]; };
  const short = (id) => { const [realm, name] = parts(id); return realm === "_es_api_key" ? keys.get(id) ?? `API key ${name}` : name; };
  const same = Map.groupBy(new Set(ids), short);
  return (id) => (same.get(short(id))?.length > 1 ? `${short(id)} (${parts(id)[0]})` : short(id));
}

const SAME_OPENING = 60_000;

/// Opening an investigation asks for its notes and then for its results, which is two
/// entries in the log. Show them as one.
function joinOpenings(entries) {
  const left = new Set(entries);
  return entries.flatMap((entry) => {
    if (!left.has(entry)) return [];
    const others = { "open-investigation": "open-report", "open-report": "open-investigation" }[entry.action];
    if (!others || entry.refused) return [entry];
    const same = (other) => other.action === others && !other.refused && other.user === entry.user && other.address === entry.address
      && other.details.investigation?.id === entry.details.investigation?.id
      && Math.abs(Date.parse(other.time) - Date.parse(entry.time)) < SAME_OPENING;
    const other = [...left].find(same);
    if (!other) return [entry];
    left.delete(other);
    const [notes, results] = entry.action === "open-report" ? [other, entry] : [entry, other];
    return [{ ...notes, action: "open-both", details: results.details }];
  });
}

function auditRow({ time: when, user, address, action, refused, details }, short) {
  const { search, investigation, ...others } = details;
  const rest = investigation ? { ...others, ...investigation, id: undefined } : others;
  const { id, owner, target, from, to, ...more } = search ?? {};
  const about = [id && owner && `made by ${short(owner)}`, from && to && `${day(from)} to ${day(to)}`, detailText({ ...more, ...rest })].filter(Boolean).join(", ");
  return [
    time(when),
    el("td", { data: { tip: user ?? "" } }, user ? short(user) : ""),
    el("td", {}, action === "open-both" ? "Opened an investigation and its results" : ACTIONS[action] ?? action, refused && el("span", {}, " ", el("span", { className: "r-bad" }, "refused"))),
    el("td", {},
      investigation && el("a", { className: "in-text", href: `#/investigation/${encodeURIComponent(investigation.id)}` }, `Investigation ${investigation.id}`),
      id && el("a", { className: "in-text", href: `#/search/${encodeURIComponent(id)}` }, target ? targetName(target) : `Search ${id}`),
      about && el("span", { className: id || investigation ? "why wide-why" : "" }, about)),
    address ?? "",
  ];
}

async function drawAudit() {
  const mine = visit;
  const here = () => mine === visit;
  const only = decodeURIComponent(location.hash.split("/")[3] ?? ""); // the id of a search
  const field = (label, input) => el("div", { className: "field" }, el("div", { className: "label" }, el("label", { htmlFor: input.id }, label)), input);
  const user = el("input", { type: "text", id: "audit-user", autocomplete: "off", placeholder: "Anyone" });
  const action = el("select", { id: "audit-action" }, el("option", { value: "" }, "Anything"),
    Object.entries(ACTIONS).map(([name, label]) => el("option", { value: name }, label)));
  const outcome = el("select", { id: "audit-outcome" },
    el("option", { value: "" }, "Allowed or refused"), el("option", { value: "success" }, "Allowed"), el("option", { value: "failure" }, "Refused"));
  const to = el("input", { type: "date", id: "audit-to" });
  const show = el("button", { className: "primary" }, icon("search"), "Show");
  const list = el("div", { ariaLive: "polite" });
  const more = iconButton("chevrons-down", "Look further back");
  let wanted = {};
  let entries = [];
  let next = null;

  const load = async (before) => {
    const page = await api(`admin/audit?${new URLSearchParams({ ...wanted, ...(before && { before }) })}`);
    if (!here()) return;
    entries = before ? [...entries, ...page.entries] : page.entries;
    next = page.next;
    const short = shortNames([...page.owners, ...entries.flatMap(({ user, details }) => [user, details.search?.owner])].filter(Boolean),
      new Map(entries.filter((entry) => entry.user_name).map((entry) => [entry.user, entry.user_name])));
    const since = page.back_to && `${utc(page.back_to)} UTC`;
    list.replaceChildren(
      ...(page.damaged ? [el("div", { className: "notice bad" }, el("p", {}, `${plural(page.damaged, "line")} of the log can't be read. Run lauger audit on the server to check it.`))] : []),
      ...(entries.length ? [table(["Time (UTC)", "Who", "What", "About", "From address"], joinOpenings(entries).map((entry) => auditRow(entry, short)))] : []),
      empty(next
        ? `${entries.length ? "" : "Nothing found so far. "}Looked back to ${since}. There is more before that.`
        : `${entries.length ? "" : "Nothing found. "}This is as far back as the log on this server goes${since ? `: ${since}` : ""}.`));
    more.hidden = next === null;
  };
  more.onclick = () => act(more, () => load(next));
  const look = () => act(show, async () => {
    const chosen = { user: user.value.trim(), action: action.value, outcome: outcome.value, to: to.value, search: only };
    wanted = Object.fromEntries(Object.entries(chosen).filter(([, value]) => value));
    await load(null);
  });
  more.hidden = true;
  $("admin").replaceChildren(
    el("h1", {}, "Audit log"),
    el("p", { className: "sub" }, only
      ? el("span", {}, "Who did what with ", el("a", { className: "in-text", href: `#/search/${encodeURIComponent(only)}` }, "one search"), ". ", el("a", { className: "in-text", href: "#/admin/audit" }, "Show the whole log"))
      : "Who did what, newest first. That you looked here is written down too."),
    el("form", { className: "audit-filters", onsubmit: (event) => { event.preventDefault(); look(); } },
      field("Who", user), field("What", action), field("Outcome", outcome), field("Until", to), show),
    list, el("p", {}, more));
  await look();
}
