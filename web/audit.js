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
  "change-message": "Changed the message for everyone",
  "change-kibana": "Changed the address of Kibana",
  "change-sharing": "Changed who can see and change what",
  "open-in-kibana": "Opened a match in Kibana",
  "change-team-links": "Changed the links in the menu",
  "change-updates": "Changed when updates are installed",
  "check-for-updates": "Checked for updates",
  "ask-for-update": "Chose to update now",
  "end-sessions": "Signed someone out",
  "change-picture": "Changed a profile picture",
  "change-checklist": "Changed a checklist",
  "change-ioc-list": "Changed a list of IOCs",
  "change-profile": "Changed their profile",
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
  "open-people-metrics": "Saw the metrics by person",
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

/// What it was about, in the log
function auditAbout({ details }, short) {
  const { search, investigation, ...others } = details;
  const rest = investigation ? { ...others, ...investigation, id: undefined } : others;
  const { id, owner, target, from, to, ...more } = search ?? {};
  const about = joined([id && owner && el("span", {}, "made by ", person(short(owner), owner)), from && to && `${day(from)} to ${day(to)}`, detailText({ ...more, ...rest })], ", ");
  return el("td", {},
    investigation && el("a", { className: "in-text", href: `#/investigation/${encodeURIComponent(investigation.id)}` }, `Investigation ${investigation.id}`),
    id && el("a", { className: "in-text", href: `#/search/${encodeURIComponent(id)}` }, target ? targetName(target) : `Search ${id}`),
    about.length > 0 && el("span", { className: id || investigation ? "why wide-why" : "" }, about));
}

async function drawAudit() {
  const mine = visit;
  const here = () => mine === visit;
  const only = decodeURIComponent(addressParts()[3] ?? ""); // the id of a search
  const view = readView(["user", "action", "outcome", "to"]);
  const notes = el("div");
  const end = el("p", { className: "sub", role: "status" });
  let short = (id) => id;
  let entries = [];
  let next = null;
  const list = smartTable({
    label: "Audit log", view, nothing: "Nothing found so far.", changed: () => load(null).then(() => showError(null)).catch(showError),
    columns: [
      { name: "time", label: "Time (UTC)", filters: [dayFilter(null, "to", "Time")], cell: ({ time: when }) => time(when) },
      // Each look is a line in the log, so this one waits until the name is complete
      { name: "user", label: "Who", filters: [textFilter("user", "Who", { whole: true })], cell: ({ user: id }) => el("td", { data: { tip: id ?? "" } }, id ? person(short(id), id) : "") },
      { name: "action", label: "What", filters: [
        listFilter("outcome", "Outcome", async () => [["success", "Allowed"], ["failure", "Refused"]]),
        listFilter("action", "What", async () => Object.entries(ACTIONS)),
      ], cell: ({ action, refused }) => el("td", {}, action === "open-both" ? "Opened an investigation and its results" : ACTIONS[action] ?? action, refused && el("span", {}, " ", el("span", { className: "r-bad" }, "refused"))) },
      { name: "about", label: "About", cell: (entry) => auditAbout(entry, short) },
      { name: "address", label: "From address", cell: ({ address }) => address ?? "" },
    ],
  });

  let number = 0; // only the newest request counts
  const load = async (before) => {
    const mineToo = ++number;
    const page = await api(`admin/audit?${new URLSearchParams({ ...view, ...(only && { search: only }), ...(before && { before }) })}`);
    if (!here() || mineToo !== number) return;
    entries = before ? [...entries, ...page.entries] : page.entries;
    next = page.next;
    short = shortNames([...page.owners, ...entries.flatMap(({ user, details }) => [user, details.search?.owner])].filter(Boolean),
      new Map(entries.filter((entry) => entry.user_name).map((entry) => [entry.user, entry.user_name])));
    const since = page.back_to && `${clock(page.back_to)} ${zoneName()}`;
    notes.replaceChildren(...(page.damaged ? [el("div", { className: "notice bad" }, el("p", {}, `${plural(page.damaged, "line")} of the log can't be read. Run lauger audit on the server to check it.`))] : []));
    list.draw(joinOpenings(entries));
    end.textContent = next ? `Looked back to ${since}. There is more before that.` : `This is as far back as the log on this server goes${since ? `: ${since}` : ""}.`;
    more.hidden = next === null;
  };
  const more = iconButton("chevrons-down", "Look further back", () => act(more, () => load(next)));
  more.hidden = true;
  $("admin").replaceChildren(
    el("h1", {}, "Audit log"),
    el("p", { className: "sub" }, only
      ? el("span", {}, "Who did what with ", el("a", { className: "in-text", href: `#/search/${encodeURIComponent(only)}` }, "one search"), ". ", el("a", { className: "in-text", href: "#/admin/audit" }, "Show the whole log"))
      : "Who did what, newest first. Looking here is written down too."),
    notes, el("div", { className: "audit-list" }, list.node), end, el("p", {}, more));
  await load(null);
}
