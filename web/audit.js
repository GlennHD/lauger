// The audit log, for admins: who did what, newest first. Uses the helpers in app.js.
"use strict";

const ACTIONS = {
  "sign-in": "Signed in",
  "sign-out": "Signed out",
  "use-api-key": "Used an API key",
  "create-search": "Made a search",
  "start-search": "Started a search",
  "stop-search": "Stopped a search",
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

function auditRow({ time, user, user_name: name, address, action, refused, details }) {
  const { search, investigation, ...others } = details;
  const rest = investigation ? { ...others, ...investigation, id: undefined } : others;
  const { id, owner, target, from, to, ...more } = search ?? {};
  const about = [id && owner && `made by ${owner}`, from && to && `${day(from)} to ${day(to)}`, detailText({ ...more, ...rest })].filter(Boolean).join(", ");
  return [
    utc(time),
    (user?.startsWith("_es_api_key/") ? name : user) ?? "",
    el("td", {}, ACTIONS[action] ?? action, refused && el("span", {}, " ", el("span", { className: "r-bad" }, "refused"))),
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
  const more = el("button", { type: "button" }, icon("chevrons-down"), "Look further back");
  let wanted = {};
  let entries = [];
  let next = null;

  const load = async (before) => {
    const page = await api(`admin/audit?${new URLSearchParams({ ...wanted, ...(before && { before }) })}`);
    if (!here()) return;
    entries = before ? [...entries, ...page.entries] : page.entries;
    next = page.next;
    const since = page.back_to && `${utc(page.back_to)} UTC`;
    list.replaceChildren(
      ...(page.damaged ? [el("div", { className: "notice bad" }, el("p", {}, `${plural(page.damaged, "line")} of the log can't be read. Run lauger audit on the server to check it.`))] : []),
      ...(entries.length ? [table(["Time (UTC)", "Who", "What", "About", "From address"], entries.map(auditRow))] : []),
      el("p", { className: "sub" }, next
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
