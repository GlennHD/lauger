// The page for admins: what is running, and the limits. It uses the helpers in app.js,
// once both have loaded.
"use strict";

let adminState = null;
let adminParts = {};

/// Ask why before changing someone's search, because its owner is told.
function askReason(title, text, button, picture, work) {
  const reason = el("input", { type: "text", id: "reason", maxLength: 300, autocomplete: "off", required: true });
  const problem = el("p", { className: "r-bad", role: "alert", hidden: true });
  const go = el("button", { className: "primary" }, icon(picture), button);
  openDialog(title, el("form", { onsubmit: async (event) => {
    event.preventDefault();
    go.disabled = true;
    try {
      await work(reason.value);
      $("dialog").close();
    } catch (error) {
      problem.textContent = `${upper(error.message)}.`;
      problem.hidden = false;
    }
    go.disabled = false;
  } },
  el("p", { className: "sub" }, text),
  el("div", { className: "field" }, el("div", { className: "label" }, el("label", { htmlFor: reason.id }, "Reason")), reason),
  problem,
  el("p", { className: "buttons" }, go)));
  reason.focus();
}

/// `after` draws the page again.
const askToStop = ({ id, owner }, after) =>
  askReason("Stop this search", `${owner ?? "Its owner"} will see your name and the reason, and can carry on later. What was found so far is kept.`,
    "Stop search", "square", async (reason) => {
      await api(`admin/searches/${id}/stop`, { reason });
      await after();
    });

/// The parts of the page: the address, the name and what is on each
const ADMIN_TABS = [["", "Status", ["load", "clusters"]], ["limits", "Limits", ["limits"]], ["team", "Team", ["message", "links", "sharing", "kibana", "common"]],
  ["people", "People", ["signedIn", "names", "pictures"]], ["server", "Server", ["updates", "updateSettings", "webhook", "expiry"]]];

async function openAdmin() {
  adminState = null;
  adminParts = { ...Object.fromEntries(ADMIN_TABS.flatMap(([, , parts]) => parts).map((part) => [part, el("div")])), last: el("p") };
  const [open, , shown] = ADMIN_TABS.find(([name]) => name === addressParts()[2]) ?? ADMIN_TABS[0];
  const tabs = el("div", { className: "segments admin-tabs", role: "navigation", ariaLabel: "Admin" }, ADMIN_TABS.map(([name, text]) => {
    const tab = el("a", { className: "button", href: name ? `#/admin/${name}` : "#/admin" }, text);
    if (name === open) tab.ariaCurrent = "page";
    return tab;
  }));
  $("admin").replaceChildren(
    el("div", { className: "head" }, el("h1", {}, "Admin"),
      el("div", { className: "buttons" }, el("a", { className: "button", href: "#/admin/audit" }, icon("shield"), "Audit log"))),
    tabs, ...shown.map((part) => adminParts[part]));
  // The others are drawn too, but not on the page
  if (shown.includes("clusters")) drawClusters(adminParts.clusters);
  if (shown.includes("signedIn")) drawSignedIn(adminParts.signedIn).catch(showError);
  if (shown.includes("pictures")) drawPictures(adminParts.pictures).catch(showError);
  if (shown.includes("expiry")) drawExpiry(adminParts.expiry).catch(showError);
  await refreshAdmin();
}

/// Keep the load up to date. The form for the limits stays as it is, so that it can be
/// filled in.
async function refreshAdmin(byItself = false) {
  clearTimeout(pollTimer);
  const mine = ++visit;
  try {
    const latest = await api("admin", undefined, byItself ? { "X-Lauger-By-Itself": "1" } : {});
    if (mine !== visit) return;
    if (lost) { lost = false; showError(null); }
    const newLimits = adminState?.set_at !== latest.set_at;
    const first = !adminState;
    const oldWebhook = JSON.stringify(adminState?.webhook.set);
    const oldNames = JSON.stringify(adminState?.names);
    const oldCommon = JSON.stringify(adminState?.common_values);
    const oldUpdates = adminState && updateChoices(adminState.updates);
    const oldLinks = JSON.stringify(adminState?.team_links);
    const oldMessage = JSON.stringify(adminState?.message);
    const oldSharing = JSON.stringify(adminState?.sharing);
    const oldKibana = JSON.stringify(adminState?.kibana);
    adminState = latest;
    drawLoad();
    if (first || newLimits) drawLimits();
    if (first || JSON.stringify(latest.webhook.set) !== oldWebhook) drawWebhook();
    if (first || JSON.stringify(latest.message) !== oldMessage) drawMessageForm();
    drawUpdates();
    if (first || updateChoices(latest.updates) !== oldUpdates) drawUpdateSettings();
    drawLastMessage();
    if (first || JSON.stringify(latest.names) !== oldNames) drawNames();
    if (first || JSON.stringify(latest.common_values) !== oldCommon) drawCommonValues();
    if (first || JSON.stringify(latest.team_links) !== oldLinks) drawTeamLinks();
    if (first || JSON.stringify(latest.sharing) !== oldSharing) drawSharing();
    if (first || JSON.stringify(latest.kibana) !== oldKibana) drawKibana();
  } catch (error) {
    if (mine !== visit) return;
    lost = true;
    showError(error);
  }
  // An open page alone must not look like someone who uses lauger, or an update would wait forever
  pollTimer = setTimeout(() => refreshAdmin(true), 3000);
}

function drawLoad() {
  const { requests, most, limits, searches, health } = adminState;
  const waiting = searches.filter(({ state }) => state === "waiting").length;
  const atOnce = limits.requests ?? most.requests;
  const focus = adminParts.load.contains(document.activeElement) ? document.activeElement.dataset.key : null;
  if (tipFor) setTimeout(() => { if (tipFor && !tipFor.isConnected) hideTip(); });

  const rows = searches.map((search) => {
    const { id, load, progress, low_priority: low } = search;
    const normal = iconButton("arrow-up", "Give it normal priority again", () => act(normal, async () => {
      await api(`admin/searches/${id}/priority`, { low: false });
      await refreshAdmin();
    }), { data: { key: `priority ${id}` } });
    const lower = iconButton("arrow-down", "Lower its priority", () =>
      askReason("Lower the priority of this search", "It goes on only when no other search has a request waiting. Its owner sees your name and the reason.",
        "Lower priority", "arrow-down", async (reason) => {
          await api(`admin/searches/${id}/priority`, { low: true, reason });
          await refreshAdmin();
        }), { data: { key: `priority ${id}` } });
    return [
      searchCell(search),
      person(search.owner),
      el("td", {}, search.rests_until == null ? search.state : `waiting for frozen hours, from ${hour(search.rests_until)} UTC`,
        low && el("span", { className: "why" }, "Low priority, by ", person(low.by), `: ${low.reason}`)),
      num(progress?.total ? `${count(progress.done)} of ${count(progress.total)}` : ""),
      num(count(load.running)),
      num(count(load.waiting)),
      num(load.seconds < 60 ? `${load.seconds} s` : duration(Math.round(load.seconds / 60)).join(" ")),
      el("td", { className: "tools" }, low ? normal : lower,
        iconButton("square", "Stop", () => askToStop(search, refreshAdmin), { data: { key: `stop ${id}` } })),
    ];
  });
  adminParts.load.replaceChildren(...healthProblems(health),
    el("div", { className: "stats health" },
      stat(`${count(requests.running)} of ${count(atOnce)}`, "Requests running", `${count(requests.frozen)} on frozen data`),
      stat(count(requests.waiting), "Requests waiting", "for one of those to finish"),
      stat(count(searches.length - waiting), "Searches running", waiting ? `${count(waiting)} waiting for a turn` : "none waiting for a turn"),
      healthTiles(health)),
    el("h2", {}, "Running and waiting searches"),
    rows.length
      ? table(["Name", "Analyst", "State", num("Indices done", "th"), num("Requests running", "th"), num("Waiting", "th"), num("Time used", "th"), actionsHead()], rows)
      : empty("Nothing is running."));
  if (focus) [...adminParts.load.querySelectorAll("button")].find((button) => button.dataset.key === focus)?.focus();
}

async function saveLimits(change) {
  await api("admin/limits", { ...adminState.limits, ...change });
  await refreshAdmin();
}

function drawLimits() {
  const { limits, most, set_by, set_at } = adminState;
  const inputs = {};
  const field = (name, label, highest, hint) => {
    inputs[name] = el("input", { type: "number", id: `limit-${name}`, min: 1, max: highest, value: limits[name] ?? "", placeholder: "No limit" });
    if (["requests", "frozen_requests"].includes(name)) inputs[name].placeholder = String(highest);
    inputs[name].setAttribute("aria-describedby", `hint-${name}`);
    return el("div", { className: "field" }, el("div", { className: "label" }, el("label", { htmlFor: `limit-${name}` }, label)), inputs[name],
      el("p", { className: "hint", id: `hint-${name}` }, hint));
  };
  const hours = ["from", "to"].map((name) => {
    const select = el("select", { id: `frozen-${name}`, onchange: () => {
      // Both or neither
      if (!hours[0].value !== !hours[1].value) for (const other of hours) if (other !== select) other.value = select.value && String((Number(select.value) + (name === "from" ? 10 : 14)) % 24);
    } },
    el("option", { value: "" }, "Any hour"),
    ...Array.from({ length: 24 }, (_, n) => el("option", { value: n }, hour(n))));
    select.value = limits.frozen_hours?.[name] ?? "";
    select.setAttribute("aria-describedby", "hint-hours");
    return select;
  });
  const frozenHours = () => (hours[0].value ? { from: Number(hours[0].value), to: Number(hours[1].value) } : null);
  const save = el("button", { className: "primary" }, icon("check"), "Save limits");
  const resume = el("button", { type: "button", onclick: () => act(resume, () => saveLimits({ paused: null })) }, icon("play"), "Let searches begin again");
  const pause = el("button", { type: "button", onclick: () =>
    askReason("Pause new searches", "Searches that are running go on. New ones wait, and begin by themselves once you end the pause. Analysts see the reason.",
      "Pause new searches", "pause", (paused) => saveLimits({ paused })) }, icon("pause"), "Pause new searches");
  adminParts.limits.replaceChildren(
    el("h2", {}, "Limits"),
    ...(limits.paused ? [el("div", { className: "notice warn" }, el("p", {}, el("strong", {}, "New searches are paused. "), limits.paused), el("p", {}, resume))] : []),
    el("form", { className: "limits", onsubmit: (event) => {
      event.preventDefault();
      act(save, () => saveLimits({ frozen_hours: frozenHours(), ...Object.fromEntries(Object.entries(inputs).map(([name, input]) => [name, input.value ? Number(input.value) : null])) }));
    } },
    el("fieldset", {}, el("legend", {}, "Each analyst"),
      field("searches_each", "Searches at once", 1000, "More than this wait, and begin by themselves."),
      field("requests_each", "Requests at once", most.requests, "Analysts already take turns. This keeps some requests free for others.")),
    el("fieldset", {}, el("legend", {}, "The whole team"),
      field("searches", "Searches at once", 1000, "Whoever has the fewest running goes next."),
      field("requests", "Requests at once", most.requests, `At most ${count(most.requests)}, which is what the server was started with.`),
      field("frozen_requests", "Of those, for frozen data", most.frozen_requests, `At most ${count(most.frozen_requests)}. Frozen data is slow, so the rest stays free for faster data.`),
      el("div", { className: "field" },
        el("div", { className: "row" },
          el("div", {}, el("div", { className: "label" }, el("label", { htmlFor: "frozen-from" }, "Frozen data from")), hours[0]),
          el("div", {}, el("div", { className: "label" }, el("label", { htmlFor: "frozen-to" }, "until (UTC)")), hours[1])),
        el("p", { className: "hint", id: "hint-hours" }, "Searches do all other data first, wait, and go on by themselves."))),
    el("p", { className: "actions" }, save, !limits.paused && pause,
      set_at && el("span", { className: "hint" }, `Last changed by ${set_by} on ${clock(set_at)} ${zoneName()}`))));
}

/// Messages to a channel of the team. The server never sends the address back.
function drawWebhook() {
  const { sites, set } = adminState.webhook;
  const problem = el("p", { className: "r-bad", role: "alert", hidden: true });
  // Problems stay next to the form, because the page is asked again every few seconds
  const change = async (button, body) => {
    button.disabled = true;
    problem.hidden = true;
    try {
      await api("admin/webhook", body);
      await refreshAdmin();
    } catch (error) {
      problem.textContent = `${upper(error.message)}.`;
      problem.hidden = false;
    }
    button.disabled = false;
  };
  const address = el("input", { type: "password", id: "webhook-address", autocomplete: "off", required: true });
  address.setAttribute("aria-describedby", "hint-webhook");
  const save = el("button", { className: "primary" }, icon("check"), set ? "Replace the address" : "Send a test and save");
  const remove = set && el("button", { type: "button", className: "danger", onclick: () => change(remove, { address: null }) }, icon("bell-off"), "Turn off");
  adminParts.webhook.replaceChildren(
    el("h2", {}, "Messages to a channel"),
    el("p", { className: "sub" }, set
      ? el("span", {}, `When a search ends, a message goes to ${set.site}. Set by `, person(set.by), ` on ${clock(set.time)} ${zoneName()}.`)
      : "Off. lauger can write in a channel of your team's chat when a search ends."),
    el("p", { className: "sub" }, "Messages say which search it was, who ran it and how it ended. They never say whether something matched."),
    adminParts.last,
    ...(sites.length || set ? [el("form", { className: "limits", onsubmit: (event) => {
      event.preventDefault();
      change(save, { address: address.value });
    } },
    el("fieldset", {}, el("legend", {}, "Address"),
      el("div", { className: "field" }, el("div", { className: "label" }, el("label", { htmlFor: address.id }, "Incoming webhook")), address,
        el("p", { className: "hint", id: "hint-webhook" }, sites.length ? `From Slack, Mattermost or similar, starting with ${sites.map((site) => `${site}/`).join(" or ")}. It is a secret, so it is not shown again.` : "Whoever runs the server no longer allows any site, so no messages are sent."))),
    problem,
    el("p", { className: "actions" }, save, remove))]
      : [el("p", { className: "hint" }, "To use this, whoever runs the server must first allow the site of your chat with --webhook-site.")]));
}

function drawLastMessage() {
  const { last, set } = adminState.webhook;
  adminParts.last.hidden = !last || !set;
  adminParts.last.className = last?.problem ? "hint warn" : "sub";
  adminParts.last.textContent = !last ? "" : last.problem ? `The last message, on ${clock(last.time)} ${zoneName()}, was not delivered: ${last.problem}.` : `The last message was delivered on ${clock(last.time)} ${zoneName()}.`;
}

/// User names that changed, for example with single sign-on
function drawNames() {
  const { names, owners } = adminState;
  const problem = el("p", { className: "r-bad", role: "alert", hidden: true });
  const input = (id, label, hint, more = {}) => {
    const box = el("input", { type: "text", id, autocomplete: "off", required: true, ...more });
    box.setAttribute("aria-describedby", `hint-${id}`);
    return [box, el("div", { className: "field" }, el("div", { className: "label" }, el("label", { htmlFor: id }, label)), box,
      el("p", { className: "hint", id: `hint-${id}` }, hint))];
  };
  const [old, oldField] = input("old-name", "Old name", "As realm/user name. The names that own something are suggested.");
  const [now, nowField] = input("new-name", "New name", "It is suggested once they have made a search with it.");
  const [reason, reasonField] = input("name-reason", "Reason", "Such as how you made sure that both are the same person.", { maxLength: 300 });
  for (const box of [old, now]) box.setAttribute("list", "owners");
  const save = el("button", { className: "primary" }, icon("check"), "Link the names");
  const rows = names.map((link) => {
    const remove = iconButton("trash-2", `Remove the link from ${link.old}`, () => act(remove, async () => {
      await api("admin/names/remove", { old: link.old });
      await refreshAdmin();
    }));
    return [link.old, link.new, link.reason, el("span", {}, person(link.by), ` on ${clock(link.time)} ${zoneName()}`), el("td", { className: "tools" }, remove)];
  });
  adminParts.names.replaceChildren(
    el("h2", {}, "Changed user names"),
    el("p", { className: "sub" }, "Moving to single sign-on gives analysts a new name. Link the old one, and its searches and templates are theirs again. This gives nobody access to results: under a linked name, everyone needs read access to the data."),
    ...(rows.length ? [table(["Old name", "New name", "Reason", "Linked by", actionsHead()], rows)] : []),
    el("form", { className: "limits", onsubmit: async (event) => {
      event.preventDefault();
      save.disabled = true;
      try {
        await api("admin/names", { old: old.value, new: now.value, reason: reason.value });
        await refreshAdmin();
      } catch (error) {
        problem.textContent = `${upper(error.message)}.`;
        problem.hidden = false;
      }
      save.disabled = false;
    } },
    el("datalist", { id: "owners" }, owners.map((owner) => el("option", { value: owner }))),
    el("fieldset", {}, el("legend", {}, "Link a name"), oldField, nowField, reasonField),
    problem,
    el("p", { className: "actions" }, save)));
}
