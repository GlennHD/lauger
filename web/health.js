// For admins: how the server and the other clusters are doing, and the message at the top of everyone's page. Uses the
// helpers in app.js, admin.js and metrics.js.
"use strict";

// ---- The server ----

const bytesText = (bytes) => sizeOf({ bytes, unsized_indices: 0 });

/// Tiles below those about requests
function healthTiles({ disk, saved, requests, failed, since }) {
  const pace = saved.bytes_last_30_days / 30;
  const room = disk && pace > 0 ? Math.floor(disk.free / pace) : Infinity;
  const failures = Object.entries(failed).filter(([, n]) => n);
  return [
    disk && stat(bytesText(disk.free), "Disk space free", `of ${bytesText(disk.size)}${room < 365 ? `, full in about ${plural(room, "day")}` : ""}`),
    stat(bytesText(saved.bytes), "Saved searches", `${plural(saved.searches, "search", "searches")}, ${bytesText(saved.bytes_last_30_days)} in the last 30 days`),
    stat(count(failures.reduce((sum, [, n]) => sum + n, 0)), "Failed requests",
      `${failures.length ? `${failures.map(([kind, n]) => `${count(n)} ${FAILURES[kind] ?? kind}`).join(", ")}, ` : ""}of ${count(requests)} since ${clock(since).slice(0, 16)}`),
  ].filter(Boolean);
}
const FAILURES = { busy: "refused as too busy", timeout: "timed out", unauthorized: "without access", unreachable: "without an answer", other: "other" };

/// What an admin has to do something about
function healthProblems({ disk, elasticsearch }) {
  return [
    !elasticsearch && ["Elasticsearch did not answer the last request.", " Searches wait and try again."],
    disk?.low && ["The disk is nearly full.", " No search can start until there is more space."],
  ].filter(Boolean).map(([what, then]) => el("p", { className: "notice warn", role: "alert" }, el("strong", {}, what), then));
}

// ---- Other clusters ----

/// Nothing when there are none. Asked when the tab opens, and not again until someone wants it.
async function drawClusters(part) {
  const head = (text) => [el("h2", {}, "Other clusters"), el("p", { className: "sub" }, text)];
  let reply;
  try {
    reply = await api("admin/clusters");
  } catch (error) {
    part.replaceChildren(...head("Elasticsearch did not say which there are."), ...errorNodes(error.message));
    return;
  }
  const { clusters, asked } = reply;
  if (!clusters.length) return part.replaceChildren();
  const lost = clusters.filter(({ connected, error }) => !connected || error).length;
  const again = el("button", { onclick: () => act(again, () => drawClusters(part)) }, icon("rotate-ccw"), "Check again");
  part.replaceChildren(
    ...head(`${lost ? `${count(lost)} of ${count(clusters.length)} can't be searched now` : "All can be reached"}. Checked ${clock(asked).slice(0, 16)} ${zoneName()}.`),
    table(["Cluster", "State", "Version"], clusters.map(({ name, connected, version, error }) => [
      el("td", { className: "mono" }, `${name}:`),
      el("td", {}, connected && !error ? "Connected" : el("strong", { className: "r-bad" }, connected ? "Refuses requests" : "Can't be reached"),
        error && el("span", { className: "why" }, error)),
      version ?? "unknown",
    ])),
    el("p", { className: "buttons" }, again));
}

// ---- The message ----

const MESSAGE_READ = "message-read"; // in localStorage: the time of the message that was closed

function drawMessage(message) {
  const box = $("team-message");
  const read = localStorage.getItem(MESSAGE_READ);
  box.hidden = !message || message.time === read;
  if (box.hidden || box.dataset.time === message.time) return;
  box.dataset.time = message.time;
  box.replaceChildren(el("p", {}, icon("info"), " ", message.text, " ", el("span", { className: "hint", data: { tip: `${clock(message.time)} ${zoneName()}` } }, person(message.by), `, ${ago(message.time)}`)),
    iconButton("x", "Close this message", () => { localStorage.setItem(MESSAGE_READ, message.time); box.hidden = true; }));
}

function drawMessageForm() {
  const { message } = adminState;
  const problem = el("p", { className: "r-bad", role: "alert", hidden: true });
  const change = async (button, text) => {
    button.disabled = true;
    problem.hidden = true;
    try {
      drawMessage((await api("admin/message", { text })).message);
      await refreshAdmin();
    } catch (error) {
      problem.textContent = `${upper(error.message)}.`;
      problem.hidden = false;
    }
    button.disabled = false;
  };
  const text = el("input", { type: "text", id: "message-text", autocomplete: "off", required: true, maxLength: 300, placeholder: "Frozen data is slow until noon", value: message?.text ?? "" });
  const save = el("button", { className: "primary" }, icon("check"), "Show");
  const remove = message && el("button", { type: "button", className: "danger", onclick: () => change(remove, null) }, icon("trash-2"), "Remove");
  adminParts.message.replaceChildren(
    el("h2", {}, "Message for everyone"),
    el("p", { className: "sub" }, "Shown at the top of every page until you remove it. Each person can close it for themselves."),
    ...(message ? [el("p", { className: "sub" }, "Set by ", person(message.by), ` on ${clock(message.time)} ${zoneName()}.`)] : []),
    el("form", { className: "audit-filters", onsubmit: (event) => { event.preventDefault(); change(save, text.value); } },
      el("div", { className: "field grow" }, el("div", { className: "label" }, el("label", { htmlFor: text.id }, "Message")), text), save, remove),
    problem);
}
