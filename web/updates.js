// When lauger updates itself, on the page for admins. Another program on the server does
// the updates and says how they go (src/updates.rs). Uses the helpers in app.js and admin.js.
"use strict";

const GUIDE = "https://github.com/GlennHD/lauger/blob/main/deploy/gcp.md#automatic-updates";
/// The updater looks every 10 minutes. After this long, something is wrong with it.
const SILENT = 60 * 60_000;

const canChooseUpdates = ({ updater }) => Boolean(updater) && !updater.too_old;

/// What the form was filled in with. While that stays the same, the form does too.
const updateChoices = (updates) => JSON.stringify([updates.automatic, updates.hours, updates.set_at, canChooseUpdates(updates)]);

const guide = (text) => el("a", { className: "in-text", href: GUIDE, target: "_blank", rel: "noopener noreferrer" }, text);
const smallName = (version) => buildName(version).toLowerCase();

/// What the updater says of itself, and what an admin should know about it
function updateNotes({ updater, automatic }) {
  if (!updater) return [el("p", { className: "sub" }, "This server doesn't update itself. ", guide("How to set that up"))];
  const { checked, paused, too_old: tooOld, asked } = updater;
  const news = updater.news?.replace(/\bbuild-(\d+)/g, "build $1");
  const problem = news?.startsWith("PROBLEM: ") && news.slice("PROBLEM: ".length);
  const warn = (...text) => el("div", { className: "notice warn" }, el("p", {}, ...text));
  return [
    // That one is the newest is said above, and may be old news by now
    news && !problem && !/ is (the newest|installed)$/.test(news) && el("p", { className: "sub" }, `${upper(news)}.`),
    problem && el("div", { className: "notice bad" }, el("p", {}, el("strong", {}, "The last update check failed. "), `${upper(problem)}.`)),
    checked && el("p", { className: "sub" }, `Last checked on ${clock(checked)} ${zoneName()}.`),
    asked && el("p", { className: "sub", role: "status" }, "The update usually begins within a minute, and after 10 at most."),
    checked && Date.now() - Date.parse(checked) > SILENT && warn("The updater has not looked for over an hour. Run ", el("code", {}, "sudo lauger-update status"), " on the server."),
    tooOld && warn("Updates can't be set here yet, because the updater on the server is older than this page. ", guide("Run the setup again once")),
    paused && warn(el("strong", {}, "Updates are paused on the server, "), "and so are security fixes. To go on, run ", el("code", {}, "sudo lauger-update resume"), " there."),
    !paused && !tooOld && !automatic && warn(el("strong", {}, "Automatic updates are off. "), "Security fixes wait too, until an admin installs them here."),
  ].filter(Boolean);
}

/// First check, and only if there is a newer build, offer to install it.
function drawUpdates() {
  const { updates } = adminState;
  const { version, updater } = updates;
  const now = `${version} ${JSON.stringify(updater)} ${updates.automatic}`;
  if (adminParts.updates.dataset.shows === now) return; // so that the button keeps the focus
  adminParts.updates.dataset.shows = now;
  const { newer, looking, asked, paused, up_to_date: newest } = updater ?? {};
  const can = canChooseUpdates(updates);
  const install = can && newer && !paused
    && el("button", { type: "button", className: "primary", disabled: asked, onclick: () => askToUpdate(adminState.searches.length, newer) }, icon("rotate-ccw"), asked ? "Updating" : `Update to ${smallName(newer)}`);
  const check = can && !asked && el("button", { type: "button", disabled: looking, onclick: () => act(check, async () => {
    await api("admin/updates/check", {});
    await refreshAdmin();
  }) }, icon("search-check"), looking ? "Checking" : newer ? "Check again" : "Check for updates");
  adminParts.updates.replaceChildren(
    el("h2", {}, "Updates"),
    el("p", { role: "status" }, el("strong", {}, buildName(version)), " is running. ",
      looking ? "Looking for a newer one." : newer ? `${buildName(newer)} is ready.`
        : newest && el("span", { className: "state completed" }, icon("circle-check"), "Up to date")),
    ...(install || check ? [el("p", { className: "buttons" }, install, check)] : []),
    ...updateNotes(updates));
}

/// It restarts lauger for everyone, so say what that means first.
function askToUpdate(searches, newer) {
  const problem = el("p", { className: "r-bad", role: "alert", hidden: true });
  const go = el("button", { type: "button", className: "primary", onclick: async () => {
    go.disabled = true;
    try {
      await api("admin/updates/now", {});
      $("dialog").close();
      await refreshAdmin();
    } catch (error) {
      problem.textContent = `${upper(error.message)}.`;
      problem.hidden = false;
      go.disabled = false;
    }
  } }, icon("rotate-ccw"), "Update");
  openDialog(`Update to ${smallName(newer)}?`, el("div", {},
    el("p", {}, "lauger is gone for a minute or more, and everyone has to sign in again. If an even newer build comes out first, that one is installed."),
    searches > 0 && el("p", {}, el("strong", {}, `${plural(searches, "search", "searches")} will stop. `), "What was found is saved, and their owners can carry on with them."),
    problem,
    el("p", { className: "buttons" }, go)));
  go.focus();
}

function drawUpdateSettings() {
  const { updates } = adminState;
  const { automatic, hours, set_by, set_at } = updates;
  if (!canChooseUpdates(updates)) return adminParts.updateSettings.replaceChildren();
  const box = el("input", { type: "checkbox", checked: automatic });
  const local = el("span");
  const choose = (name) => {
    const select = el("select", { id: `update-${name}` }, el("option", { value: "" }, "Any hour"),
      ...Array.from({ length: 24 }, (_, n) => el("option", { value: n }, hour(n))));
    select.value = hours?.[name] ?? "";
    select.setAttribute("aria-describedby", "hint-update");
    return select;
  };
  const [from, to] = ["from", "to"].map(choose);
  const draw = () => {
    from.disabled = to.disabled = !box.checked;
    const here = (n) => new Date(Date.UTC(2000, 0, 1, n) + new Date().getTimezoneOffset() * -60_000).toISOString().slice(11, 16);
    local.textContent = from.value && new Date().getTimezoneOffset() ? `For you, that is ${here(from.value)} to ${here(to.value)} today. ` : "";
  };
  // Both or neither, and a window of three hours to begin with
  const pair = (one, other, apart) => one.addEventListener("change", () => {
    if (!one.value) other.value = "";
    else if (!other.value || other.value === one.value) other.value = String((Number(one.value) + apart) % 24);
    draw();
  });
  pair(from, to, 3);
  pair(to, from, 21);
  box.addEventListener("change", draw);
  const save = el("button", { className: "primary" }, icon("check"), "Save");
  adminParts.updateSettings.replaceChildren(
    el("form", { className: "limits", onsubmit: (event) => {
      event.preventDefault();
      act(save, async () => {
        await api("admin/updates", { automatic: box.checked, hours: from.value ? { from: Number(from.value), to: Number(to.value) } : null });
        await refreshAdmin();
      });
    } },
    el("fieldset", {}, el("legend", {}, "Automatic updates"),
      el("div", { className: "field" }, el("label", { className: "check" }, box, " Install new builds by themselves")),
      el("div", { className: "field" },
        el("div", { className: "row" },
          el("div", {}, el("div", { className: "label" }, el("label", { htmlFor: from.id }, "Only from")), from),
          el("div", {}, el("div", { className: "label" }, el("label", { htmlFor: to.id }, "until (UTC)")), to)),
        el("p", { className: "hint", id: "hint-update" }, local, "New builds also wait until no search is running and nobody has used lauger for 10 minutes."))),
    el("p", { className: "actions" }, save, set_at && el("span", { className: "hint" }, "Last changed by ", person(set_by), ` on ${clock(set_at)} ${zoneName()}`))));
  draw();
}
