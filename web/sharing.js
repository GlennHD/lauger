// For admins: who sees and changes the work of others. Uses the helpers in app.js, once both
// have loaded.
"use strict";

/// Each choice, with what it means. The first one is how lauger starts.
const SHARING = {
  clusters: ["Matches from other clusters", [
    [false, "Only whoever searched", "Others see the search and what it covered."],
    [true, "The whole team", "lauger can't check who may read another cluster. This can show people data that Elasticsearch doesn't let them read."]]],
  lists: ["Change lists of IOCs and checklists", [
    [false, "Their owner and admins", "Everyone can use them."],
    [true, "Everyone", "Everyone can also replace and delete them."]]],
  timelines: ["Read and change timelines", [
    [true, "Everyone", "As with notes."],
    [false, "The people on the investigation", "Others can't add themselves. Notes and next steps stay open to everyone."]]],
};

function drawSharing() {
  const { rules, by, time: when } = adminState.sharing;
  const problem = el("p", { className: "r-bad", role: "alert", hidden: true });
  const picked = {};
  const fields = Object.entries(SHARING).map(([name, [label, choices]]) => {
    const hint = el("p", { id: `sharing-${name}-hint` });
    const select = el("select", { id: `sharing-${name}` }, choices.map(([value, text]) => el("option", { value: String(value) }, text)));
    select.setAttribute("aria-describedby", hint.id);
    const show = () => {
      const [value, , text] = choices.find(([one]) => String(one) === select.value);
      picked[name] = value;
      hint.textContent = text;
      hint.className = name === "clusters" && value ? "hint warn" : "hint";
    };
    select.value = String(rules[name]);
    select.addEventListener("change", show);
    show();
    return el("div", { className: "field" }, el("div", { className: "label" }, el("label", { htmlFor: select.id }, label)), select, hint);
  });
  const save = el("button", { className: "primary" }, icon("check"), "Save");
  adminParts.sharing.replaceChildren(
    el("h2", {}, "Who can see and change what"),
    ...(when ? [el("p", { className: "sub" }, "Set by ", person(by), ` on ${clock(when)} ${zoneName()}.`)] : []),
    el("form", { onsubmit: async (event) => {
      event.preventDefault();
      save.disabled = true;
      problem.hidden = true;
      try {
        await api("admin/sharing", picked);
        await refreshAdmin();
      } catch (error) {
        problem.textContent = `${upper(error.message)}.`;
        problem.hidden = false;
      }
      save.disabled = false;
    } }, el("div", { className: "sharing" }, fields), save),
    problem);
}
