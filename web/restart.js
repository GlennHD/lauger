// What the list of searches says about those that a restart cut off.
"use strict";

/// A notice with a button to carry on with all of them, or nothing.
async function interruptedNotice(searches, redraw) {
  const { ids } = await api("interrupted");
  const cut = searches.filter(({ id }) => ids.includes(id));
  if (!cut.length) return null;
  const change = (action) => async () => {
    await api("interrupted", { action });
    await redraw();
  };
  const resume = el("button", { type: "button", className: "primary", onclick: () => act(resume, change("resume")) },
    icon("play"), "Carry on with all");
  const dismiss = iconButton("x", "Don't ask again", () => act(dismiss, change("dismiss")));
  return el("div", { className: "notice warn" },
    el("p", {}, `A restart of the server stopped ${plural(cut.length, "of your searches", "of your searches")}. What was found is saved. Carrying on searches the same tiers as before.`),
    el("p", {}, ...cut.flatMap((search, i) => [i ? ", " : "", el("a", { href: `#/search/${search.id}`, className: "mono" }, targetName(search.target))])),
    el("p", { className: "buttons" }, resume, dismiss));
}
