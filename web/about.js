// What lauger is and which build runs. Uses the helpers in app.js.
"use strict";

const ABOUT = "https://github.com/GlennHD/lauger";

function drawAbout() {
  const link = (address, text) => el("li", {}, el("a", { href: address, target: "_blank", rel: "noopener noreferrer" }, text));
  $("about").replaceChildren(
    el("div", { className: "about-head" }, el("img", { src: "/icon.svg", alt: "", width: 56, height: 56 }),
      el("div", {}, el("h1", {}, "lauger"), el("p", { id: "about-version", className: "strong" }, buildName(running)))),
    el("p", {}, "Searches Elasticsearch for IOCs over long time ranges, and says exactly what was and wasn't searched."),
    admin && el("p", {}, el("a", { href: "#/admin/server", className: "button" }, icon("shield"), "Updates are under Admin")),
    el("ul", { className: "about-links" },
      link(`${ABOUT}/blob/main/docs/analysts.md`, "Guide for analysts"),
      link(ABOUT, "Source code"),
      link(`${ABOUT}/issues`, "Report a problem"),
      link(`${ABOUT}/blob/main/LICENSE`, "MIT License")));
}

/// "Build 57" for the ones that GitHub made
function buildName(version) {
  const [, build] = version?.match(/^build-(\d+)$/) ?? [];
  return build ? `Build ${build}` : `Version ${version ?? "unknown"}`;
}
