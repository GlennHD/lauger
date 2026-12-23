// The links in the menu at the top right, such as one to Kibana, and the list that admins
// keep. Uses the helpers in app.js and admin.js.
"use strict";

/// The server only saves web addresses, but a link that does anything else must never get here.
const isWebAddress = (address) => /^https?:\/\//.test(address);

async function loadTeamLinks() {
  const { links } = await api("team-links");
  $("team-links").replaceChildren(...links.filter(({ address }) => isWebAddress(address)).map(({ name, address }) =>
    el("a", { href: address, target: "_blank", rel: "noopener noreferrer", className: "button", data: { tip: address } }, icon("external-link"), el("span", {}, name))));
}

$("user-menu").addEventListener("click", ({ target }) => { if (target.closest("a, button")) $("user-menu").hidePopover(); });
$("user-menu").addEventListener("toggle", ({ newState }) => {
  if (newState !== "open") return;
  hideTip();
  loadTeamLinks().catch(showError); // an admin may have changed them since
});

function drawTeamLinks() {
  const problem = el("p", { className: "r-bad", role: "alert", hidden: true });
  const name = el("input", { type: "text", id: "link-name", autocomplete: "off", required: true, maxLength: 40, placeholder: "Kibana" });
  const address = el("input", { type: "url", id: "link-address", autocomplete: "off", spellcheck: false, required: true, placeholder: "https://kibana.corp.example" });
  const save = el("button", { className: "primary" }, icon("check"), "Save");
  const field = (input, label) => el("div", { className: "field" }, el("div", { className: "label" }, el("label", { htmlFor: input.id }, label)), input);
  const rows = adminState.team_links.map((link) => {
    const change = iconButton("pencil", "Change the address", () => {
      name.value = link.name;
      address.value = link.address;
      address.focus();
    }, { label: `Change the address of ${link.name}` });
    const remove = iconButton("trash-2", "Remove from the menu", () => act(remove, async () => {
      await api("admin/team-links/remove", { name: link.name });
      await refreshAdmin();
    }), { label: `Remove ${link.name} from the menu` });
    return [link.name, mono(link.address), el("span", {}, person(link.by), ` on ${day(link.time)}`), el("td", { className: "tools" }, change, remove)];
  });
  adminParts.links.replaceChildren(
    el("h2", {}, "Links in the menu"),
    el("p", { className: "sub" }, "Everyone sees these at the top right, so leave out anything secret."),
    el("form", { className: "audit-filters", onsubmit: async (event) => {
      event.preventDefault();
      save.disabled = true;
      problem.hidden = true;
      try {
        await api("admin/team-links", { name: name.value, address: address.value });
        await refreshAdmin();
      } catch (error) {
        problem.textContent = `${upper(error.message)}.`;
        problem.hidden = false;
      }
      save.disabled = false;
    } }, field(name, "Name"), field(address, "Address"), save),
    problem,
    ...(rows.length ? [table(["Name", "Address", "Saved by", actionsHead()], rows)] : [empty("No links yet.")]));
}
