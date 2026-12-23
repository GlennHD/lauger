// Opens a match in Kibana, and the form for admins that says where Kibana is. Uses the helpers
// in app.js, admin.js and team-links.js.
"use strict";

/// The tab opens before the address is known, because browsers block tabs that open later.
async function openInKibana({ ioc, ioc_type }) {
  const tab = window.open();
  if (!tab) throw new Error("the browser blocked the new tab. Allow pop-ups for lauger");
  tab.opener = null; // or Kibana could control lauger's tab
  try {
    const { address } = await api(`searches/${search.id}/kibana?${new URLSearchParams({ ioc, ioc_type })}`);
    if (!isWebAddress(address)) throw new Error("the address of Kibana is not a web address");
    tab.location.replace(address);
  } catch (error) {
    tab.close();
    throw error;
  }
}

function kibanaButton(row) {
  const button = iconButton("external-link", "Open in Kibana", () => act(button, () => openInKibana(row)),
    { data: { ioc: `kibana ${row.ioc}` }, label: `Open ${row.ioc} in Kibana` });
  return button;
}

function drawKibana() {
  const { kibana: set } = adminState;
  const problem = el("p", { className: "r-bad", role: "alert", hidden: true });
  const change = async (button, address) => {
    button.disabled = true;
    problem.hidden = true;
    try {
      await api("admin/kibana", { address });
      await refreshAdmin();
    } catch (error) {
      problem.textContent = `${upper(error.message)}.`;
      problem.hidden = false;
    }
    button.disabled = false;
  };
  const address = el("input", { type: "url", id: "kibana-address", autocomplete: "off", spellcheck: false, required: true, placeholder: "https://kibana.corp.example/s/soc", value: set?.address ?? "" });
  const save = el("button", { className: "primary" }, icon("check"), "Save");
  const remove = set && el("button", { type: "button", className: "danger", onclick: () => change(remove, null) }, icon("trash-2"), "Remove");
  adminParts.kibana.replaceChildren(
    el("h2", {}, "Open in Kibana"),
    el("p", { className: "sub" }, "Adds a button to each match that opens it in Discover. For a space, include /s/ and its name."),
    ...(set ? [el("p", { className: "sub" }, "Set by ", person(set.by), ` on ${clock(set.time)} ${zoneName()}.`)] : []),
    el("form", { className: "audit-filters", onsubmit: (event) => {
      event.preventDefault();
      change(save, address.value);
    } }, el("div", { className: "field" }, el("div", { className: "label" }, el("label", { htmlFor: address.id }, "Address of Kibana")), address), save, remove),
    problem);
}
