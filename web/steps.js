// The next steps of an investigation: what is still to do and who does it. Uses the helpers
// in app.js, once both have loaded.
"use strict";

const STEP_LENGTH = 300;

/// Who can do a step: everyone who has used lauger. Nothing to choose without sign-in.
function stepPerson(chosen, id) {
  const people = inv.known_people;
  if (!people.length) return null;
  const mine = people.find((one) => one.id === me);
  const all = [...(mine ? [mine] : []), ...people.filter((one) => one !== mine)];
  if (chosen && !all.some((one) => one.id === chosen.id)) all.push(chosen);
  return el("select", { id, ariaLabel: "Who does it" }, el("option", { value: "" }, "Nobody yet"),
    all.map((one) => el("option", { value: one.id, selected: one.id === chosen?.id }, one.name)));
}

const saveStep = async (step, change) => {
  const now = { version: step.version, text: step.text, person: step.person?.id ?? null, done: Boolean(step.done), ...change };
  await api(`investigations/${inv.id}/steps/${step.id}`, now);
  await refreshInvestigation();
};

function editStep(step) {
  let { version } = step;
  const text = el("input", { type: "text", id: "step-text", value: step.text, maxLength: STEP_LENGTH, autocomplete: "off" });
  const who = stepPerson(step.person, "step-person");
  const field = (input, label) => el("div", { className: "field" }, el("div", { className: "label" }, el("label", { htmlFor: input.id }, label)), input);
  formDialog("Change step", "Save", "check", [field(text, "Step"), who && field(who, "Who does it"), el("p", { className: "hint" }, "Empty the step to remove it.")].filter(Boolean),
    () => saveStep(step, { version, text: text.value, ...(who && { person: who.value || null }) }), (current) => {
      version = current.version;
      return [el("p", {}, el("strong", {}, "Someone else changed this step in the meantime. "), "Nothing of yours is saved yet. Theirs:"),
        el("p", { className: "note-text" }, joined([current.text, current.person?.name, current.done && "done"]))];
    });
}

function stepLine(step, open) {
  const box = el("input", { type: "checkbox", checked: Boolean(step.done), disabled: !open, id: `step-${step.id}`,
    onchange: () => act(box, () => saveStep(step, { done: box.checked }).catch((error) => { box.checked = Boolean(step.done); throw error; })) });
  return el("li", { className: step.done ? "done" : "" }, box, el("label", { htmlFor: box.id }, step.text),
    el("span", { className: "hint" }, step.done ? joined([person(step.done_by), day(step.done)]) : step.person && person(step.person.name, step.person.id)),
    open && iconButton("pencil", "Change step", () => editStep(step), { label: `Change step: ${step.text}` }));
}

/// The steps, with those that are done folded away
function drawSteps() {
  const open = inv.status === "open";
  const [left, done] = [inv.steps.filter((one) => !one.done), inv.steps.filter((one) => one.done)];
  const unfolded = invParts.steps.querySelector("details")?.open ?? !left.length;
  const list = (some) => el("ul", { className: "step-list" }, some.map((one) => stepLine(one, open)));
  invParts.steps.replaceChildren(...[(open || inv.steps.length > 0) && el("h2", {}, "Next steps"),
    left.length > 0 && list(left),
    done.length > 0 && el("details", { open: unfolded }, el("summary", {}, `${count(done.length)} done`), list(done))].filter(Boolean));
  invParts.newStep.hidden = !open;
  // People can turn up later, but never take the choice away while someone makes it
  if (!invParts.newStep.contains(document.activeElement)) {
    const old = invParts.newStep.querySelector("select");
    const who = stepPerson(null, "new-step-person");
    if (who) who.value = old?.value ?? "";
    old?.remove();
    if (who) invParts.newStep.querySelector("button").before(who);
  }
}

/// The form for a new step. It is only drawn once, so nobody loses what they are writing.
function newStepForm() {
  const text = el("input", { type: "text", placeholder: "Add a step, such as: ask IT for the disk image", ariaLabel: "New step", maxLength: STEP_LENGTH, autocomplete: "off" });
  const add = el("button", {}, icon("plus"), "Add step");
  const form = el("form", { className: "new-step", onsubmit: (event) => {
    event.preventDefault();
    if (!text.value.trim()) return text.focus();
    act(add, async () => {
      const who = form.querySelector("select");
      await api(`investigations/${inv.id}/steps`, { text: text.value, person: who?.value || null });
      text.value = "";
      if (who) who.value = "";
      await refreshInvestigation();
      text.focus();
    });
  } }, text, add, iconButton("list-checks", "Checklists", () => openChecklists().catch(showError)));
  return form;
}

/// For the home page: what whoever is signed in has to do
const homeStep = ({ investigation, title, text }) => el("li", {},
  el("p", {}, el("a", { href: `#/investigation/${investigation}` }, text)), el("p", { className: "hint" }, title));
