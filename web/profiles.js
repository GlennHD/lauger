// Who is who: names with a picture, who is around now, and one's own picture. Uses the
// helpers in app.js, once both have loaded.
"use strict";

const LOOK_EVERY = 60_000;
let people = new Map(); // by "<realm>/<user name>"
let peopleByName = new Map(); // also by old names. Null for a name that several people have.
let me = null; // stays null on a server without sign-in
let aroundTimer;
let aroundNumber = 0; // only the newest request counts
let didSomething = Date.now();

for (const what of ["pointermove", "pointerdown", "keydown", "wheel", "touchmove"]) {
  document.addEventListener(what, () => { didSomething = Date.now(); }, { passive: true, capture: true });
}

/// Someone by id, or by name if only one person has it. Two realms can have the same
/// name, and then showing one of their pictures could be wrong.
const personOf = (name, id) => people.get(id) ?? peopleByName.get(name) ?? null;

// ---- Drawing people ----

/// The first letters of up to two parts of a name, such as GB for glenn.brown
function initials(name) {
  const parts = name.split("@")[0].split(/[^\p{L}\p{N}]+/u).filter(Boolean);
  return (parts.length > 1 ? [parts[0], parts.at(-1)] : parts).map((part) => [...part][0].toUpperCase()).join("") || "?";
}
const TONES = 6;
const toneOf = (name) => [...name].reduce((sum, letter) => (sum * 31 + letter.codePointAt(0)) % 9973, 7) % TONES;
const isKey = (name) => /^API key |\(API key .*\)$/.test(name);

/// A picture, or else initials. It says nothing to screen readers, so the name must be next to it.
function face(name, id) {
  const node = el("span", { className: `face tone-${toneOf(name)}`, data: { name, ...(id && { id }) } });
  node.setAttribute("aria-hidden", "true");
  // Not as text, or it would be copied and searched along with the name
  if (isKey(name)) node.append(icon("key-round")); else node.dataset.initials = initials(name);
  drawFace(node);
  return node;
}

function drawFace(node) {
  const one = personOf(node.dataset.name, node.dataset.id);
  node.classList.toggle("around", one?.around === true && one.id !== me);
  const src = one?.picture ? `/api/people/pictures/${one.picture}` : null;
  const now = node.querySelector("img");
  if ((now?.getAttribute("src") ?? null) === src) return;
  now?.remove();
  if (src) node.append(el("img", { src, alt: "", onerror: ({ target }) => target.remove() }));
}

/// Someone's name with their picture: use it wherever a person is named. Pass the id,
/// "<realm>/<user name>", if it is known. Empty if there is no name, as without sign-in.
const person = (name, id) => (name ? el("span", { className: "person" }, face(name, id), el("span", {}, name)) : "");

/// Several, with commas
const personList = (some) => some.flatMap(({ name, id }, i) => [i > 0 && ", ", person(name, id)]);

/// Parts of a line with something between them. Leaves out the empty ones.
const joined = (parts, between = " · ") => parts.filter(Boolean).flatMap((part, i) => [i > 0 && between, part]);

// ---- Who is around ----

const isAround = ({ id, around }) => around && id !== me;

function learnPeople(reply) {
  me = reply.me;
  people = new Map(reply.people.map((one) => [one.id, one]));
  peopleByName = new Map();
  for (const one of reply.people) for (const name of one.names) peopleByName.set(name, peopleByName.has(name) ? null : one);
  document.querySelectorAll(".face").forEach(drawFace);
}

/// Say what is open here, and hear who else is around, now and then again and again.
async function lookAround() {
  clearTimeout(aroundTimer);
  const mine = ++aroundNumber;
  const [, page, id] = addressParts();
  const at = { search: { search: id }, investigation: { investigation: Number(id) } }[page] ?? null;
  try {
    if (!document.hidden) {
      const active = Date.now() - didSomething < LOOK_EVERY;
      const reply = await api("people/around", { active, at: id ? at : null }, { "X-Lauger-By-Itself": "1" });
      if (mine !== aroundNumber) return;
      learnPeople(reply);
    }
  } catch {
    // Only extra, so the page goes on without it
  }
  if (mine === aroundNumber) aroundTimer = setTimeout(lookAround, LOOK_EVERY);
}

/// Nobody is signed in.
function stopLooking() {
  clearTimeout(aroundTimer);
  aroundNumber += 1;
}

document.addEventListener("visibilitychange", () => { if (!document.hidden && user) lookAround(); });
