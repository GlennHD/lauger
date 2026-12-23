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
  // A name can have the realm behind it, which must not change how someone looks
  const plain = id && !id.startsWith("_es_api_key/") ? id.slice(id.indexOf("/") + 1) : name;
  const node = el("span", { className: `face tone-${toneOf(plain)}`, data: { name: plain, ...(id && { id }) } });
  node.setAttribute("aria-hidden", "true");
  // Not as text, or it would be copied and searched along with the name
  if (isKey(plain)) node.append(icon("key-round")); else node.dataset.initials = initials(plain);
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

/// For a filter in a table, where "me" stands for whoever is signed in
const personOption = (value, text) => person(text, value === "me" ? me : value.includes("/") ? value : undefined);

/// Parts of a line with something between them. Leaves out the empty ones.
const joined = (parts, between = " · ") => parts.filter(Boolean).flatMap((part, i) => [i > 0 && between, part]);

// ---- Who is around ----

const isAround = ({ id, around }) => around && id !== me;

function learnPeople(reply) {
  me = reply.me;
  people = new Map(reply.people.map((one) => [one.id, one]));
  peopleByName = new Map();
  for (const one of reply.people) for (const name of one.names) peopleByName.set(name, peopleByName.has(name) ? null : one);
  document.querySelectorAll(".face:not([data-chosen])").forEach(drawFace);
  document.querySelectorAll(".here").forEach(drawHere);
  drawAround();
}

const others = () => [...people.values()].filter(isAround).sort((a, b) => a.name.localeCompare(b.name));

/// The search or investigation that someone has open, as a link
function placeLink({ at }) {
  const href = at.search ? `#/search/${at.search}` : `#/investigation/${at.investigation}`;
  return el("span", { className: "hint" }, at.search ? "Has a search open: " : "Has an investigation open: ",
    el("a", { href, onclick: () => $("around-list").hidePopover() }, at.search ? searchLabel(at) : at.name));
}

const SHOWN_FACES = 3;
let aroundDrawn = "";

/// The faces at the top of every page. Without anyone else around, there is nothing to see.
function drawAround() {
  const all = others();
  // Leave the list alone when nothing changed, so that it can be read and clicked
  const now = JSON.stringify(all);
  if (now === aroundDrawn) return;
  aroundDrawn = now;
  $("around").hidden = !all.length;
  if (!all.length && $("around-list").matches(":popover-open")) $("around-list").hidePopover();
  const more = all.length - SHOWN_FACES;
  $("around-button").replaceChildren(...all.slice(0, SHOWN_FACES).map(({ name, id }) => face(name, id)), more > 0 ? el("span", { className: "more-faces" }, `+${count(more)}`) : "");
  $("around-button").ariaLabel = `Around now: ${count(all.length)}`;
  $("around-button").dataset.tip = `${all.slice(0, 10).map(({ name }) => name).join(", ")}${all.length > 10 ? ` and ${count(all.length - 10)} more` : ""}`;
  $("around-list").replaceChildren(el("h2", {}, "Around now"),
    el("ul", {}, all.map((one) => el("li", {}, el("p", { className: "strong" }, person(one.name, one.id)), one.at && el("p", {}, placeLink(one))))));
}

/// Who else has the same search or investigation open, for its page
function hereToo() {
  const node = el("p", { className: "here sub" });
  drawHere(node);
  return node;
}

function drawHere(node) {
  const [, page, id] = addressParts();
  const here = others().filter(({ at }) => at && id && String(at[page]) === id);
  const key = here.map((one) => one.id).join();
  if (node.dataset.key === key) return;
  node.dataset.key = key;
  node.replaceChildren(...(here.length ? [...personList(here).filter(Boolean), here.length > 1 ? " have this open too" : " has this open too"] : []));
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
  people = new Map();
  peopleByName = new Map();
  drawAround();
  $("around-list").replaceChildren();
}

document.addEventListener("visibilitychange", () => { if (!document.hidden && user) lookAround(); });

// ---- One's own profile ----

const PICTURE_SIDE = 256;

/// The middle of a picture as a small JPEG, in a data: address. So the file itself, and
/// what a phone writes in it, never leaves this computer. The server checks it again.
async function smallPicture(file) {
  let picture;
  try {
    picture = await createImageBitmap(file);
  } catch {
    throw new Error("This browser can't read that picture. Try a JPEG or PNG file");
  }
  const side = Math.min(picture.width, picture.height);
  const canvas = el("canvas", { width: PICTURE_SIDE, height: PICTURE_SIDE });
  const draw = canvas.getContext("2d");
  draw.fillStyle = "#fff";
  draw.fillRect(0, 0, PICTURE_SIDE, PICTURE_SIDE);
  draw.imageSmoothingQuality = "high";
  draw.drawImage(picture, (picture.width - side) / 2, (picture.height - side) / 2, side, side, 0, 0, PICTURE_SIDE, PICTURE_SIDE);
  picture.close();
  return canvas.toDataURL("image/jpeg", 0.92);
}

const ownZone = () => Intl.DateTimeFormat().resolvedOptions().timeZone;

/// The time where someone is, if they show it
function localTime(zone) {
  try {
    const now = new Intl.DateTimeFormat("en-GB", { timeZone: zone, weekday: "short", hour: "2-digit", minute: "2-digit" }).format(new Date());
    return `${now} in ${cityOf(zone)}`;
  } catch {
    return ""; // this browser doesn't know that zone
  }
}

/// Who someone is, how to reach them and what they have open
function openPerson(one) {
  const picture = face(one.name, one.id);
  picture.classList.add("large");
  const isLink = /^https?:\/\/\S+$/.test(one.contact ?? "");
  const line = (name, ...value) => el("div", {}, el("dt", {}, name), el("dd", {}, ...value));
  const at = one.at && isAround(one);
  openDialog(one.name, el("div", { className: "own-picture" }, picture, el("div", {},
    one.role && el("p", { className: "own-name" }, one.role),
    el("p", { className: "sub" }, one.id === me ? "This is how others see you." : one.around ? "Around now" : "Not around"))),
  el("dl", { className: "person-facts" },
    one.contact && line("Reach them", isLink ? el("a", { href: one.contact, target: "_blank", rel: "noreferrer" }, one.contact) : one.contact),
    one.time_zone && localTime(one.time_zone) && line("Local time", localTime(one.time_zone)),
    at && line("Has open", el("a", { href: one.at.search ? `#/search/${one.at.search}` : `#/investigation/${one.at.investigation}` }, one.at.search ? searchLabel(one.at) : one.at.name))),
  el("p", { className: "buttons" },
    el("a", { className: "button", href: `#/searches?${new URLSearchParams({ analyst: one.id })}` }, icon("history"), "Searches"),
    el("a", { className: "button", href: `#/investigations?${new URLSearchParams({ status: "all", person: one.id })}` }, icon("folder-open"), "Investigations"),
    one.id === me && el("button", { type: "button", onclick: () => { $("dialog").close(); openProfile(); } }, icon("pencil"), "Edit profile")));
  $("dialog").querySelectorAll("a[href^='#']").forEach((link) => link.addEventListener("click", () => $("dialog").close()));
}

// A click on a name shows who that is, unless it does something else there. Quick find does the
// same with a keyboard.
document.addEventListener("click", ({ target }) => {
  const name = target.closest?.(".person");
  if (!name || target.closest("a, button, label, summary, [role=option]")) return;
  const picture = name.querySelector(".face");
  const one = personOf(picture.dataset.name, picture.dataset.id);
  if (one) openPerson(one);
});

/// One's own page in the menu, to make it personal
function openProfile() {
  const problem = el("p", { className: "r-bad", role: "alert", hidden: true });
  const status = el("p", { className: "unseen", role: "status" });
  const preview = face(user, me);
  preview.classList.add("large");
  let chosen = null;
  const work = async (button, what) => {
    button.disabled = true;
    problem.hidden = true;
    try {
      await what();
    } catch (error) {
      problem.textContent = `${upper(error.message)}.`;
      problem.hidden = false;
    }
    button.disabled = false;
  };
  const send = async (picture) => {
    await api("people/picture", { picture });
    learnPeople(await api("people"));
    $("dialog").close();
  };
  const file = el("input", { type: "file", accept: "image/*", hidden: true, onchange: () => work(choose, async () => {
    if (!file.files[0]) return;
    const small = await smallPicture(file.files[0]);
    file.value = "";
    chosen = small.split(",")[1];
    preview.querySelector("img")?.remove();
    preview.dataset.chosen = "";
    preview.append(el("img", { src: small, alt: "" }));
    status.textContent = "Picture chosen. Save it to use it.";
    save.hidden = false;
    save.focus();
  }) });
  const choose = el("button", { type: "button", onclick: () => file.click() }, icon("camera"), people.get(me)?.picture ? "Change picture" : "Add picture");
  const save = el("button", { type: "button", className: "primary", hidden: true, onclick: () => work(save, () => send(chosen)) }, icon("check"), "Save");
  const remove = people.get(me)?.picture && el("button", { type: "button", onclick: () => work(remove, () => send(null)) }, icon("trash-2"), "Remove picture");
  openDialog("Your profile", el("div", { className: "own-picture" }, preview, el("div", {}, el("p", { className: "own-name" }, user),
    el("p", { className: "sub" }, "Everyone who uses lauger here sees your profile."),
    el("p", { className: "buttons" }, save, choose, remove))),
  file, status, problem, aboutForm(people.get(me)));
}

/// What someone says about themselves
function aboutForm(own) {
  const problem = el("p", { className: "r-bad", role: "alert", hidden: true });
  const role = el("input", { type: "text", id: "own-role", value: own?.role ?? "", maxLength: 100, placeholder: "Threat hunter, night shift", autocomplete: "off" });
  const contact = el("input", { type: "text", id: "own-contact", value: own?.contact ?? "", maxLength: 200, placeholder: "#soc-hunting in Slack, phone 5512", autocomplete: "off" });
  // Stays as it is until someone unticks it, also on a computer elsewhere
  const zone = own?.time_zone ?? ownZone();
  const shown = el("input", { type: "checkbox", id: "own-zone", checked: Boolean(own?.time_zone) });
  const save = el("button", { className: "primary" }, icon("check"), "Save profile");
  const field = (input, label) => el("div", { className: "field" }, el("div", { className: "label" }, el("label", { htmlFor: input.id }, label)), input);
  return el("form", { onsubmit: async (event) => {
    event.preventDefault();
    save.disabled = true;
    problem.hidden = true;
    try {
      await api("people/profile", { role: role.value, contact: contact.value, time_zone: shown.checked ? zone : null });
      learnPeople(await api("people"));
      $("dialog").close();
    } catch (error) {
      problem.textContent = `${upper(error.message)}.`;
      problem.hidden = false;
    }
    save.disabled = false;
  } }, field(role, "Role"), field(contact, "How to reach you"),
  el("p", {}, el("label", { className: "check" }, shown, `Show my local time (${cityOf(zone)})`)), problem, el("p", { className: "buttons" }, save));
}

/// For admins: who has a picture, to remove one that doesn't belong here
/// For admins: who has a session, and a way to end it
async function drawSignedIn(node) {
  const { people: all } = await api("admin/sign-ins");
  const rows = all.map(({ id, name, sessions, since, used }) => {
    const end = iconButton("log-out", "Sign out", () => askReason(`Sign out ${name}`,
      "This ends all of their sessions. Their searches carry on. They can sign in again unless their account is disabled in Elasticsearch.",
      "Sign out", "log-out", async (reason) => {
        await api("admin/sign-ins/end", { id, reason });
        await drawSignedIn(node);
      }), { label: `Sign out ${name}` });
    return [person(name, id), mono(id), num(count(sessions)), minute(since), ago(used), el("td", { className: "tools" }, name !== user && end)];
  });
  node.replaceChildren(...(rows.length ? [el("h2", {}, "Signed in"),
    table(["Name", "Realm and user name", num("Sessions", "th"), "Since (UTC)", "Last active", actionsHead()], rows)] : []));
}

async function drawPictures(node) {
  learnPeople(await api("people"));
  const rows = [...people.values()].filter(({ picture }) => picture).map(({ id, name }) => {
    const remove = iconButton("trash-2", "Remove the picture", () => act(remove, async () => {
      await api("admin/people/remove-picture", { id });
      await drawPictures(node);
    }), { label: `Remove the picture of ${name}` });
    return [person(name, id), mono(id), el("td", { className: "tools" }, remove)];
  });
  node.replaceChildren(...(rows.length ? [el("h2", {}, "Profile pictures"), table(["Name", "Realm and user name", actionsHead()], rows)] : []));
}
