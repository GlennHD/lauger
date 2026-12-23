// What each person chose for themselves: the time zone in which the page shows times, the
// Kibana space of "Open in Kibana", and the time range of a new search. Uses the helpers in app.js, once both have loaded.
"use strict";

// ---- Times ----

// Null shows UTC, which is what the server, the API and downloaded files always use
let zone = null;

const formatIn = (name) => new Intl.DateTimeFormat("sv-SE", { timeZone: name, dateStyle: "short", timeStyle: "medium" });

/// `name` is a time zone, "computer" for that of the browser, or null for UTC.
function setZone(name) {
  try {
    const known = name === "computer" ? Intl.DateTimeFormat().resolvedOptions().timeZone : name;
    zone = known && !/^(Etc\/)?(UTC|GMT)$/.test(known) ? { name: known, short: shortZone(known) ?? cityOf(known), format: formatIn(known) } : null;
  } catch {
    zone = null; // a zone that this browser doesn't know
  }
}

/// "America/New_York" is shown as "New York". This must be next to every time on the page.
const cityOf = (name) => name.split("/").at(-1).replaceAll("_", " ");
/// "CT" for Chicago, as people there write it. Null where English has no such short name.
function shortZone(name) {
  const parts = new Intl.DateTimeFormat("en-US", { timeZone: name, timeZoneName: "shortGeneric" }).formatToParts(new Date());
  const short = parts.find(({ type }) => type === "timeZoneName").value;
  return /^[A-Z]{2,4}$/.test(short) && short !== "GMT" ? short : null;
}
const zoneName = () => (zone ? zone.short : "UTC");

/// A time in the chosen zone, such as "2026-12-23 14:20:05"
const clock = (text) => (zone ? zone.format.format(new Date(text)) : utc(text));
const day = (text) => clock(text).slice(0, 10);
const bothClocks = (text) => (zone ? `${clock(text)} ${zoneName()}\n${utc(text)} UTC` : `${utc(text)} UTC`);

/// For headings of columns with times
const zoned = (heading) => (typeof heading === "string" ? heading.replace("(UTC)", `(${zoneName()})`) : heading);

/// For fields where someone types a time
const toInput = (time) => clock(time).slice(0, 16).replace(" ", "T");
function fromInput(text) {
  const wanted = Date.parse(`${text}Z`);
  const ahead = (time) => Date.parse(`${clock(time).replace(" ", "T")}Z`) - Math.floor(time / 1000) * 1000;
  // The second try is for hours close to where the clocks change
  return isNaN(wanted) ? wanted : wanted - ahead(wanted - ahead(wanted));
}

// ---- Choosing ----

const COMMON_ZONES = [
  ["America/New_York", "Eastern (ET)"], ["America/Chicago", "Central (CT)"], ["America/Denver", "Mountain (MT)"], ["America/Phoenix", "Arizona (MST)"],
  ["America/Los_Angeles", "Pacific (PT)"], ["America/Anchorage", "Alaska (AKT)"], ["Pacific/Honolulu", "Hawaii (HST)"],
  ["Europe/London", "United Kingdom"], ["Europe/Berlin", "Central Europe"], ["Asia/Kolkata", "India"], ["Asia/Tokyo", "Japan"], ["Australia/Sydney", "Sydney"],
];
const USUAL_DAYS = 30;

/// What the form for a new search begins with
function setDays(days) {
  const text = String(days ?? USUAL_DAYS);
  const listed = [...$("range").options].some(({ value }) => value === text);
  $("range").value = listed ? text : "days";
  if (!listed) $("days").value = text;
}

async function loadPreferences() {
  try {
    const { time_zone, days } = await api("preferences");
    setZone(time_zone);
    setDays(days);
  } catch {
    setZone(null); // the page works without
  }
  $("menu-zone").textContent = `Times in ${zoneName()}`;
  drawRange();
}

async function openPreferences() {
  const writes = isWriting(); // before the dialog counts as writing too
  const now = await api("preferences");
  const own = Intl.DateTimeFormat().resolvedOptions().timeZone;
  const option = (value, text) => el("option", { value, selected: (now.time_zone ?? "") === value }, text);
  const names = Intl.supportedValuesOf("timeZone").filter((name) => name !== "UTC" && !COMMON_ZONES.some(([common]) => common === name));
  if (now.time_zone && now.time_zone !== "computer" && !names.includes(now.time_zone) && !COMMON_ZONES.some(([common]) => common === now.time_zone)) names.push(now.time_zone);
  const zones = el("select", { id: "time-zone", onchange: () => drawNow() },
    option("", "UTC"), option("computer", `This computer's: ${cityOf(own)}`),
    el("optgroup", { label: "Common" }, COMMON_ZONES.map(([name, text]) => option(name, text))),
    // By city, so that typing one finds it
    el("optgroup", { label: "All, by city" }, names.map((name) => [name, `${cityOf(name)}, ${name.split("/").slice(0, -1).join(", ").replaceAll("_", " ")}`])
      .sort(([, a], [, b]) => a.localeCompare(b)).map(([name, text]) => option(name, text))));
  const example = el("p", { className: "hint" });
  const drawNow = () => {
    const name = zones.value === "computer" ? own : zones.value;
    example.textContent = `Now it is ${name ? formatIn(name).format(new Date()).slice(0, 16) : utc(Date.now()).slice(0, 16)}. Files and summaries for a ticket stay in UTC.`;
  };
  drawNow();
  const space = now.team_space !== null && el("input", { id: "kibana-space", value: now.kibana_space ?? "", placeholder: now.team_space, autocomplete: "off", spellcheck: false, maxLength: 64 });
  const days = el("input", { id: "usual-days", type: "number", min: 1, max: 36500, required: true, value: now.days ?? USUAL_DAYS });
  const problem = el("p", { className: "r-bad", role: "alert", hidden: true });
  const save = el("button", { className: "primary" }, icon("check"), "Save");
  const field = (input, label, hint) => el("div", { className: "field" }, el("div", { className: "label" }, el("label", { htmlFor: input.id }, label)), input, hint);
  openDialog("Preferences", el("form", { onsubmit: async (event) => {
    event.preventDefault();
    save.disabled = true;
    try {
      const saved = await api("preferences", { time_zone: zones.value || null, kibana_space: space ? space.value.trim() || null : now.kibana_space, days: Number(days.value) === USUAL_DAYS ? null : Number(days.value) });
      const times = ["from", "to"].map((id) => [$(id), fromInput($(id).value)]);
      setZone(saved.time_zone);
      for (const [input, time] of times) if (!isNaN(time)) input.value = toInput(time);
      drawRange();
      $("dialog").close();
      // Draws everything again. What someone is writing stays, and new times come with the next page.
      if (!writes) location.reload();
    } catch (error) {
      problem.textContent = `${upper(error.message)}.`;
      problem.hidden = false;
      save.disabled = false;
    }
  } },
  field(zones, "Time zone", example),
  field(days, "Days back in a new search", null),
  space && field(space, "Kibana space", el("p", { className: "hint" }, "For Open in Kibana. It is the name after /s/ in Kibana's address. Empty uses the team's.")),
  problem, el("p", { className: "buttons" }, save)));
}
