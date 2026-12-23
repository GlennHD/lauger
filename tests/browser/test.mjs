// Makes a search in a real browser against the simulated cluster in src/sim.rs,
// reads the results, and checks each page for accessibility problems with axe,
// in light and dark. See README.md in this folder.
import { AxeBuilder } from "@axe-core/playwright";
import { spawn, spawnSync } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { chromium } from "playwright";

const root = new URL("../..", import.meta.url).pathname;
const dir = mkdtempSync(join(tmpdir(), "lauger-browser-"));
const port = 8765;
const site = `http://127.0.0.1:${port}`;
const started = [];

/// Start a program and wait until it prints a line that matches.
function start(command, args, env, ready) {
  // In a group of its own, so that stopping cargo also stops the test it runs
  const child = spawn(command, args, { cwd: root, env: { ...process.env, ...env }, detached: true });
  started.push(child);
  return new Promise((resolve, reject) => {
    let output = "";
    const read = (data) => {
      output += data;
      const found = output.match(ready);
      if (found) resolve(found[0]);
    };
    child.stdout.on("data", read);
    child.stderr.on("data", read);
    child.on("exit", (code) => reject(new Error(`${command} ended with ${code}:\n${output.slice(-4000)}`)));
    child.on("error", reject);
  });
}

function check(condition, message) {
  if (!condition) throw new Error(message);
}

const problems = [];

/// Let the list of searches take a while to load. Returns what ends that.
async function slowList(page) {
  await page.route(/\/api\/searches\?/, async (route) => {
    await new Promise((resolve) => { setTimeout(resolve, 500); });
    await route.continue();
  });
  return () => page.unrouteAll({ behavior: "wait" }); // or a request on its way would fail
}

/// axe in both color schemes
async function accessible(page, name) {
  for (const colorScheme of ["light", "dark"]) {
    await page.emulateMedia({ colorScheme, reducedMotion: "reduce" });
    const { violations } = await new AxeBuilder({ page }).analyze();
    for (const { id, help, nodes } of violations) {
      const where = nodes.slice(0, 5).map((node) => node.target.join(" ")).join(", ");
      problems.push(`${name}, ${colorScheme}: ${id}: ${help} (${where})`);
    }
  }
}

/// The version is at the bottom of every page.
const showsVersion = (page) => page.locator("#version").getByText(/^lauger (build-)?\d/).waitFor();

/// The home page of someone new leads to a first search, and takes pasted IOCs along.
async function firstVisit(page) {
  await page.goto(site);
  await page.waitForFunction(() => document.querySelector(".brand img").naturalWidth > 0); // the icon loads
  await page.getByRole("heading", { name: "Your first search" }).waitFor();
  check(await page.evaluate(() => document.activeElement.id === "look-up-iocs"), "IOCs can't be pasted right away");
  await page.keyboard.insertText("203.0.113.9\nnot an IOC!");
  await page.getByText("1 IOC, not searched before, 1 problem").waitFor();
  await accessible(page, "home, for someone new");
  await page.getByRole("button", { name: "Search for these" }).click();
  await page.getByRole("heading", { name: "New search", level: 1 }).waitFor();
  await page.waitForFunction(() => iocRecords().length === 3);
  check((await page.evaluate(() => iocRecords()[1].ioc)) === "not an IOC!", "a line that is no IOC was dropped without a word");
  await page.goto(`${site}/#/`);
  check((await page.getByLabel("Look up IOCs").inputValue()) === "", "the IOCs are still on the home page");
  await page.goto(`${site}/#/new`);
  await page.getByRole("button", { name: "Clear the table" }).click();

  // IOCs from the text of a report, without its harmless links
  await page.getByRole("button", { name: "From text" }).click();
  await page.getByLabel("Text", { exact: true }).fill("Nothing here.");
  await page.getByRole("button", { name: "Find IOCs" }).click();
  await page.getByText("No IOCs were found in this text.").waitFor();
  await page.getByLabel("Text", { exact: true }).fill("Beacons go to c2.bad[.]example, see https://vendor.example/blog");
  await accessible(page, "text of a report");
  await page.getByRole("button", { name: "Find IOCs" }).click();
  await page.getByText("Found 2 IOCs, 1 of them not selected.").waitFor();
  await accessible(page, "IOCs from text");
  await page.getByRole("button", { name: "Add 1 IOC to the table" }).click();
  await page.getByText("Added 1 row from the text. 1 IOC was left unselected.").waitFor();
  check((await page.evaluate(() => iocRecords()[0].comment)).includes("c2.bad[.]example"), "the text around an IOC is not its comment");
  await page.getByRole("button", { name: "Clear the table" }).click();
}

/// With searches, it shows how they ended, and what is known about an IOC.
async function visitHome(page) {
  await page.goto(`${site}/#/`);
  const searches = page.locator("#home-lists section", { has: page.getByRole("heading", { name: "Searches" }) });
  await searches.locator("li", { hasText: "1 IOC matched so far" }).getByText("Partial", { exact: true }).first().waitFor();
  await page.getByRole("heading", { name: "Found lately" }).waitFor();
  await page.getByRole("heading", { name: "Open investigations" }).waitFor();
  check((await page.getByRole("heading", { name: "Your first search" }).count()) === 0, "someone with searches is told how to begin");
  await page.getByLabel("Look up IOCs").fill("198.51.100.3\n203.0.113.9\n203.0.113.200");
  await page.getByText("3 IOCs, 2 searched before").waitFor();
  const lines = await page.locator("#look-up-past li").allInnerTexts();
  check(lines.length === 2 && lines[0].includes("Match") && !/no match/i.test(lines[1]), `the look-up says ${lines}`);
  await accessible(page, "home");
  const says = await page.evaluate(() => {
    const one = { can_read: true, matches: 0, progress: { done: 999, total: 1000 } };
    return [{ state: "searching" }, { state: "waiting" }, { state: "ready" }, { state: "stopped" }, { state: "partial" },
      { state: "complete", can_read: false, matches: null }].map((other) => ({ ...one, ...other })).map((other) => `${stateMark(other).textContent}: ${foundText(other)}`).join("; ");
  });
  check(says === "Searching 99%: ; Waiting: ; Ready: ; Stopped: ; Partial: No match so far; Completed: Results hidden", `the home page says ${says}`);
  await page.getByLabel("Look up IOCs").fill("");
}

/// Look at something else until the bell says that the search ended, and go back to it.
async function hearAboutIt(page) {
  await page.goto(`${site}/#/searches`);
  const news = page.locator("#news");
  await news.locator("li", { hasText: "1 IOC matched so far" }).getByText("Partial", { exact: true }).waitFor({ state: "attached" });
  check(/^\(1\) Searches - lauger$/.test(await page.title()), `the title was "${await page.title()}"`);
  await page.getByRole("button", { name: "Notifications, 1 new" }).click();
  const item = await news.locator("li").innerText();
  check(item.includes("Test range") && !item.includes(".ds-logs"), `the notification is "${item}"`);
  await accessible(page, "notifications");
  const read = page.waitForResponse((reply) => reply.url().endsWith("/notifications") && reply.ok());
  await news.getByRole("link").click();
  await page.waitForFunction(() => document.title.startsWith("Partial: Test range"));
  const { notifications } = await (await read).json();
  check(notifications.length === 1 && notifications[0].read, "the notification was not marked as read");
}

/// Who is in the matching events, and the results as text for a ticket. Both say what is missing.
async function whoWasAffected(page) {
  const heading = page.getByRole("heading", { name: "Computers and users" });
  await heading.waitFor();
  const reply = { affected: [
    { kind: "computer", field: "host.name", name: "pc-<b>1</b>", iocs: ["198.51.100.3"], events: 4, first: "2026-07-01T10:00:00Z", last: "2026-07-02T10:00:00Z" },
    { kind: "user", field: "user.name", name: "ann", iocs: ["198.51.100.3"], events: 3, first: null, last: null },
  ], total: 2, nameless: 0, complete: false, over_time: { from: "2026-07-01T00:00:00Z", step_ms: 86_400_000, total: 2, iocs: [
    { ioc: "198.51.100.3", ioc_type: "ip", counts: [3, 0, 1], unplaced: 1 }, { ioc: "203.0.113.9", ioc_type: "ip", counts: [0, 1, 0], unplaced: 0 }] } };
  await page.route(/\/affected$/, (route) => route.fulfill({ json: reply }));
  await page.reload();
  const times = page.locator("#search .over-time");
  await times.getByText("Saved events in steps of a day. There may be more").waitFor();
  check((await times.locator("li").count()) === 1, "an IOC with one event is shown over time");
  await times.getByRole("img", { name: "4 saved events, in 2 of 3 steps. 1 more without a usable time" }).waitFor();
  const part = page.locator("#search section", { has: heading });
  await part.getByText("There may be more").waitFor();
  await part.getByRole("button", { name: "1 user" }).click();
  check((await part.locator("tbody tr").count()) === 1, "computers are shown among the users");
  await accessible(page, "computers and users");
  await part.getByRole("button", { name: "Show events of ann" }).click();
  await page.locator(".pill", { hasText: "user.name is ann" }).waitFor();
  await page.getByRole("button", { name: "More", exact: true }).click();
  await page.getByRole("button", { name: "Summary for a ticket" }).click();
  const text = await page.locator("dialog pre").innerText();
  for (const line of ["Test range: Partial", "Match (1)\n- 198[.]51[.]100[.]3, ", "Partial (2)\n", "- 203[.]0[.]113[.]9, ", "(there may be more)\n- pc-<b>1</b> (computer): 1 IOC, 4 events"]) {
    check(text.includes(line), `the summary does not say "${line}":\n${text}`);
  }
  check(!/no match/i.test(text), "the summary claims no match for data not searched");
  await accessible(page, "summary for a ticket");
  await page.keyboard.press("Escape");
  await page.unroute(/\/affected$/);
  await followLead(page);
  await page.reload();
  await heading.waitFor();
}

/// Save the table as a list, and fill the table from it again.
async function useLists(page) {
  const rows = () => page.evaluate(() => JSON.stringify(iocRecords()));
  const before = await rows();
  const open = page.getByRole("button", { name: "Lists", exact: true });
  await open.click();
  await page.getByLabel("Name of the list").fill("Phish <b>");
  await page.getByRole("button", { name: "Save as a list" }).click();
  await page.getByText("Saved as the list Phish <b>.").waitFor();
  await page.getByRole("button", { name: "Clear the table" }).click();
  await open.click();
  await page.getByRole("button", { name: "Add Phish <b>" }).click();
  await page.getByText("Added 3 rows from the list Phish <b>.").waitFor();
  await page.locator("#iocs .note", { hasText: "Very common: Google public DNS" }).waitFor();
  const plain = (text) => JSON.parse(text).map(({ ioc, comment }) => `${ioc} ${comment}`).sort().join();
  check(plain(await rows()) === plain(before), `the list came back as ${await rows()}`);
  await open.click();
  await page.getByText("Its 3 IOCs will be replaced.").waitFor();
  await accessible(page, "lists of IOCs");
  await page.getByRole("button", { name: "Delete Phish <b>" }).click();
  await page.getByRole("button", { name: "Delete", exact: true }).click();
  await page.getByText("Everyone can use the lists.").waitFor();
  await page.keyboard.press("Escape");
}

/// Put the search in an investigation, and work on that together with a colleague.
async function investigate(page, id) {
  await page.getByRole("button", { name: "Add to an investigation" }).click();
  await page.getByRole("button", { name: "New investigation" }).click();
  await page.getByLabel("Title").fill("Beacons from the test range");
  await page.getByLabel("Tags").fill("phishing, test");
  await accessible(page, "new investigation");
  await page.getByRole("button", { name: "Create" }).click();
  await page.getByRole("heading", { name: "Beacons from the test range" }).waitFor();
  const investigation = `${site}/api/investigations/${page.url().split("/").at(-1)}`;
  const results = page.locator("#investigation table").first();
  await results.getByText("203.0.113.9").waitFor();
  check(!(await results.innerText()).includes("no match"), "the investigation claims no match for data not searched");

  await results.getByRole("button", { name: "Say what the match" }).click();
  await page.getByRole("textbox", { name: "Reason", exact: true }).fill("Seen in a <b>real</b> attack");
  await page.locator("dialog").getByRole("button", { name: "Save" }).click();
  await results.getByText("Seen in a <b>real</b> attack").waitFor();

  await page.getByLabel("New note").fill("First look");
  await page.getByRole("button", { name: "Add note" }).click();
  await page.locator(".note-card", { hasText: "First look" }).waitFor();
  await page.getByRole("button", { name: "Change note" }).click();
  await page.getByLabel("Note", { exact: true }).fill("My version");
  // A colleague is faster, so nothing may be overwritten without asking
  const { notes } = await (await fetch(investigation)).json();
  await fetch(`${investigation}/notes/${notes[0].id}`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ version: notes[0].version, text: "Their version" }),
  });
  await page.locator("dialog").getByRole("button", { name: "Save" }).click();
  await page.locator("dialog").getByText("Their version").waitFor();
  check((await page.getByLabel("Note", { exact: true }).inputValue()) === "My version", "the text being written was lost");
  await accessible(page, "note changed by two people");
  await page.getByRole("button", { name: "Save mine anyway" }).click();
  await page.locator(".note-card", { hasText: "My version" }).waitFor();

  // Another one with the same IOCs
  const { id: other } = await (await fetch(`${site}/api/investigations`, { method: "POST", headers: { "content-type": "application/json" },
    body: JSON.stringify({ title: "Same <b>campaign</b>", searches: [id] }) })).json();
  await page.reload();
  const same = page.getByRole("link", { name: "Same <b>campaign</b>" });
  await same.waitFor();
  check((await same.getAttribute("href")) === `#/investigation/${other}`, "the related investigation has another link");
  // 8.8.8.8 is in the search too, but it is very common
  await page.getByText("Same IOCs in Same <b>campaign</b> (2).").waitFor();
  await accessible(page, "investigation");

  // A checklist adds its steps once
  await page.getByRole("button", { name: "Checklists" }).click();
  await page.getByRole("button", { name: "New checklist" }).click();
  await page.locator("dialog").getByLabel("Name", { exact: true }).fill("Phish <b>");
  await page.locator("dialog").getByLabel("Steps").fill("Get the mail\n\nBlock the <i>sender</i>");
  await page.locator("dialog").getByRole("button", { name: "Save" }).click();
  for (const time of ["first", "second"]) {
    if (time === "second") await page.getByRole("button", { name: "Checklists" }).click();
    await page.getByRole("button", { name: "Add the steps of Phish <b>" }).waitFor();
    if (time === "second") await accessible(page, "checklists");
    await page.getByRole("button", { name: "Add the steps of Phish <b>" }).click();
    await page.locator(".step-list li", { hasText: "Block the <i>sender</i>" }).waitFor();
  }
  check((await page.locator(".step-list li").count()) === 2, "a checklist added its steps twice");
  for (const text of ["Get the mail", "Block the <i>sender</i>"]) {
    await page.getByRole("button", { name: `Change step: ${text}` }).click();
    await page.getByLabel("Step", { exact: true }).fill("");
    await page.locator("dialog").getByRole("button", { name: "Save" }).click();
    await page.locator(".step-list li", { hasText: text }).waitFor({ state: "detached" });
  }

  // Several matches get one assessment, without the ones that were unchecked
  await page.evaluate(() => {
    const [one] = invReport.results.filter(({ result }) => result === "match");
    invReport.results.push({ ...one, ioc: "192.0.2.1", mark: null }, { ...one, ioc: "192.0.2.2", mark: null });
    drawInvReport();
  });
  await page.getByRole("button", { name: "Assess 2 matches" }).click();
  await page.locator("dialog").getByRole("checkbox", { name: "192.0.2.2" }).uncheck();
  await page.getByRole("textbox", { name: "Reason", exact: true }).fill("Our scanner");
  await accessible(page, "assessing several matches");
  let marked;
  await page.route(/\/marks\/several$/, (route) => { marked = route.request().postDataJSON(); return route.fulfill({ json: {} }); });
  await page.locator("dialog").getByRole("button", { name: "Save" }).click();
  await page.locator("dialog").waitFor({ state: "hidden" });
  check(JSON.stringify(marked) === '{"iocs":[{"ioc":"192.0.2.1","ioc_type":"ip","replaces":null}],"mark":"suspicious","reason":"Our scanner"}', `assessed ${JSON.stringify(marked)}`);
  await page.unroute(/\/marks\/several$/);
  await page.reload();

  // Steps: someone else's change is shown, and what is done folds away
  await page.getByLabel("New step").fill("Ask <b>IT</b> for the disk");
  await page.getByRole("button", { name: "Add step" }).click();
  await page.getByRole("checkbox", { name: "Ask <b>IT</b> for the disk" }).waitFor();
  check((await page.getByLabel("New step").inputValue()) === "", "a step that was added is still in the box");
  await page.getByRole("button", { name: "Change step: Ask" }).click();
  await page.getByLabel("Step", { exact: true }).fill("Mine");
  const { steps } = await (await fetch(investigation)).json();
  await fetch(`${investigation}/steps/${steps[0].id}`, {
    method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ version: 1, text: "Theirs", done: false }),
  });
  await page.locator("dialog").getByRole("button", { name: "Save" }).click();
  await page.locator("dialog").getByText("Theirs").last().waitFor();
  await accessible(page, "step changed by two people");
  await page.getByRole("button", { name: "Save mine anyway" }).click();
  await page.getByRole("checkbox", { name: "Mine" }).click();
  await page.getByText("1 done").waitFor();
  await accessible(page, "investigation with a step that is done");

  // The timeline is in order, and someone else's change is shown
  for (const [time, text] of [["2026-07-02T10:00:05", "pc-1 calls <b>out</b>"], ["2026-07-01T08:00", "The mail arrives"]]) {
    await page.getByRole("button", { name: "Add to the timeline" }).click();
    await page.locator("dialog").getByLabel("Time").fill(time);
    await page.locator("dialog").getByLabel("What happened").fill(text);
    await page.locator("dialog").getByRole("button", { name: "Save" }).click();
    await page.locator("#investigation td.entry", { hasText: text }).waitFor();
  }
  const told = (await page.locator("#investigation td.entry").allInnerTexts()).join();
  check(told === "The mail arrives,pc-1 calls <b>out</b>", `the timeline is ${told}`);
  await page.getByRole("button", { name: "Change entry: pc-1" }).click();
  await page.locator("dialog").getByLabel("What happened").fill("pc-1 calls home");
  const { timeline } = await (await fetch(investigation)).json();
  check(timeline[1].time.startsWith("2026-07-02T10:00:05"), `the entry is at ${timeline[1].time}`);
  await fetch(`${investigation}/timeline/${timeline[1].id}`, {
    method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ version: 1, time: timeline[1].time, text: "Theirs" }),
  });
  await page.locator("dialog").getByRole("button", { name: "Save" }).click();
  await page.locator("dialog").getByText("Theirs").last().waitFor();
  await accessible(page, "timeline changed by two people");
  await page.getByRole("button", { name: "Save mine anyway" }).click();
  await page.locator("#investigation td.entry", { hasText: "pc-1 calls home" }).waitFor();
  await accessible(page, "investigation with a timeline");

  // As if only newer events were not searched for one of them
  await page.route(/investigations\/\d+\/report$/, async (route) => {
    const reply = await route.fetch();
    const report = await reply.json();
    const row = report.results.find(({ result }) => result === "partial");
    Object.assign(row, { result: "no match until", until: "2026-07-01T10:00:59.999+00:00", reasons: ["other times"] });
    report.partial -= 1;
    report.no_matches_until = 1;
    await route.fulfill({ response: reply, json: report });
  });
  await page.evaluate(() => refreshInvestigation());
  await results.getByText("no match until 2026-07-01 10:00 UTC").waitFor();
  await page.getByRole("button", { name: "1 no match until" }).waitFor();
  await accessible(page, "no match until");
  await page.getByRole("button", { name: "Close", exact: true }).click();
  await page.locator("dialog").getByText("1 IOC had no match only until the time in the table").waitFor();
  await page.keyboard.press("Escape");
  // What came first, with a word about what may be missing
  const order = await page.evaluate(() => {
    const one = (ioc, from, to, more) => ({ ioc, first_match: from, last_match: to, events: 3, coverage: "complete", ...more });
    const day = (n) => `2026-07-0${n}T00:00:00Z`;
    const lines = (rows) => orderOfMatches(rows).flatMap((node) => [...node.querySelectorAll("li")].map((line) => [line.firstChild.textContent, line.querySelector("i").style.left, line.querySelector("i").style.width, /may be more/.test(line.textContent)].join()));
    const rows = [one("b", day(3), day(5), { coverage: "partial" }), one("a", day(1), day(1)), one("c", null, null)];
    const many = orderOfMatches(Array.from({ length: 20 }, () => rows[0]))[0];
    const few = many.querySelectorAll("li").length;
    many.querySelector("button").click();
    return [...lines(rows), lines(rows.slice(1)).length, few, many.querySelectorAll("li").length].join(" ");
  });
  check(order === "a,0%,0%,false b,50%,50%,true 0 15 20", `the order of matches is ${order}`);
  await page.unroute(/investigations\/\d+\/report$/);

  await page.goto(`${site}/#/search/${id}`);
  await page.getByRole("link", { name: "Beacons from the test range" }).waitFor();
  await page.goto(`${site}/#/investigations`);
  await page.getByRole("link", { name: "Beacons from the test range" }).waitFor();
  await accessible(page, "list of investigations");
  const file = await fetch(`${investigation}/report.html`);
  check(file.ok && !(await file.text()).includes("<b>real</b>"), "the report does not escape what people write");
}

/// A tab that was open during an update gets the new page, but never while someone is writing.
async function updateUnderneath(page) {
  let id = "a newer page";
  const pretend = async (route) => {
    const reply = await route.fetch();
    await route.fulfill({ response: reply, headers: { ...reply.headers(), "x-lauger-page": id } });
  };
  const loads = [];
  const note = (request) => request.isNavigationRequest() && loads.push(request.url());
  const updated = page.locator("#updated");
  await page.goto(`${site}/#/new`);
  await page.reload();
  const ioc = page.getByLabel("IOC", { exact: true }).first();
  await ioc.fill("203.0.113.77");
  page.on("request", note);
  await page.route(/\/api\//, pretend);
  // How long a running search still needs, in round numbers
  const times = await page.evaluate(() => [[0.5, []], [11.5, []], [130, ["cold", "frozen"]], [5000, ["frozen"]], [-1, []]]
    .map(([minutes, without]) => timeLeft({ time: new Date(Date.now() + minutes * 60_000).toISOString(), without })).concat(timeLeft(undefined)));
  check(times.join("|") === "Less than a minute left. |About 12 min left. |About 2 hours left, not counting cold and frozen data. |About 3 days left, not counting frozen data. ||", `the time left is ${times.join("|")}`);
  await page.evaluate(() => checkNews());
  await updated.waitFor();
  await accessible(page, "after an update");
  await page.getByRole("link", { name: "Metrics" }).click();
  await page.getByRole("heading", { name: "Metrics", level: 1 }).waitFor();
  check(loads.length === 0, "the page was loaded again while someone was writing");
  await page.getByRole("link", { name: "Searches" }).click();
  await page.getByRole("link", { name: "New search" }).click();
  check((await ioc.inputValue()) === "203.0.113.77", "an update lost what someone wrote");
  // With nothing to lose, the next page is the new one
  await ioc.fill("");
  await page.getByRole("link", { name: "Metrics" }).click();
  await page.waitForFunction(() => performance.getEntriesByType("navigation")[0].type === "reload" && sessionStorage.getItem("loaded-page"));
  await page.getByRole("heading", { name: "Metrics", level: 1 }).waitFor();
  // Something still serves the old page here, so it says so, and does not go on forever
  await updated.waitFor();
  await page.getByRole("link", { name: "Searches" }).click();
  await page.getByRole("heading", { name: "Searches", level: 1 }).waitFor();
  check(loads.length === 1, `the page was loaded ${loads.length} times after an update`);
  await page.unrouteAll({ behavior: "wait" }); // or a reply on its way would fail
  page.off("request", note);
  await page.reload();
  await page.getByRole("heading", { name: "Searches", level: 1 }).waitFor();
  check(!(await updated.isVisible()), "the page says that it is old, but it is not");
}

/// The menu at the top right has the team's links. Without sign-in it has no name and no way out.
async function openMenu(page) {
  const links = [{ name: "Kibana", address: "https://kibana.example.com/" }, { name: "Not a link", address: "javascript:alert(1)" }];
  await page.route(/\/api\/team-links$/, (route) => route.fulfill({ json: { links } }));
  await page.goto(`${site}/#/searches`);
  const button = page.getByRole("button", { name: "Menu", exact: true });
  const menu = page.locator("#user-menu");
  await button.click();
  const kibana = menu.getByRole("link", { name: "Kibana" });
  await kibana.waitFor();
  check((await kibana.getAttribute("rel")).includes("noopener"), "a link of the team can control lauger's tab");
  const shown = (await menu.innerText()).split("\n").map((line) => line.trim()).filter(Boolean).join();
  check(shown === "Find,Ctrl+K,Preferences,Times in UTC,Kibana,lauger on GitHub,About lauger", `the menu has ${shown}`);
  await accessible(page, "menu");
  await page.keyboard.press("Escape");
  await menu.waitFor({ state: "hidden" });

  // As if an admin called Ann had signed in
  await page.evaluate(() => showUser({ user: "ann", admin: true, version: null }));
  await page.getByRole("button", { name: "Menu of ann" }).click();
  await menu.getByRole("button", { name: "Sign out" }).waitFor();
  await accessible(page, "menu of an admin");
  await menu.getByRole("link", { name: "Admin" }).click();
  await page.getByRole("heading", { name: "Admin", level: 1 }).waitFor();
  check(!(await menu.isVisible()), "the menu stays open on the next page");
  await page.unroute(/\/api\/team-links$/);
  await page.goto(`${site}/#/`);
  await page.reload();
}

/// A reminder is set on the page of a search, and offers to search up to now when it is due.
async function remind(page) {
  await page.goto(`${site}/#/searches`);
  await page.locator("#searches tbody tr", { hasText: "Partial" }).first().locator("a").first().click();
  await page.getByRole("button", { name: "More", exact: true }).click();
  await page.getByRole("button", { name: "Remind me to search again" }).click();
  await page.getByLabel("Remind me").selectOption("14");
  await page.locator("dialog").getByRole("button", { name: "Save" }).click();
  await page.getByText(/^Every 2 weeks: next on \d{4}-/).waitFor();
  const id = page.url().split("/").at(-1);

  // As if two weeks went by
  const { searches } = await (await fetch(`${site}/api/searches?limit=200`)).json();
  const one = { ...searches.find((search) => search.id === id), reminder: { days: 14, due: "2026-01-01T00:00:00Z" } };
  let due = [one];
  await page.route(/\/api\/home/, async (route) => {
    const reply = await route.fetch();
    await route.fulfill({ response: reply, json: { ...await reply.json(), due } });
  });
  await page.goto(`${site}/#/`);
  await page.getByRole("heading", { name: "Time to search again" }).waitFor();
  await accessible(page, "a reminder that is due");
  due = [];
  await page.getByRole("button", { name: /^Skip this time/ }).click();
  await page.getByRole("heading", { name: "Time to search again" }).waitFor({ state: "detached" });
  await page.unroute(/\/api\/home/);

  await page.goto(`${site}/#/search/${id}`);
  await page.getByRole("button", { name: "Change reminder" }).click();
  await page.getByLabel("Remind me").selectOption({ label: "Never" });
  await page.locator("dialog").getByRole("button", { name: "Save" }).click();
  await page.getByRole("button", { name: "Change reminder" }).waitFor({ state: "detached" });
}

/// Ctrl+K finds searches, pages and what is known about an IOC, with the keyboard alone
async function quickFind(page) {
  await page.goto(`${site}/#/searches`);
  const first = page.locator("#searches tbody a").first();
  const address = await first.getAttribute("href");
  const name = "Found with the keyboard";
  await page.evaluate(([id, text]) => api(`searches/${id}/name`, { name: text }), [address.split("/").at(-1), name]);
  const box = page.getByRole("combobox", { name: "Quick find" });
  const options = page.getByRole("listbox", { name: "Found" }).getByRole("option");
  const press = async (text) => { await page.locator("#nav").waitFor(); await page.keyboard.press("Control+k"); await box.fill(text); };

  await press(name);
  await options.filter({ hasText: name }).first().waitFor();
  await accessible(page, "quick find");
  await page.keyboard.press("Enter");
  await page.waitForURL(`${site}/${address}`);

  await press("metri");
  await options.filter({ hasText: "Metrics" }).waitFor();
  await page.keyboard.press("Enter");
  await page.waitForURL(`${site}/#/metrics`);

  // An IOC that nobody searched for can only be searched for
  await press("quick-find.example");
  await options.filter({ hasText: "Search for quick-find.example" }).waitFor();
  check(await options.count() === 1, `quick find lists ${await options.allInnerTexts()}`);
  await page.keyboard.press("Enter");
  await page.waitForURL(`${site}/#/new`);
  check((await page.locator("#iocs [name=ioc]").evaluateAll((all) => all.map(({ value }) => value))).includes("quick-find.example"), "quick find didn't pass on the IOC");
  await page.reload();

  // What can't be looked up is said, not left out
  await page.route(/\/api\/investigations\?/, (route) => route.fulfill({ status: 500, json: { error: "broken" } }));
  await press("metri");
  await page.getByText("Could not look in: investigations.").waitFor();
  await page.unroute(/\/api\/investigations\?/);
  await page.keyboard.press("Escape");
  await page.locator("dialog").waitFor({ state: "hidden" });
}

/// Someone's own time zone and Kibana space, and that a typed time means what it says
async function choosePreferences(page) {
  await page.goto(`${site}/#/searches`);
  const made = page.locator("#searches td.time").first();
  await made.waitFor();
  const before = await made.innerText();
  const times = ["2026-03-08T07:59", "2026-03-08T08:00", "2026-11-01T06:30", "2026-11-01T08:30", "2026-07-01T00:00"];
  const thereAndBack = () => page.evaluate((all) => all.map((text) => toInput(fromInput(text))).join(), times);
  check(await thereAndBack() === times.join(), "a time in UTC changed");
  await page.getByRole("button", { name: "Menu", exact: true }).click();
  await page.locator("#user-menu").getByRole("button", { name: "Preferences" }).click();
  await page.locator("#time-zone").selectOption("Asia/Tokyo");
  await page.locator("#usual-days").fill("45");
  await accessible(page, "preferences");
  await page.locator("dialog").getByRole("button", { name: "Save" }).click();
  await page.getByRole("columnheader", { name: "Made (Tokyo)" }).waitFor();
  await made.waitFor();
  const hours = (Date.parse(`${await made.innerText()}Z`) - Date.parse(`${before}Z`)) / 3_600_000;
  check(hours === 9, `Tokyo is ${hours} hours ahead`);
  check(await thereAndBack() === times.join(), "a time in Tokyo changed");
  await page.goto(`${site}/#/new`);
  const range = await page.evaluate(() => { const own = readRange().last; setDays(90); const listed = $("range").value; setDays(null); return [own, listed, readRange().last].join(); });
  check(range === "45d,90,30d", `new searches begin with ${range}`);
  const summer = await page.evaluate(() => { setZone("America/Chicago"); return [fromInput("2026-07-01T07:00"), fromInput("2026-12-01T07:00")].map((time) => new Date(time).toISOString().slice(11, 16)).join(); });
  check(summer === "12:00,13:00", `7:00 in Chicago is ${summer}`);
  const short = await page.evaluate(() => ["America/New_York", "America/Chicago", "America/Phoenix", "Europe/London", null].map((name) => { setZone(name); return zoneName(); }).join());
  check(short === "ET,CT,MST,London,UTC", `the zones are called ${short}`);
  const odd = await page.evaluate(() => { setZone("Mars/Olympus"); return zoneName(); });
  check(odd === "UTC", `an unknown time zone is shown as ${odd}`);
  await page.evaluate(() => api("preferences", { time_zone: null, kibana_space: null, days: null }));
  await page.goto(`${site}/#/searches`);
  await page.reload();
  await page.getByRole("columnheader", { name: "Made (UTC)" }).waitFor();
}

/// The menu leads to a page that says which build runs, and admins choose when to install the next.
async function aboutAndUpdates(page) {
  await page.goto(`${site}/#/searches`);
  await page.getByRole("button", { name: "Menu", exact: true }).click();
  await page.locator("#user-menu").getByRole("link", { name: "About lauger" }).click();
  await page.locator("#about-version").getByText(/^(Build|Version) \d/).waitFor();
  check((await page.title()).endsWith("About - lauger"), `the title is ${await page.title()}`);
  await accessible(page, "about");

  // The server in this test has no updater and no admins, so its answers are made up
  const updates = { version: "build-57", updater: null, automatic: true, hours: null, set_by: null, set_at: null };
  const health = { since: "2026-01-01T00:00:00Z", requests: 5000, failed: { busy: 2, timeout: 0 }, elasticsearch: false,
    disk: { free: 30e9, size: 100e9, low: true }, saved: { searches: 40, bytes: 60e9, bytes_last_30_days: 90e9 } };
  const sent = [];
  await page.route(/\/api\/admin$/, (route) => route.fulfill({ json: {
    requests: { running: 0, frozen: 0, waiting: 0 }, most: { requests: 8, frozen_requests: 4 }, limits: {}, set_by: null, set_at: null,
    searches: [], names: [], owners: [], common_values: [], webhook: { sites: [], set: null, last: null }, team_links: [], updates, message: null, health,
  } }));
  await page.route(/\/api\/admin\/updates/, (route) => {
    sent.push([new URL(route.request().url()).pathname, route.request().postDataJSON()]);
    if (route.request().url().endsWith("/check")) updates.updater.looking = true;
    else if (route.request().url().endsWith("/now")) updates.updater.asked = true;
    else Object.assign(updates, route.request().postDataJSON(), { set_by: "eve", set_at: new Date().toISOString() });
    return route.fulfill({ json: updates });
  });
  await page.evaluate(() => { showUser({ user: "eve", admin: true, version: "build-57" }); location.hash = "#/admin/server"; });
  await page.getByText("This server doesn't update itself.").waitFor();
  await page.locator("#admin").getByRole("link", { name: "Status" }).click();
  for (const text of ["The disk is nearly full.", "Elasticsearch did not answer the last request.", "full in about 10 days", "2 refused as too busy, of 5,000"]) await page.getByText(text).waitFor();
  await accessible(page, "admin status");
  await page.locator("#admin").getByRole("link", { name: "Server" }).click();
  check((await page.getByRole("button", { name: /update/i }).count()) === 0, "an update is offered without an updater");
  const checked = new Date().toISOString();
  updates.updater = { news: "build-58 waits, because 1 search is running", checked, newer: "build-58", paused: false, too_old: true, asked: false };
  await page.getByText("Run the setup again once").waitFor();
  check((await page.getByLabel("Install new builds by themselves").count()) === 0, "an old updater can be set");
  updates.updater = { ...updates.updater, too_old: false, newer: null, up_to_date: true, news: "build-57 is the newest" };
  await page.getByText("Up to date").waitFor();
  check((await page.getByRole("button", { name: /^Update/ }).count()) === 0, "an update is offered without a newer build");
  await page.getByRole("button", { name: "Check for updates" }).click();
  await page.getByText("Looking for a newer one.").waitFor();
  check(!(await page.getByText("Up to date").isVisible()), "it says up to date while it looks");
  Object.assign(updates.updater, { looking: false, newer: "build-58", up_to_date: false, news: "build-58 waits, because 1 search is running" });
  await page.getByText("Build 58 is ready").waitFor();
  await page.getByText("Build 58 waits, because 1 search is running.").waitFor();
  await page.getByLabel("Only from").selectOption("22");
  check((await page.getByLabel("until (UTC)").last().inputValue()) === "1", "the hours don't have an end");
  await page.getByRole("button", { name: "Save", exact: true }).first().click();
  await page.getByText("Last changed by eve").waitFor();
  await page.getByLabel("Install new builds by themselves").uncheck();
  await page.getByRole("button", { name: "Save", exact: true }).first().click();
  await page.getByText("Automatic updates are off.").waitFor();
  await accessible(page, "updates");
  await page.getByRole("button", { name: "Update to build 58" }).click();
  await accessible(page, "updating now");
  await page.locator("dialog").getByRole("button", { name: "Update" }).click();
  await page.getByText("The update usually begins within a minute").waitFor();
  const hours = { from: 22, to: 1 };
  const expected = [["/api/admin/updates/check", {}], ["/api/admin/updates", { automatic: true, hours }], ["/api/admin/updates", { automatic: false, hours }], ["/api/admin/updates/now", {}]];
  check(JSON.stringify(sent) === JSON.stringify(expected), `an admin sent ${JSON.stringify(sent)}`);
  updates.updater = { ...updates.updater, paused: true };
  await page.getByText("Updates are paused on the server").waitFor();
  check((await page.getByRole("button", { name: /^Update/ }).count()) === 0, "a pause on the server can be passed by");
  await page.unrouteAll({ behavior: "wait" });
  await page.goto(`${site}/#/`);
  await page.reload();
}

/// A value of an event is searched for with one click, in the same data and time range
async function followLead(page) {
  const types = await page.evaluate(() => [
    ["source.ip", "192.0.2.7"], ["host.ip", "2001:db8::7"], ["host.mac", "aa:bb:cc:dd:ee:ff"], ["tls.server.hash.sha256", "a".repeat(64)], ["trace.id", "a".repeat(32)],
    ["dns.question.name", "bad.example"], ["user.domain", "CORP"], ["process.parent.name", "drop.exe"], ["file.name", "notes"], ["user.email", "ann@bad.example"], ["message", "see bad.example"],
  ].map(([field, value]) => iocTypeOf(field, value)).join());
  check(types === "ip,ip,,sha256,,domain,,filename,,email,", `values of an event are ${types}`);
  const before = await page.evaluate(() => [search.target, search.from, location.hash]);
  await page.evaluate(() => searchForValues([{ ioc: "192.0.2.7", type: "ip" }]));
  await page.getByRole("heading", { name: "New search" }).waitFor();
  const form = await page.evaluate(() => [iocRecords().filter((row) => !isBlank(row)).map(({ ioc, type }) => `${ioc} ${type}`).join(), [...picked].join(), readRange().from.slice(0, 16), searchFilters.length, addTo]);
  check(form[0] === "192.0.2.7 ip" && form[1] === before[0] && form[2] === new Date(before[1]).toISOString().slice(0, 16) && !form[3] && !form[4], `the new search has ${form}`);
  await page.goto(`${site}/${before[2]}`);
}

/// A match opens in Kibana in a tab of its own, and a refusal is shown on the page. The server has
/// no admins here, so the replies are made up.
async function openInKibana(page, id) {
  const button = page.getByRole("button", { name: "Open 198.51.100.3 in Kibana" });
  check(!(await button.isVisible()), "there is a button for Kibana, but no address");
  const search = new RegExp(`/api/searches/${id}$`);
  await page.route(search, async (route) => {
    const response = await route.fetch();
    await route.fulfill({ response, json: { ...(await response.json()), kibana: true } });
  });
  let reply = { json: { address: `${site}/icon.svg?kibana` } };
  await page.route(/\/affected$/, (route) => route.fulfill({ json: { total: 1, nameless: 0, complete: true,
    affected: [{ kind: "computer", field: "host.name", name: "pc-1", iocs: ["198.51.100.3"], events: 4, first: "2026-07-01T10:00:00Z", last: "2026-07-02T10:00:00Z" }] } }));
  let asked;
  await page.route(/\/kibana\?/, (route) => { asked = new URL(route.request().url()).searchParams; return route.fulfill(reply); });
  await page.reload();
  await button.waitFor();
  check((await page.getByRole("button", { name: /in Kibana$/ }).count()) === 1, "an IOC without a match can be opened in Kibana");
  await accessible(page, "results with Kibana");
  const [tab] = await Promise.all([page.waitForEvent("popup"), button.click()]);
  await tab.waitForURL(/icon\.svg\?kibana$/);
  check(String(asked) === "ioc=198.51.100.3&ioc_type=ip", `the link was asked for with ${asked}`);
  check(await tab.evaluate(() => window.opener === null), "Kibana can control lauger's tab");
  await tab.close();
  for (const [bad, shown] of [
    [{ json: { address: "javascript:alert(1)" } }, "not a web address"],
    [{ status: 404, json: { error: "no admin has set it" } }, "No admin has set it"],
  ]) {
    reply = bad;
    const [closed] = await Promise.all([page.waitForEvent("popup"), button.click()]);
    if (!closed.isClosed()) await closed.waitForEvent("close");
    await page.locator("#error", { hasText: shown }).waitFor();
  }
  await page.unroute(/\/kibana\?/);
  // What a computer did, from its line and from an event
  await page.route(/\/kibana\/around\?/, (route) => { asked = new URL(route.request().url()).searchParams; return route.fulfill({ status: 404, json: { error: "no admin has set it" } }); });
  await page.locator("#search").getByRole("button", { name: "Open pc-1 in Kibana, around its first match" }).click();
  await page.locator("#error", { hasText: "No admin has set it" }).waitFor();
  check(["host.name", "pc-1", "2026-07-01T10:00:00Z"].join() === [...asked.values()].join(), `asked for ${asked}`);
  await page.unroute(/\/affected$/);
  await page.unroute(/\/kibana\/around\?/);
  await page.unroute(search);
  await page.reload();
}

/// The metrics by person sort, filter and open to all. This server has no sign-in, so its
/// reply is made up here.
async function metricsByPerson(page) {
  const one = (id, name, days, used, more = {}) =>
    ({ id, name, script: false, you: false, last_active: `2026-12-${10 + days}T09:00:00.000+00:00`, active_days: days, used, searches: 0, iocs: 0, events: 0, ...more });
  const people = [one("native1/ann", "ann", 9, { searches: 9, results: 4 }, { searches: 12, iocs: 40, events: 36000 }), one("native1/bob", "bob", 3, { results: 3 }, { around: true }),
    one("saml1/bob", "bob", 5, { investigations: 2 }), one("_es_api_key/ab12", "ann (API key nightly)", 12, { searches: 12 }, { script: true })];
  let access = "admins";
  await page.route(/\/api\/metrics\/people/, (route) => route.fulfill({ json: { access, everyone: true, from: "2026-11-24", active_since: "2026-12-01", people, unit: "day", steps: [{ from: "2026-12-01", people: 0 }, { from: "2026-12-02", people: 3 }] } }));
  await page.route(/\/api\/admin\/metrics\/people/, (route) => { ({ access } = route.request().postDataJSON()); return route.fulfill({ json: { access } }); });
  await page.goto(`${site}/#/metrics`);
  await page.getByRole("heading", { name: "Metrics", level: 1 }).waitFor();
  check(!(await page.getByRole("link", { name: "People" }).count()), "without sign-in there are metrics by person");
  await page.evaluate(() => { user = "ann"; admin = true; location.hash = "#/metrics/people?sort=days"; });
  await page.getByRole("heading", { name: "Everyone" }).waitFor();
  const names = async () => (await page.locator("#metrics tbody tr td:first-child").allTextContents()).join();
  check((await names()) === "bob (native1),bob (saml1),ann,ann (API key nightly)", `people are sorted as ${await names()}`);
  check((await page.locator(".stat-value").last().textContent()) === "3", "a script counts as a person");
  check((await page.locator("#metrics tbody a").getAttribute("href")).includes("analyst=native1%2Fann&made_from=2026-11-24"), "the link does not lead to ann's searches");
  check((await page.locator("#metrics tbody tr").first().textContent()).includes("Around now"), "nothing says that bob is around");
  await accessible(page, "metrics by person");
  await page.getByRole("button", { name: "Filter by used for, in days" }).click();
  await page.getByRole("checkbox", { name: "Results" }).check();
  await page.keyboard.press("Escape");
  check((await names()) === "bob (native1),ann", `those who opened results are ${await names()}`);
  const all = page.getByRole("group", { name: "Who sees everyone" }).getByRole("button", { name: "Everyone" });
  await all.click();
  await page.locator('#metrics [aria-label="Who sees everyone"] [aria-pressed=true]', { hasText: "Everyone" }).waitFor();
  await page.unroute(/\/api\/metrics\/people/);
  await page.unroute(/\/api\/admin\/metrics\/people/);
  await page.goto(`${site}/#/searches`);
  await page.reload();
}

/// Each state offers only ways to search again that the server accepts in it.
async function waysAreRight(page) {
  const all = { can_start: true, can_read: true, report: null };
  const open = { ...all, report: { not_searched_count: 1, undated_events: 0, progress: { done: 1, total: 1 } } };
  const nothingLeft = { ...open, report: { ...open.report, not_searched_count: 0 } };
  for (const [search, expected] of [
    [{ ...all, state: "planning" }, "change"], [{ ...all, state: "ready" }, "change"],
    [{ ...all, state: "waiting" }, "change"], [{ ...all, state: "searching" }, "change"],
    [{ ...all, state: "stopped" }, "rest,now,change"], [{ ...all, state: "failed" }, "rest,now,change"],
    [{ ...open, state: "partial" }, "rest,now,change"], [{ ...nothingLeft, state: "partial" }, "now,change"],
    [{ ...all, state: "complete" }, "now,change"],
    // A colleague's, with and without access to its data
    [{ ...open, state: "stopped", can_start: false }, "now,change"],
    [{ ...open, state: "partial", can_start: false, can_read: false }, "change"],
    // One's own, after losing access to its data
    [{ ...open, state: "partial", can_read: false }, "rest,change"],
  ]) {
    const ways = await page.evaluate((one) => String(waysToSearchAgain(one)), search);
    check(ways === expected, `a search that is ${JSON.stringify(search)} offers ${ways}, not ${expected}`);
  }
}

/// Opening an investigation is one line in the audit log, and names are short.
async function auditLogIsTidy(page) {
  const [names, actions] = await page.evaluate(() => {
    const short = shortNames(["native1/ann", "native1/bob", "saml1/bob", "_es_api_key/ab12"]);
    const entry = (action, time, user = "native1/ann", refused = false) =>
      ({ action, time: `2026-01-01T00:0${time}Z`, user, address: "192.0.2.1", refused, details: { investigation: { id: 1, searches: [] } } });
    const joined = joinOpenings([
      entry("open-report", "5:00"), entry("open-report", "1:02"), entry("open-investigation", "1:01", "native1/bob"),
      entry("sign-in", "1:01"), entry("open-investigation", "1:00"), entry("open-report", "0:59", "native1/ann", true),
    ]);
    return [["native1/ann", "native1/bob", "saml1/bob", "_es_api_key/ab12"].map(short), joined.map(({ action }) => action)];
  });
  check(names.join() === "ann,bob (native1),bob (saml1),API key ab12", `names in the audit log are ${names}`);
  const expected = "open-report,open-both,open-investigation,sign-in,open-report";
  check(actions.join() === expected, `the audit log shows ${actions}, not ${expected}`);
}

/// Paste IOCs, check what is covered, and start. Frozen data is left out unless it is ticked.
async function searchQuickly(page) {
  await page.goto(`${site}/#/new`);
  await showsVersion(page);
  // It begins with the data of the last search
  await page.locator("#picked").getByRole("button", { name: "Remove .ds-logs-*" }).waitFor();
  check(!(await page.locator("#raw").isVisible()), "the data streams and indices are not hidden at first");
  check(await page.evaluate(() => document.activeElement.name === "ioc"), "IOCs can't be pasted right away");
  check((await page.getByLabel("Name", { exact: true }).inputValue()) === "", "the last search's name is still there");
  await page.keyboard.insertText("203.0.113.9");
  await page.locator("#range").selectOption("90");
  await page.getByRole("button", { name: "Check coverage" }).click();
  const start = page.getByRole("button", { name: "Start search" });
  await start.waitFor();
  check(!(await page.getByLabel("Search frozen").isChecked()), "frozen data is searched without asking");
  await page.locator("#search .actions", { hasText: "Leaves out frozen" }).waitFor();
  await start.click();
  await page.locator("#search .sub strong", { hasText: "Partial" }).waitFor();
  const { report } = await (await fetch(`${site}/api/searches/${page.url().split("/").at(-1)}`)).json();
  check(report.results[0].reasons.includes("excluded"), "frozen data was not left out");

  // Without a name it is "Untitled", with the IOC, and it can be named later
  await page.getByRole("heading", { name: "Untitled" }).waitFor();
  await page.goto(`${site}/#/searches`);
  const row = page.locator("#searches tr", { hasText: "Untitled" }).first();
  check((await row.innerText()).includes("203.0.113.9"), "an untitled search does not show its IOC");
  await row.getByRole("link").click();
  await page.getByRole("button", { name: "Rename" }).click();
  await accessible(page, "renaming a search");
  await page.locator("dialog").getByLabel("Name").fill("Quick look");
  await page.locator("dialog").getByRole("button", { name: "Save" }).click();
  await page.getByRole("heading", { name: "Quick look" }).waitFor();
}

/// Shards that failed stand out, with the node they are on. Otherwise it is one line.
async function shardsAreShown(page) {
  const [good, bad] = await page.evaluate(() => {
    const show = (shards) => {
      const parts = shardsByNode(shards);
      return { text: parts.map((part) => part.textContent), open: parts.at(-1).open, callout: parts[0].matches(".notice.warn"), red: parts.at(-1).querySelectorAll(".r-bad").length };
    };
    const node = (name, shards, failed) => ({ node: name, shards, failed });
    return [
      show({ summary: "All 5 shards answered.", failed: 0, replicas: false, nodes: [node("hot-1", 3, 0), node("hot-2", 2, 0)] }),
      show({ summary: "2 of 5 shards timed out or failed. All of them were on hot-2.", failed: 2, replicas: true, nodes: [node("hot-2", 2, 2), node("hot-1", 3, 0)] }),
    ];
  });
  check(!good.open && !good.callout && good.red === 0 && good.text.length === 1 && good.text[0].startsWith("All 5 shards answered."), `shards that answered: ${JSON.stringify(good)}`);
  check(bad.open && bad.callout && bad.red === 1 && bad.text[0].endsWith("on hot-2.") && bad.text[1].includes("hot-2202"), `shards that failed: ${JSON.stringify(bad)}`);
}

/// Data that was left out by choice is no fault, but it always shows. Anything else is partial.
async function leavingOutIsClear(page) {
  const shown = await page.evaluate(() => {
    const one = { state: "partial", result: "partial", matches: 0, can_read: true };
    const by_choice = { ...one, tiers: ["hot", "cold", "frozen"], left_out: ["cold+frozen"] };
    return [...[one, by_choice].flatMap((search) => [stateText(search), resultText(search), newsText({ kind: "partial", search })]), tierMarks(by_choice).ariaLabel];
  });
  // Some frozen data was searched before the rest was left out
  check(shown.join("; ") === "partial; partial; Partial, No match so far; "
    + "completed; no match; Completed, No match, searched hot and cold; Searched: hot, cold\nLeft out by choice: cold+frozen", `it says ${shown.join("; ")}`);
  // As text for a ticket there are no squares for the tiers, so they are in words
  const ticket = await page.evaluate(() => {
    const row = { ioc: "bad.example", ioc_type: "domain", events: 0, reasons: ["excluded"], left_out: ["cold+frozen"] };
    const tier = (name) => ({ tier: name, searched: 1, partial: 0 });
    const report = { results: [{ ...row, result: "partial" }, { ...row, ioc: "found.example", result: "match", events_minimum: true }],
      tiers: [tier("hot"), { ...tier("cold+frozen"), searched: 0 }], left_out: ["cold+frozen"] };
    const before = search;
    search = { id: "1", name: "Test", target: "logs-*", from: "2026-01-01T00:00:00Z", to: "2026-02-01T00:00:00Z", filters: [], state: "partial", left_out: report.left_out, report };
    try {
      return summaryText();
    } finally {
      search = before;
    }
  });
  for (const line of ["Test: Completed\n", "Tiers searched: hot\nNot searched, by choice: cold+frozen\n", "Match (1)\n- found[.]example", "No match in the tiers that were searched (1)\n- bad[.]example"]) {
    check(ticket.includes(line), `the summary does not say "${line}":\n${ticket}`);
  }
  check(!ticket.includes("+ event"), `the summary has a count with a plus:\n${ticket}`);
}

/// Data without events for part of the range, and sizes that another cluster doesn't tell
async function whatIsMissingShows(page) {
  const shown = await page.evaluate(() => {
    const hole = { data: "east:logs-*", from: "2026-01-01T00:00:00Z", to: "2026-02-01T00:00:00Z" };
    const [details] = quietData({ data: 4, with_holes: 2, count: 3, holes: [hole] });
    const sizes = [{ bytes: 1024 }, { bytes: 1024, unsized_indices: 2 }, { bytes: 0, unsized_indices: 2 }].map(sizeOf);
    const covers = wildcard("logs-*").test("east:logs-1") || !wildcard("*:logs-*").test("east:logs-1");
    return [details.firstChild.textContent, details.lastChild.textContent, ...sizes, quietData({ count: 0 }).length, covers];
  });
  check(shown.join("; ") === "No events for part of the range: 2 of 4 sources; The longest 1 of 3.; 1.0 KB; over 1.0 KB; unknown; 0; false", `it says ${shown.join("; ")}`);
}

/// Messages from Elasticsearch in plain words, and never without the original
async function errorsArePlain(page) {
  for (const [message, expected, detail] of [
    ["Elasticsearch returned 404: no such index [lauger]", "lauger does not exist", true],
    ["Elasticsearch returned 503: no details", "Elasticsearch was not available", true],
    ["Elasticsearch returned 503: cluster east: Unable to connect to [east]", "The cluster east can't be reached", true],
    ["Elasticsearch returned 400: strange", "Elasticsearch refused the request", true],
    ["the search was too heavy", "The search was too heavy", false],
  ]) {
    const [short, original] = await page.evaluate((text) => plainError(text), message);
    check(short === expected && original === (detail ? message : null), `"${message}" is shown as "${short}", with ${original}`);
  }
}

/// Delete the open search from its page, but not one that an investigation needs.
async function deleteSearches(page, kept) {
  const askToDelete = async () => {
    await page.getByRole("button", { name: "More", exact: true }).click();
    await page.locator(".menu").getByRole("button", { name: "Delete" }).click();
    await page.getByRole("heading", { name: "Delete this search?" }).waitFor();
  };
  const status = async (id) => (await fetch(`${site}/api/searches/${id}`)).status;
  const id = page.url().split("/").at(-1);
  await page.getByRole("button", { name: "More", exact: true }).click();
  await accessible(page, "menu of a search");
  await page.keyboard.press("Escape");
  await askToDelete();
  await accessible(page, "deleting a search");
  await page.getByRole("button", { name: "Cancel" }).click();
  check((await status(id)) === 200, "a search was deleted without a yes");
  await askToDelete();
  // Even if the list takes a while to load, it never shows the deleted search
  const undo = await slowList(page);
  await page.getByRole("button", { name: "Delete search" }).click();
  await page.waitForFunction(() => location.hash === "#/searches");
  check((await page.locator(`#searches a[href="#/search/${id}"]`).count()) === 0, "the old list shows a deleted search");
  await page.getByRole("heading", { name: "Searches", level: 1 }).waitFor();
  await undo();
  check((await status(id)) === 404, "the deleted search is still there");
  check((await page.locator(`#searches a[href="#/search/${id}"]`).count()) === 0, "the list shows a deleted search");
  await page.goto(`${site}/#/search/${kept}`);
  await askToDelete();
  await page.getByRole("button", { name: "Delete search" }).click();
  await page.locator("dialog").getByRole("link", { name: "Beacons from the test range" }).waitFor();
  check((await status(kept)) === 200, "a search in an investigation was deleted");
  await page.keyboard.press("Escape");
}

/// Filter and sort the list by its headings, and delete all that fit, but not what others need.
async function filterAndDeleteSeveral(page) {
  const make = async (name) => {
    const reply = await fetch(`${site}/api/searches`, { method: "POST", headers: { "content-type": "application/json" },
      body: JSON.stringify({ target: ".ds-logs-*", iocs: "203.0.113.9", last: "1d", name }) });
    const { id } = await reply.json();
    while ((await (await fetch(`${site}/api/searches/${id}`)).json()).state === "planning") await new Promise((resolve) => { setTimeout(resolve, 50); });
    return id;
  };
  // More than one page of the list
  const ids = [];
  for (let n = 0; n < 53; n += 1) ids.push(await make(`Bulk ${String(n).padStart(2, "0")}`));
  await fetch(`${site}/api/investigations`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ title: "Needs one", searches: [ids[0]] }) });
  const rows = page.locator("#searches tbody tr");
  const first = rows.first().getByRole("link");
  const firstIs = (name) => page.waitForFunction((text) => document.querySelector("#searches tbody a")?.textContent === text, name);

  // While the list loads, the one from before is still there. A filter that is set now must not get lost.
  const undo = await slowList(page);
  await page.goto(`${site}/#/searches`);
  await first.waitFor();
  await page.getByRole("button", { name: "Filter by name" }).click();
  await page.locator(".column-filter").getByRole("searchbox", { name: "Name" }).fill("bulk");
  await firstIs("Bulk 52");
  await page.waitForFunction(() => location.hash.includes("name=bulk"));
  await undo();
  await accessible(page, "filter of a column");
  await page.keyboard.press("Escape");
  await page.getByRole("button", { name: "Name", exact: true }).click();
  await firstIs("Bulk 00");
  await page.getByRole("button", { name: "Filter by state" }).click();
  await page.getByLabel("Ready", { exact: true }).check();
  await page.keyboard.press("Escape");
  // The address has it all, also if the file that draws the list is the last to arrive
  await page.route(/\/searches\.js/, async (route) => {
    await new Promise((resolve) => { setTimeout(resolve, 500); });
    await route.continue();
  });
  await page.reload();
  await firstIs("Bulk 00");
  await page.unrouteAll({ behavior: "wait" });
  check(/name=bulk/.test(page.url()) && /sort=name/.test(page.url()) && /state=ready/.test(page.url()), `the address is ${page.url()}`);
  check((await rows.count()) === 50, `the first page has ${await rows.count()} searches`);

  await page.getByLabel("Select all shown").check();
  await page.locator(".select-bar").getByText("50 selected").waitFor();
  await page.getByRole("button", { name: "Select all that fit" }).click();
  await page.locator(".select-bar").getByText("53 selected").waitFor();
  await accessible(page, "searches selected");
  await page.locator(".select-bar").getByRole("button", { name: "Delete" }).click();
  const dialog = page.locator("#dialog");
  await dialog.getByRole("heading", { name: "Delete 52 searches?" }).waitFor();
  await dialog.getByText("1 is in an investigation").waitFor();
  await accessible(page, "deleting several searches");
  await dialog.getByRole("button", { name: "Delete 52 searches" }).click();
  await dialog.waitFor({ state: "hidden" });
  await page.waitForFunction(() => document.querySelectorAll("#searches tbody tr").length === 1);
  check((await first.innerText()) === "Bulk 00", "the search in an investigation was deleted");
  check(!(await page.locator(".select-bar").isVisible()), "deleted searches are still selected");
  // Filters stay in reach when nothing fits
  await page.getByRole("button", { name: "Filter by matched" }).click();
  await page.getByRole("checkbox", { name: "Match", exact: true }).check();
  await page.getByText("No searches fit this view.").waitFor();
  await page.keyboard.press("Escape");
  await page.getByRole("button", { name: "Remove all filters" }).click();
  await rows.nth(1).waitFor();
}

/// Make a template, change it together with a colleague, and search with it.
async function useTemplates(page) {
  const send = async (path, body) => {
    const reply = await fetch(`${site}/api/${path}`, {
      method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body),
    });
    check(reply.ok, `${path} was refused: ${await reply.clone().text()}`);
    return reply.json();
  };
  const change = ({ id, name, type, description, target, fields, version }, now) =>
    send(`templates/${id}`, { name, type, description, target, fields, version, ...now });
  const latest = async () => (await (await fetch(`${site}/api/templates`)).json()).templates;
  const heading = (name) => page.locator("#template").getByRole("heading", { name, level: 1, exact: true }).waitFor();
  const covers = page.locator("#template .coverage table");

  await page.goto(`${site}/#/templates`);
  await page.getByRole("heading", { name: "Templates", level: 1 }).waitFor();
  await accessible(page, "no templates");
  await page.getByRole("button", { name: "New template" }).click();
  await page.getByRole("radio", { name: "Hashes" }).check();
  await page.locator("#template-name").fill("Web");
  await page.locator("#template-find").fill(".ds-logs-*");
  await page.locator("#template-find").press("Enter");
  // The same table shows the fields and changes them
  await covers.getByText("data streams and indices").waitFor();
  await covers.getByRole("button", { name: "Show" }).first().or(covers.getByRole("button", { name: /^Leave out / }).first()).first().waitFor();
  const field = (await covers.getByRole("button", { name: /^Leave out / }).first().getAttribute("aria-label")).replace("Leave out ", "");
  await covers.getByRole("button", { name: `Leave out ${field}`, exact: true }).first().click();
  await covers.getByRole("button", { name: `Don't leave out: ${field}` }).waitFor();
  check((await covers.getByRole("button", { name: `Leave out ${field}`, exact: true }).count()) === 0, "a field that was left out is still shown as searched");
  await covers.getByRole("combobox", { name: "Add fields for Hashes" }).fill("made_up_*");
  await covers.getByRole("combobox", { name: "Add fields for Hashes" }).press("Enter");
  await covers.getByRole("button", { name: "Don't add: made_up_*" }).waitFor();
  await accessible(page, "new template");
  await page.getByRole("button", { name: "Save template" }).click();
  await heading("Web");
  await covers.waitFor();
  const [made] = await latest();
  check(made.type === "hash" && made.fields.hash.leave_out.includes(field) && made.fields.hash.add.includes("made_up_*"), `the changed fields were not saved: ${JSON.stringify(made.fields)}`);
  await accessible(page, "template");

  // A colleague is faster, so nothing may be overwritten without asking
  await page.getByRole("link", { name: "Edit" }).click();
  await page.getByLabel("Description").fill("Mine");
  const [before] = await latest();
  await change(before, { name: "Theirs" });
  await page.getByRole("button", { name: "Save template" }).click();
  await page.getByText("Renamed from Web.").waitFor();
  check((await page.getByLabel("Description").inputValue()) === "Mine", "the text being written was lost");
  await accessible(page, "template changed by two people");
  await page.getByRole("button", { name: "Save mine anyway" }).click();
  await heading("Web");
  await page.getByText("3 versions").click();
  await page.getByRole("button", { name: "Bring back version 2" }).waitFor();
  await accessible(page, "versions of a template");

  // The page shows what will be searched, and the server decides it. Both must agree.
  const fields = (add, leave_out) => ({ ip: { add, leave_out } });
  const others = [
    await send("templates", { name: "A", type: "ip", target: "a-*,b", fields: fields(["one"], ["x", "y"]) }),
    await send("templates", { name: "B", type: "ip", target: "b,c", fields: fields(["two"], ["y", "z"]) }),
    await send("templates", { name: "A", type: "hash", target: "b,e", fields: { hash: { add: ["six"], leave_out: ["y"] } } }),
    await send("templates", { name: "Mail", type: "email", target: "b,mail-*", fields: { email: { add: ["sender"], leave_out: [] } } }),
  ];
  const [a, b, hashes, mail] = others.map(({ id }) => id);
  for (const [ids, extra, own] of [
    [[a], [], fields([], [])], [[a, b], [], fields([], [])],
    [[a, b], [], fields(["y"], ["one"])], [[a, b], ["b", "d"], fields(["three"], ["x"])],
    [[b], ["d"], fields([], [])], [[], ["d"], fields(["one"], ["x"])],
    [[hashes], [], fields([], [])], [[b, hashes, a], [], fields(["three"], [])], [[hashes, b], ["b", "d"], fields([], ["two"])],
    [[mail, a], [], fields([], [])], [[a, mail], ["d"], fields([], [])],
  ]) {
    const here = await page.evaluate(async ([ids, extra, own]) => {
      await loadTemplates();
      const { names, fields, by } = combineTemplates(ids.map((id) => templates.find((one) => one.id === id)), extra, { ...noRules(), ...own });
      return { target: names.join(","), fields, targets: dataOf({ names, fields, by }).targets };
    }, [ids, extra, own]);
    const { target, targets, not_chosen, fields: there } = await send("searches", {
      target: extra.join(","), templates: ids.map((id) => ({ id })), fields: own, iocs: `203.0.113.9\n${"d".repeat(32)}\nann@bad.example`, last: "1d",
    });
    check(target === here.target, `the page shows ${here.target}, but ${target} is searched`);
    const [ours, theirs] = [here.targets, targets].map((one) => JSON.stringify(Object.entries(one).sort()));
    if (ids.length) check(ours === theirs, `the page shows ${JSON.stringify(here.targets)}, but ${JSON.stringify(targets)} is searched`);
    check(String(not_chosen) === String(["ip", "hash", "email"].filter((type) => !here.targets[type])), `it says that no data was chosen for ${not_chosen}, with ${JSON.stringify(here.targets)}`);
    for (const name of ["ip", "domain", "hash", "email", "filename"]) {
      for (const list of ["add", "leave_out"]) {
        const [a, b] = [here.fields[name][list], there[name][list]].map((one) => String([...one].sort()));
        check(a === b, `the page shows ${a} to ${list} for ${JSON.stringify([ids, extra, own])}, but the server uses ${b}`);
      }
    }
  }
  for (const { id } of others) await send(`templates/${id}/delete`, {});

  await page.goto(`${site}/#/templates`);
  await page.getByRole("button", { name: "Use Web" }).waitFor();
  await accessible(page, "list of templates");
  await page.getByRole("button", { name: /^IPs/ }).click();
  await page.getByText("No templates fit this view.").waitFor();
  await page.getByRole("button", { name: /^Hashes/ }).click();
  await page.getByRole("button", { name: "Use Web" }).click();
  const web = page.locator("#template-choices").getByRole("checkbox", { name: "Web" });
  const isUsed = () => page.waitForFunction(() => document.querySelector("#template-choices input")?.checked);
  await isUsed();
  await web.uncheck();
  await web.check();
  await accessible(page, "new search with a template");
  // A type of IOC without data is never searched silently, and never "no match"
  const row = page.getByRole("textbox", { name: "IOC" });
  await row.first().fill("203.0.113.9");
  await page.getByText("Not searched. There is no data for IPs.").waitFor();
  await page.getByRole("button", { name: "Check coverage" }).click();
  await page.getByText("None of the templates is for IPs").waitFor();
  await row.nth(1).fill("d".repeat(32));
  await page.locator(".for-type.hash").getByText("1 in your list").waitFor();
  await page.getByText("Not searched: no data is chosen for IPs.").waitFor();
  await accessible(page, "new search with a type that no template is for");
  await page.getByRole("button", { name: "Check coverage" }).click();
  await page.getByText("Will not be searched.").waitFor();
  await page.locator("#search .from").getByRole("link", { name: "Web" }).waitFor();
  await page.getByRole("button", { name: "Start search" }).waitFor();
  const search = page.url();
  const shown = await page.evaluate(() => [resultText({ result: "partial", reasons: ["not chosen"] }), stateMark({ state: "partial", left_out: ["frozen", "hashes"] }).textContent]);
  check(shown.join() === "not searched,Completed, hashes not searched", `it says ${shown}`);

  // The search has its own copy. The template may be used as it is now, but only if asked
  const [now] = await latest();
  await change(now, { target: ".ds-logs-*,more" });
  const again = async () => {
    await page.goto(search);
    await page.getByRole("button", { name: "Change search" }).click();
    await page.locator("#picked").getByRole("button", { name: "Remove .ds-logs-*" }).waitFor();
  };
  await page.reload(); // forget the version that the page had
  await again();
  await page.getByRole("button", { name: "Use the current version" }).click();
  await isUsed();
  check((await page.evaluate(() => wholeChoice().names.join())) === ".ds-logs-*,more", "the template is not used as it is now");
  await send(`templates/${now.id}/delete`, {});
  await page.goto(`${site}/#/searches`);
  await page.goto(`${site}/#/new`);
  await page.locator("#picked").getByRole("button", { name: "Remove more" }).waitFor();
  await again();
  check((await page.getByRole("button", { name: "Use the current version" }).count()) === 0, "a deleted template is offered");
}

/// Two analysts and an admin on a server with sign-in see each other, by name and picture.
async function meetPeople(browser, cluster) {
  const other = "http://127.0.0.1:8767";
  await start(
    join(root, "target/debug/lauger"),
    ["serve", "--sign-in", "--admin-role", "lauger_admin", "--port", "8767", "--dir", join(dir, "people")],
    { ELASTIC_URL: cluster },
    /lauger is running/,
  );
  const signIn = async (name) => {
    const context = await browser.newContext();
    const reply = await context.request.post(`${other}/api/sign-in`, { data: { username: name, password: "pw" }, headers: { origin: other } });
    check(reply.ok(), `${name} can't sign in: ${reply.status()}`);
    const page = await context.newPage();
    page.setDefaultTimeout(30_000);
    page.on("pageerror", (error) => problems.push(`${name}: ${error.message}`));
    await page.goto(`${other}/#/`);
    await page.getByRole("button", { name: `Menu of ${name}` }).waitFor();
    return page;
  };
  const [ann, admin] = [await signIn("ann.lee"), await signIn("admin")];

  // A picture from a file, which only leaves the computer as a small new one
  await ann.getByRole("button", { name: "Menu of ann.lee" }).click();
  await ann.getByRole("button", { name: "ann.lee Profile" }).click();
  const dialog = ann.locator("dialog");
  const wrong = { name: "a.png", mimeType: "image/png", buffer: Buffer.from("<svg onload='alert(1)'/>") };
  await dialog.locator("input[type=file]").setInputFiles(wrong);
  await dialog.getByText("This browser can't read that picture").waitFor();
  const png = Buffer.from(await ann.evaluate(() => {
    const canvas = Object.assign(document.createElement("canvas"), { width: 900, height: 500 });
    const draw = canvas.getContext("2d");
    draw.fillStyle = "#3060c0";
    draw.fillRect(0, 0, 900, 500);
    return canvas.toDataURL("image/png").split(",")[1];
  }), "base64");
  await dialog.locator("input[type=file]").setInputFiles({ name: "a.png", mimeType: "image/png", buffer: png });
  await dialog.getByRole("button", { name: "Save", exact: true }).waitFor();
  await ann.evaluate(() => lookAround()); // the preview stays when news about people comes in
  check((await dialog.locator(".face img").getAttribute("src")).startsWith("data:image/jpeg"), "the preview is gone");
  await accessible(ann, "profile picture");
  await dialog.getByRole("button", { name: "Save", exact: true }).click();
  await dialog.waitFor({ state: "hidden" });
  await ann.waitForFunction(() => document.querySelector("#user-button img")?.naturalWidth === 256);

  // What she says about herself, for colleagues. Quick find leads there without a mouse.
  await ann.getByRole("button", { name: "Menu of ann.lee" }).click();
  await ann.getByRole("button", { name: "ann.lee Profile" }).click();
  await dialog.getByLabel("Role").fill("Night shift");
  await dialog.getByLabel("How to reach you").fill("javascript:alert(1)");
  await dialog.getByLabel("Show my local time").check();
  await accessible(ann, "own profile");
  await dialog.getByRole("button", { name: "Save profile" }).click();
  await dialog.waitFor({ state: "hidden" });
  await admin.keyboard.press("Control+k");
  await admin.getByRole("combobox", { name: "Quick find" }).fill("night");
  await admin.getByRole("option", { name: "ann.lee Night shift" }).click();
  await admin.locator("dialog").getByText("Local time").waitFor();
  check((await admin.locator("dialog .person-facts a").count()) === 0, "a contact that is no web address became a link");
  await accessible(admin, "profile of a colleague");
  await admin.keyboard.press("Escape");

  // The admin sees her, and what she has open
  const made = await ann.evaluate(() => api("searches", { target: "logs-*", iocs: "203.0.113.9", last: "7d", name: "Beacons" }));
  await ann.goto(`${other}/#/search/${made.id}`);
  await ann.getByRole("heading", { name: "Beacons" }).waitFor();
  await ann.evaluate(() => lookAround());
  await admin.evaluate(() => lookAround());
  await admin.getByRole("button", { name: "Around now: 1" }).click();
  const list = admin.locator("#around-list");
  await list.getByText("Has a search open:").waitFor();
  check(await list.locator(".face img").evaluate((img) => img.complete && img.naturalWidth === 256), "her picture is not shown");
  await accessible(admin, "around now");
  await list.getByRole("link", { name: "Beacons" }).click();
  await admin.getByText("ann.lee has this open too").waitFor();
  await ann.evaluate(() => lookAround());
  await ann.getByText("admin has this open too").waitFor();
  await accessible(ann, "a search that someone else has open");

  // People are named, also to themselves
  await ann.goto(`${other}/#/searches`);
  const row = ann.locator("#searches tbody tr").first();
  await row.locator(".person", { hasText: "ann.lee" }).waitFor();
  check(!/\byou\b/i.test(await ann.locator("#searches").innerText()), "the list of searches says you");
  await accessible(ann, "searches of a team");
  await row.locator(".person").click();
  await ann.locator("dialog").getByText("This is how others see you.").waitFor();
  await ann.keyboard.press("Escape");

  // A step for her is on her home page
  await admin.evaluate(async () => {
    const { id, known_people: people } = await api("investigations", { title: "Phish" });
    await api(`investigations/${id}/steps`, { text: "Look at the proxy", person: people.find(({ name }) => name === "ann.lee").id });
  });
  await ann.goto(`${other}/#/`);
  await ann.getByRole("heading", { name: "Your next steps" }).waitFor();
  await accessible(ann, "home page with a step");
  // And in her notifications, until she opens the investigation
  await ann.evaluate(() => checkNews());
  await ann.getByRole("button", { name: "Notifications, 1 new" }).click();
  await ann.locator("#news").getByText("admin gave you a step").waitFor();
  await accessible(ann, "notification about a step");
  await ann.locator("#news").getByRole("link", { name: "Phish" }).click();
  await ann.getByRole("checkbox", { name: "Look at the proxy" }).waitFor();
  await ann.getByRole("button", { name: "Notifications", exact: true }).waitFor();
  await ann.goto(`${other}/#/`);
  await ann.getByRole("link", { name: "Look at the proxy" }).click();
  await ann.getByRole("checkbox", { name: "Look at the proxy" }).waitFor();
  await ann.goto(`${other}/#/searches`);
  await row.waitFor();
  await ann.getByRole("button", { name: "Filter by analyst" }).click();
  await ann.locator(".column-filter label", { hasText: "ann.lee" }).click();
  await ann.locator(".view-filters", { hasText: "Analyst: ann.lee" }).waitFor();

  // Admins see which other clusters can be reached, if there are any
  await admin.goto(`${other}/#/admin`);
  await admin.locator(".stats.health").waitFor();
  check(await admin.getByRole("heading", { name: "Other clusters" }).count() === 0, "other clusters are shown without any");
  const clusters = [{ name: "east", connected: true, version: "9.5.5", error: null }, { name: "west", connected: false, version: null, error: null }];
  await admin.route(/\/api\/admin\/clusters$/, (route) => route.fulfill({ json: { clusters, asked: new Date().toISOString() } }));
  await admin.reload();
  await admin.getByText("1 of 2 can't be searched now").waitFor();
  await admin.getByRole("row", { name: "west: Can't be reached" }).waitFor();
  await accessible(admin, "other clusters");
  clusters.pop();
  await admin.getByRole("button", { name: "Check again" }).click();
  await admin.getByText("All can be reached").waitFor();
  await admin.unroute(/\/api\/admin\/clusters$/);

  // What an admin writes is on every page, until someone closes it
  await admin.goto(`${other}/#/admin/team`);
  await admin.getByLabel("Message", { exact: true }).fill("Frozen data is slow <b>today</b>");
  await admin.getByRole("button", { name: "Show", exact: true }).click();
  await admin.locator("#team-message").getByText("Frozen data is slow <b>today</b>").waitFor();
  await accessible(admin, "admin page of a team");
  await ann.evaluate(() => checkNews());
  await ann.locator("#team-message").getByText("Frozen data is slow").waitFor();
  await ann.getByRole("button", { name: "Close this message" }).click();
  await ann.evaluate(() => checkNews());
  check(await ann.locator("#team-message").isHidden(), "a message that was closed is back");
  await admin.getByRole("button", { name: "Remove", exact: true }).click();
  await admin.locator("#team-message").waitFor({ state: "hidden" });

  // Admins choose who sees and changes the work of others. The page says what that means
  const matches = admin.getByLabel("Matches from other clusters");
  await matches.selectOption("The whole team");
  await admin.getByText("This can show people data that Elasticsearch doesn't let them read").waitFor();
  await accessible(admin, "who can see and change what");
  await matches.selectOption("Only whoever searched");
  const timelines = admin.getByLabel("Read and change timelines");
  await timelines.selectOption("The people on the investigation");
  const sharing = admin.locator("form", { has: timelines });
  await sharing.getByRole("button", { name: "Save" }).click();
  const setBy = admin.locator("div", { has: admin.getByRole("heading", { name: "Who can see and change what" }) }).last().getByText("Set by");
  await setBy.waitFor();
  const asked = await ann.evaluate(async () => {
    const { id } = await api("investigations", { title: "Quiet" });
    await api(`investigations/${id}/timeline`, { time: "2026-07-01T10:00:00Z", text: "The mail arrives" });
    return id;
  });
  await admin.goto(`${other}/#/investigation/${asked}`);
  await admin.getByText("Only the people on this investigation can see its timeline. Add yourself to see it.").waitFor();
  await admin.getByText("Changes", { exact: true }).click();
  await admin.getByText("changed the timeline").waitFor();
  await accessible(admin, "an investigation with a hidden timeline");
  await admin.getByRole("button", { name: "Join: put me on this" }).click();
  await admin.getByRole("cell", { name: "The mail arrives", exact: true }).waitFor();

  // An admin can sign someone out, and take a picture away
  await admin.goto(`${other}/#/admin/people`);
  const signedIn = admin.getByRole("row", { name: /native1\/ann\.lee/ }).first();
  await signedIn.getByRole("button", { name: "Sign out ann.lee" }).click();
  await accessible(admin, "sign someone out");
  await admin.keyboard.press("Escape");
  await admin.getByRole("button", { name: "Remove the picture of ann.lee" }).click();
  await admin.getByRole("heading", { name: "Profile pictures" }).waitFor({ state: "detached" });
  await accessible(admin, "admin page of a team");
  await ann.evaluate(() => lookAround());
  await ann.waitForFunction(() => !document.querySelector("#user-button img"));
  await ann.evaluate(() => { signOut(); }); // without waiting, because it loads the page again
  await ann.getByRole("heading", { name: "Sign in" }).waitFor();
  await admin.evaluate(() => lookAround());
  await admin.locator("#around").waitFor({ state: "hidden" });
}

async function run() {
  const build = spawnSync("cargo", ["build", "--locked", "--bin", "lauger"], { cwd: root, stdio: "inherit" });
  check(build.status === 0, "lauger did not build");
  const cluster = await start(
    "cargo",
    ["test", "--locked", "--bin", "lauger", "big_cluster_server", "--", "--ignored", "--nocapture"],
    { LAUGER_STREAMS: "3" },
    /http:\/\/127\.0\.0\.1:\d+/,
  );
  await start(
    join(root, "target/debug/lauger"),
    ["serve", "--port", String(port), "--dir", dir],
    { ELASTIC_URL: cluster, ELASTIC_API_KEY: "test" },
    /lauger is running/,
  );

  const browser = await chromium.launch({ channel: process.env.BROWSER_CHANNEL });
  if (process.argv.includes("people")) {
    await meetPeople(browser, cluster).finally(() => browser.close());
    check(problems.length === 0, problems.join("\n"));
    return;
  }
  try {
    const page = await (await browser.newContext()).newPage();
    page.setDefaultTimeout(60_000);
    const errors = [];
    page.on("pageerror", (error) => errors.push(error.message));

    await firstVisit(page);
    // 198.51.100.3 is planted in the simulated cluster, and 203.0.113.9 is not
    await page.getByRole("textbox", { name: "IOC" }).first().fill("198.51.100.3");
    await page.getByRole("textbox", { name: "IOC" }).nth(1).fill("203.0.113.9");
    await page.getByRole("button", { name: "Show data streams and indices" }).click();
    await page.locator("#find").fill(".ds-logs-*"); // the simulated indices have no data streams around them
    await page.locator("#find").press("Enter");
    await page.locator("#range").selectOption("90");
    await page.getByRole("textbox", { name: "IOC" }).nth(2).fill("8.8.8.8");
    await page.locator("#iocs tr").nth(3).waitFor();
    await page.getByLabel("Name", { exact: true }).fill("Test range");
    await page.locator("#iocs .note", { hasText: "Very common: Google public DNS" }).waitFor();
    await page.getByText("More options").click();
    await accessible(page, "new search");
    await page.getByRole("button", { name: "Change which fields hold" }).click();
    await page.locator("dialog").getByRole("button", { name: /^Leave out / }).first().waitFor();
    await accessible(page, "fields to search");
    await page.keyboard.press("Escape");
    await waysAreRight(page);
    await auditLogIsTidy(page);
    await errorsArePlain(page);
    await leavingOutIsClear(page);
    await shardsAreShown(page);
    await whatIsMissingShows(page);
    await useLists(page);

    await page.getByRole("button", { name: "Check coverage" }).click();
    const startButton = page.getByRole("button", { name: "Start search" });
    await startButton.waitFor();
    await page.locator("#search .notice", { hasText: "1 IOC is very common" }).waitFor();
    await accessible(page, "coverage");
    for (const box of await page.locator("#search input[type=checkbox]").all()) await box.check();
    await startButton.click();
    await page.locator("#search .sub strong", { hasText: /^(Waiting|Planning|Searching|Partial)$/ }).waitFor();
    await hearAboutIt(page);

    // The simulated cluster has a broken index, so the search must end as partial
    await page.locator("#search .sub strong", { hasText: /^(Partial|Completed|Failed)$/ }).waitFor();
    const state = await page.locator("#search .sub strong").innerText();
    check(state === "Partial", `the search ended as ${state}, not Partial`);
    const text = await page.locator("#search").innerText();
    check(text.includes("198.51.100.3") && text.includes("203.0.113.9"), "an IOC is missing from the results");
    const id = page.url().split("/").at(-1);
    const { report } = await (await fetch(`${site}/api/searches/${id}`)).json();
    const result = Object.fromEntries(report.results.map(({ ioc, result }) => [ioc, result]));
    check(result["198.51.100.3"] === "match", `the planted IP was ${result["198.51.100.3"]}`);
    check(result["203.0.113.9"] === "partial", `the other IP was ${result["203.0.113.9"]}, with data not searched`);
    check(result["8.8.8.8"] === "partial", `the very common IP was ${result["8.8.8.8"]}, not searched like the others`);
    await accessible(page, "results");

    await whoWasAffected(page);
    await openInKibana(page, id);
    await investigate(page, id);
    await visitHome(page);
    await page.goto(`${site}/#/search/${id}`);

    // Nothing has changed since, so the frozen tier needs no choice this time
    const again = page.getByRole("button", { name: "Search again", exact: true });
    await again.click();
    await accessible(page, "ways to search again");
    await page.getByRole("button", { name: "Search the rest" }).click();
    await page.locator("dialog").waitFor({ state: "hidden" });
    await page.locator("#search .sub strong", { hasText: /^(Partial|Completed|Failed)$/ }).waitFor();
    await again.click();
    await page.getByRole("button", { name: "Search up to now" }).click();
    await startButton.waitFor();
    await accessible(page, "coverage of searching new data");
    await startButton.click();
    await page.locator("#search .sub strong", { hasText: /^(Partial|Completed|Failed)$/ }).waitFor();
    const newer = await (await fetch(`${site}/api/searches/${page.url().split("/").at(-1)}`)).json();
    check(newer.earlier === id, "the new search does not name the earlier one");
    check(newer.report.earlier.indices > 0 && newer.report.earlier.new === 0, `not reused: ${JSON.stringify(newer.report.earlier)}`);
    const found = Object.fromEntries(newer.report.results.map(({ ioc, result, new_events }) => [ioc, [result, new_events]]));
    check(String(found["198.51.100.3"]) === "match,0", `the planted IP was ${found["198.51.100.3"]} the second time`);
    check(found["203.0.113.9"][0] === "partial", `the other IP was ${found["203.0.113.9"]} the second time`);
    await page.getByText("How this is checked").click();
    await accessible(page, "results of searching new data");
    await again.click();
    await page.getByRole("button", { name: "Fill in the form" }).click();
    await page.locator("#iocs .note", { hasText: "Very common: Google public DNS" }).waitFor();
    await page.getByRole("button", { name: "Remove rows with very common values" }).click();
    check((await page.evaluate(() => iocRecords().length)) === 3, "removing the very common row left something else");
    await page.reload();
    await searchQuickly(page);
    await deleteSearches(page, id);
    await filterAndDeleteSeveral(page);
    await useTemplates(page);
    await openMenu(page);
    await choosePreferences(page);
    await quickFind(page);
    await remind(page);
    await aboutAndUpdates(page);
    await metricsByPerson(page);
    await updateUnderneath(page);

    for (const [name, hash, heading] of [
      ["list of searches", "#/searches", "Searches"],
      ["metrics", "#/metrics", "Metrics"],
    ]) {
      await page.goto(`${site}/${hash}`);
      await page.getByRole("heading", { name: heading, level: 1 }).waitFor();
      await page.waitForLoadState("networkidle");
      await page.waitForFunction(() => !document.querySelector("main:not([hidden]) [inert]")); // the list from before is gone
      await accessible(page, name);
    }
    await meetPeople(browser, cluster);
    check(errors.length === 0, `errors in the page:\n${errors.join("\n")}`);
  } finally {
    await browser.close();
  }
  check(problems.length === 0, `accessibility problems:\n${problems.join("\n")}`);
}

try {
  await run();
  console.log("Browser test passed");
} catch (error) {
  console.error(error.stack); // says which line waited in vain
  process.exitCode = 1;
} finally {
  for (const child of started) {
    try {
      process.kill(-child.pid);
    } catch {
      // already gone
    }
  }
  rmSync(dir, { recursive: true, force: true });
}
