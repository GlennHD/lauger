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

/// Look at something else until the bell says that the search ended, and go back to it.
async function hearAboutIt(page) {
  await page.goto(`${site}/#/searches`);
  const news = page.locator("#news");
  await news.getByText("Partial", { exact: true }).waitFor({ state: "attached" });
  check(/^\(1\) Searches - lauger$/.test(await page.title()), `the title was "${await page.title()}"`);
  await page.getByRole("button", { name: "Notifications, 1 new" }).click();
  await news.getByText("not everything was searched").waitFor();
  await accessible(page, "notifications");
  const read = page.waitForResponse((reply) => reply.url().endsWith("/notifications") && reply.ok());
  await news.getByRole("link").click();
  await page.waitForFunction(() => document.title.startsWith("Partial: "));
  const { notifications } = await (await read).json();
  check(notifications.length === 1 && notifications[0].read, "the notification was not marked as read");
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
  await accessible(page, "investigation");

  await page.goto(`${site}/#/search/${id}`);
  await page.getByRole("link", { name: "Beacons from the test range" }).waitFor();
  await page.goto(`${site}/#/investigations`);
  await page.getByRole("link", { name: "Beacons from the test range" }).waitFor();
  await accessible(page, "list of investigations");
  const file = await fetch(`${investigation}/report.html`);
  check(file.ok && !(await file.text()).includes("<b>real</b>"), "the report does not escape what people write");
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
  try {
    const page = await (await browser.newContext()).newPage();
    page.setDefaultTimeout(60_000);
    const errors = [];
    page.on("pageerror", (error) => errors.push(error.message));

    await page.goto(site);
    // 198.51.100.3 is planted in the simulated cluster, and 203.0.113.9 is not
    await page.getByRole("textbox", { name: "IOC" }).first().fill("198.51.100.3");
    await page.getByRole("textbox", { name: "IOC" }).nth(1).fill("203.0.113.9");
    await page.locator("#find").fill(".ds-logs-*"); // the simulated indices have no data streams around them
    await page.locator("#find").press("Enter");
    await page.locator("#range").selectOption("90");
    await page.locator("#iocs tr").nth(2).waitFor();
    await accessible(page, "new search");

    await page.getByRole("button", { name: "Check coverage" }).click();
    const startButton = page.getByRole("button", { name: "Start search" });
    await startButton.waitFor();
    await accessible(page, "coverage");
    for (const box of await page.locator("#search input[type=checkbox]").all()) await box.check();
    await startButton.click();
    await page.locator("#search .sub strong", { hasText: /^(Waiting|Planning|Searching|Partial)$/ }).waitFor();
    await hearAboutIt(page);

    // The simulated cluster has a broken index, so the search must end as partial
    await page.locator("#search .sub strong", { hasText: /^(Partial|Complete|Failed)$/ }).waitFor();
    const state = await page.locator("#search .sub strong").innerText();
    check(state === "Partial", `the search ended as ${state}, not Partial`);
    const text = await page.locator("#search").innerText();
    check(text.includes("198.51.100.3") && text.includes("203.0.113.9"), "an IOC is missing from the results");
    const id = page.url().split("/").at(-1);
    const { report } = await (await fetch(`${site}/api/searches/${id}`)).json();
    const result = Object.fromEntries(report.results.map(({ ioc, result }) => [ioc, result]));
    check(result["198.51.100.3"] === "match", `the planted IP was ${result["198.51.100.3"]}`);
    check(result["203.0.113.9"] === "partial", `the other IP was ${result["203.0.113.9"]}, with data not searched`);
    await accessible(page, "results");

    await investigate(page, id);
    await page.goto(`${site}/#/search/${id}`);

    // Nothing has changed since, so the frozen tier needs no choice this time
    await page.getByRole("button", { name: "Search new data" }).click();
    await startButton.waitFor();
    await accessible(page, "coverage of searching new data");
    await startButton.click();
    await page.locator("#search .sub strong", { hasText: /^(Partial|Complete|Failed)$/ }).waitFor();
    const newer = await (await fetch(`${site}/api/searches/${page.url().split("/").at(-1)}`)).json();
    check(newer.earlier === id, "the new search does not name the earlier one");
    check(newer.report.earlier.indices > 0 && newer.report.earlier.new === 0, `not reused: ${JSON.stringify(newer.report.earlier)}`);
    const again = Object.fromEntries(newer.report.results.map(({ ioc, result, new_events }) => [ioc, [result, new_events]]));
    check(String(again["198.51.100.3"]) === "match,0", `the planted IP was ${again["198.51.100.3"]} the second time`);
    check(again["203.0.113.9"][0] === "partial", `the other IP was ${again["203.0.113.9"]} the second time`);
    await page.getByText("How lauger knows what has not changed").click();
    await accessible(page, "results of searching new data");

    for (const [name, hash, heading] of [
      ["list of searches", "#/searches", "Searches"],
      ["metrics", "#/metrics", "Metrics"],
    ]) {
      await page.goto(`${site}/${hash}`);
      await page.getByRole("heading", { name: heading, level: 1 }).waitFor();
      await page.waitForLoadState("networkidle");
      await accessible(page, name);
    }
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
  console.error(error.message);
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
