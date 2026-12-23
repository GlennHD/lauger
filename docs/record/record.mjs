// Makes the pictures in the documentation, light and dark, from the real program and a
// simulated cluster with made-up logs (src/demo.rs). See README.md in this folder.
import { spawn, spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { flow, gaps, hero, session, setup, terminal, tiers } from "./drawings.mjs";

const root = new URL("../..", import.meta.url).pathname;
const images = join(root, "docs/images");
// Playwright is already there for the browser test
const { chromium } = createRequire(join(root, "tests/browser/"))("playwright");
const work = mkdtempSync(join(tmpdir(), "lauger-record-"));
const site = "http://127.0.0.1:8766";
const program = join(root, "target/debug/lauger");
const themes = ["light", "dark"];
const only = process.argv.slice(2);
const started = [];
const IOCS = ["192.0.2.77", "login.bad.example", "203.0.113.250"];

function start(command, args, env, ready) {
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

function run(command, args, options) {
  const { status, stdout, stderr, error } = spawnSync(command, args, { encoding: "utf8", ...options });
  if (error) throw error;
  return { status, stdout, stderr };
}

/// Frames of a page in both themes, each shown for some time
class Film {
  constructor(page, name, phone) {
    Object.assign(this, { page, name, phone, frames: [], x: phone ? 200 : 620, y: phone ? 500 : 420 });
    for (const theme of themes) mkdirSync(join(work, name, theme), { recursive: true });
  }

  async shot(ms) {
    const n = String(this.frames.length).padStart(4, "0");
    for (const theme of themes) {
      await this.page.emulateMedia({ colorScheme: theme, reducedMotion: "reduce" });
      await this.page.screenshot({ path: join(work, this.name, theme, `${n}.png`) });
    }
    this.frames.push(ms);
  }

  async pointer(x, y, pressed = false) {
    Object.assign(this, { x, y });
    await this.page.evaluate(([x, y, pressed, phone]) => {
      let pointer = document.querySelector("#film-pointer");
      if (!pointer) {
        pointer = document.createElement("div");
        pointer.id = "film-pointer";
        pointer.popover = "manual"; // above dialogs
        pointer.innerHTML = phone ? "" : `<svg width="24" height="24" viewBox="0 0 24 24"><path d="M4 2l15 11.5-6.6.9L9 20.5z" fill="#111" stroke="#fff" stroke-width="1.6" stroke-linejoin="round"/></svg>`;
        document.body.append(pointer);
      }
      const size = phone ? "width:34px;height:34px;margin:-17px 0 0 -17px;border-radius:99px;background:rgb(86 188 203 / .45);" : "background:none;";
      pointer.style.cssText = `position:fixed;inset:auto;border:0;padding:0;overflow:visible;pointer-events:none;${size}left:${x}px;top:${y}px;transform:scale(${pressed ? .8 : 1});`;
      if (pointer.matches(":popover-open")) pointer.hidePopover();
      pointer.showPopover();
    }, [x, y, pressed, this.phone]);
  }

  /// Move to something and click it.
  async click(target, hold = 500) {
    await target.scrollIntoViewIfNeeded();
    const box = await target.boundingBox();
    const [x, y] = [box.x + Math.min(box.width / 2, 120), box.y + box.height / 2];
    const [fromX, fromY] = [this.x, this.y];
    const steps = this.phone ? 1 : 7;
    for (let step = 1; step <= steps; step++) {
      const t = step / steps;
      const eased = t * t * (3 - 2 * t);
      await this.pointer(fromX + (x - fromX) * eased, fromY + (y - fromY) * eased);
      await this.shot(45);
    }
    await this.shot(150);
    await this.pointer(x, y, true);
    await this.shot(120);
    await target.click();
    await this.page.mouse.move(0, 0);
    await this.pointer(x, y);
    await this.shot(hold);
  }

  async type(text) {
    for (let at = 0; at < text.length; at += 2) {
      await this.page.keyboard.insertText(text.slice(at, at + 2));
      await this.shot(55);
    }
  }

  async scroll(target, block = "start", steps = 7) {
    const [from, to] = await target.evaluate((element, block) => {
      const from = scrollY;
      element.scrollIntoView({ block, behavior: "instant" });
      const to = Math.max(0, scrollY - (block === "start" ? 16 : 0));
      scrollTo(0, from);
      return [from, to];
    }, block);
    if (Math.abs(to - from) < 4) return;
    for (let step = 1; step <= steps; step++) {
      const t = step / steps;
      await this.page.evaluate((y) => scrollTo(0, y), from + (to - from) * t * t * (3 - 2 * t));
      await this.shot(45);
    }
  }

  /// The first picture, from the top of the page
  async begin(ms = 1200) {
    await this.page.evaluate(() => { document.activeElement?.blur(); scrollTo(0, 0); });
    await this.pointer(this.x, this.y);
    await this.shot(ms);
  }

  async hidePointer() {
    await this.page.evaluate(() => document.querySelector("#film-pointer")?.hidePopover());
  }

  /// Write an animation and its last frame, for whoever wants no motion.
  save() {
    for (const theme of themes) {
      const folder = join(work, this.name, theme);
      const file = (n) => join(folder, `${String(n).padStart(4, "0")}.png`);
      // The last file is named twice, or its duration is ignored
      const list = this.frames.map((ms, n) => `file '${file(n)}'\nduration ${ms / 1000}`).join("\n");
      writeFileSync(join(folder, "list.txt"), `${list}\nfile '${file(this.frames.length - 1)}'\n`);
      const out = join(images, `${this.name}-${theme}.webp`);
      const { status, stderr } = run("ffmpeg", ["-y", "-loglevel", "error", "-f", "concat", "-safe", "0", "-i", join(folder, "list.txt"),
        "-fps_mode", "vfr", "-c:v", "libwebp_anim", "-lossless", "1", "-compression_level", "4", "-loop", "0", out]);
      if (status !== 0) throw new Error(stderr);
      still(file(this.frames.length - 1), `${this.name}-still-${theme}`);
    }
  }
}

function still(png, name) {
  const { status, stderr } = run("ffmpeg", ["-y", "-loglevel", "error", "-i", png, "-c:v", "libwebp", "-lossless", "1", "-compression_level", "6", join(images, `${name}.webp`)]);
  if (status !== 0) throw new Error(stderr);
}

async function newPage(browser, name, phone) {
  const viewport = phone ? { width: 390, height: 720 } : { width: 1240, height: 780 };
  const context = await browser.newContext({ viewport, deviceScaleFactor: phone ? 2 : 1.4, locale: "en-GB", bypassCSP: true });
  const page = await context.newPage();
  page.setDefaultTimeout(12_000);
  await context.request.post(`${site}/api/sign-in`, { data: { username: name, password: "made-up" }, headers: { origin: site } });
  // Tips that appear under the pointer would be in the way
  await page.addInitScript(() => addEventListener("DOMContentLoaded", () => {
    document.head.append(Object.assign(document.createElement("style"), { textContent: "#tip { display: none !important; }" }));
  }));
  await page.goto(`${site}/#/`);
  return page;
}

const api = async (page, path, data) => {
  const reply = await page.context().request.post(`${site}/api/${path}`, { data, headers: { origin: site } });
  if (!reply.ok()) throw new Error(`${path}: ${await reply.text()}`);
  return reply.json();
};

async function makeTemplates(page) {
  const none = { add: [], leave_out: [] };
  for (const [name, types, description, target] of [
    ["Firewall", ["ip"], "Connections that were allowed or blocked", "logs-firewall.*,vpn-*"],
    ["DNS", ["ip", "domain"], "Names that were looked up", "logs-dns.*"],
    ["Proxy", ["ip", "domain"], "Web traffic", "logs-proxy.*"],
    ["Endpoint", ["hash"], "Files on computers", "logs-endpoint.*"],
  ]) for (const type of types) await api(page, "templates", { name, type, description, target, fields: { ip: none, domain: none, hash: none } });
}

/// Tick the templates with this name, for every type of IOC that has one.
async function tick(film, page, name) {
  for (const box of await page.locator("#template-choices").getByRole("checkbox", { name }).all()) {
    if (!(await box.isChecked())) await film.click(box, 200);
  }
}

const paste = (page, lines) => page.evaluate((text) => {
  const data = new DataTransfer();
  data.setData("text/plain", text);
  document.activeElement.dispatchEvent(new ClipboardEvent("paste", { clipboardData: data, bubbles: true, cancelable: true }));
}, lines.join("\n"));

/// From a list of IOCs to a complete answer
async function search(page, name, phone) {
  const film = new Film(page, name, phone);
  await page.goto(`${site}/#/`);
  await page.reload();
  await page.locator("#home").getByText("Phishing: login.bad.example").first().waitFor();
  if (!phone) await film.pointer(film.x, film.y);
  await film.shot(1500);
  await film.click(page.locator("#look-up-iocs"), 200);
  await page.keyboard.insertText(IOCS.join("\n"));
  await page.locator("#look-up-past li").nth(1).waitFor();
  await film.shot(2000);
  await film.click(page.getByRole("button", { name: "Search for these" }), 100);
  await page.locator("#template-choices").getByText("Firewall", { exact: true }).waitFor();
  await page.locator("#iocs").getByText(/^Match/).first().waitFor();
  await film.shot(700);
  await film.click(page.locator("#search-name"), 150);
  await film.type("Phishing kit");
  await film.scroll(page.locator("#data-label"), "center");
  for (const template of ["Firewall", "DNS", "Proxy"]) await tick(film, page, template);
  await page.locator("#range").selectOption("180");
  await film.shot(500);
  await film.click(page.getByRole("button", { name: "Check coverage" }), 100);
  const go = page.getByRole("button", { name: "Start search" });
  await go.waitFor();
  await film.pointer(film.x, film.y);
  await film.shot(1500);
  const frozen = page.getByLabel("Search frozen");
  if (!(await frozen.isChecked())) await film.click(frozen, 900);
  await film.click(go, 100);
  await film.hidePointer();
  await page.locator("#search").getByRole("heading", { name: "Results" }).waitFor();
  await page.evaluate(() => scrollTo(0, 0));
  const state = page.locator("#search .sub strong");
  for (let n = 0; n < 60; n++) {
    await film.shot(280);
    if (/^(Completed|Partial|Failed)$/.test((await state.innerText().catch(() => "")).trim())) break;
    await page.waitForTimeout(150);
  }
  if ((await state.innerText()).trim() !== "Completed") throw new Error("the search did not end as complete");
  await film.shot(2200);
  await film.scroll(page.getByRole("heading", { name: /^Coverage/ }), "center");
  await film.shot(3500);
  await film.scroll(page.locator("#search h1"), "start");
  await film.shot(2500);
  film.save();
}

/// Find some searches in the list by a filter, and delete them together
/// A search of the DNS logs, made and finished in the background
async function quickly(who, name, iocs, last) {
  const none = { add: [], leave_out: [] };
  const { id } = await api(who, "searches", { name, target: "logs-dns.*", fields: { ip: none, domain: none, hash: none }, iocs, last });
  const one = async () => (await (await who.context().request.get(`${site}/api/searches/${id}`)).json()).state;
  const until = async (states) => {
    for (let n = 0; n < 200; n++) {
      if (states.includes(await one())) return;
      await who.waitForTimeout(100);
    }
    throw new Error(`${name} is ${await one()}`);
  };
  await until(["ready"]);
  await api(who, `searches/${id}/start`, {});
  await until(["complete", "partial"]);
}

async function searches(page, colleague) {
  for (const [who, name, iocs, last] of [
    [page, "Phishing kit", "192.0.2.77\nlogin.bad.example", "30d"], [page, "Test of the DNS logs", "203.0.113.4", "3d"],
    [page, "Test, exact names", "www.bad.example", "3d"],
    [colleague, "Report of the sharing group", "198.51.100.20\nfiles.bad.example", "40d"], [page, "Test with one IP", "203.0.113.9", "3d"],
  ]) await quickly(who, name, iocs, last);

  const film = new Film(page, "searches", false);
  await page.locator("#nav").getByRole("link", { name: "Searches" }).click();
  const rows = page.locator("#searches tbody tr");
  await rows.filter({ hasText: "Report of the sharing group" }).waitFor();
  await film.pointer(film.x, film.y);
  await film.shot(1500);
  await film.click(page.locator("#searches").getByRole("button", { name: "Filter by name" }), 500);
  await page.locator(".column-filter").getByRole("searchbox", { name: "Name" }).focus();
  await film.type("test");
  await rows.filter({ hasText: "Report of the sharing group" }).waitFor({ state: "detached" });
  await film.shot(900);
  await page.keyboard.press("Escape");
  await film.shot(400);
  await film.click(page.getByLabel("Select all shown"), 900);
  await film.click(page.locator(".select-bar").getByRole("button", { name: "Delete" }), 1600);
  await film.click(page.locator("dialog").getByRole("button", { name: /^Delete/ }), 100);
  await rows.filter({ hasText: "Test with one IP" }).waitFor({ state: "detached" });
  await film.shot(900);
  await film.click(page.getByRole("button", { name: "Remove the filter" }).first(), 100);
  await rows.filter({ hasText: "Report of the sharing group" }).waitFor();
  await film.shot(2500);
  film.save();
}

/// Searches and an investigation that were there before
async function prepare(page) {
  const none = { add: [], leave_out: [] };
  const { templates } = await (await page.context().request.get(`${site}/api/templates`)).json();
  const ids = (...names) => templates.filter(({ name }) => names.includes(name)).map(({ id }) => ({ id }));
  const make = async (name, iocs, last, templates) => {
    const { id } = await api(page, "searches", { name, target: "", templates, fields: { ip: none, domain: none, hash: none }, iocs, last });
    await page.goto(`${site}/#/search/${id}`);
    const frozen = page.getByLabel("Search frozen");
    await page.getByRole("button", { name: "Start search" }).waitFor();
    if (await frozen.count()) await frozen.check();
    await page.getByRole("button", { name: "Start search" }).click();
    await page.locator("#search .sub strong", { hasText: "Complete" }).waitFor();
    return id;
  };
  const first = await make("Phishing kit", "192.0.2.77,ip,server from the report\nlogin.bad.example,domain,fake sign-in page\n203.0.113.250", "90d", ids("Firewall", "DNS", "Proxy"));
  const second = await make("Its server, 180 days", "192.0.2.77", "180d", ids("Firewall"));

  const { id } = await api(page, "investigations", {
    title: "Phishing: login.bad.example", summary: "A user reported a mail with a link to a fake sign-in page.", tags: ["phishing"], searches: [first, second],
  });
  await api(page, `investigations/${id}/notes`, { text: "Two offices looked the name up. Waiting for the mail logs." });
  return { first, investigation: id, template: ids("Firewall")[0].id };
}

const RELEASE = [
  ["Change main", "Nothing runs if only documentation changed"],
  ["Test it", "Format, Clippy, cargo test and a real browser"],
  ["Publish it", "A numbered release, and the test coverage"],
  ["Servers install it", "Those that update themselves"],
];
const UPDATE = [
  ["Look for a new build", "Every 10 minutes"],
  ["Wait for a quiet moment", "No search runs, and nobody used it for 10 minutes"],
  ["Make a backup", "Of the program, the database and all searches"],
  ["Start the new build", "People sign in again"],
  ["Check that it keeps running", "Or bring back the version before"],
];

/// Some requests of a script, as anyone could type them
async function script() {
  const vars = { LAUGER: site, KEY: Buffer.from("demo:made-up").toString("base64") };
  const define = `api() { curl -s "$LAUGER/api/v1/$1" -H "Authorization: ApiKey $KEY" "\${@:2}"; }`;
  const bash = (command) => run("bash", ["-c", `${define}\n${command}`], { env: { ...process.env, ...vars } }).stdout.trim();
  const make = `api searches --json '{"target": "logs-*", "last": "90d", "iocs": "192.0.2.77"}' | jq -r .id`;
  vars.ID = bash(make);
  const until = async (state) => {
    for (let n = 0; bash("api searches/$ID | jq -r .state") !== state; n++) {
      if (n > 50) throw new Error(`The search of the script is never ${state}: ${bash("api searches/$ID")}`);
      await new Promise((resolve) => setTimeout(resolve, 200));
    }
  };
  const steps = [[define, []], [`ID=$(${make})`, []]];
  const step = (command) => steps.push([command, bash(command).split("\n").filter(Boolean)]);
  await until("ready");
  step("api searches/$ID | jq -c '[.state, .plan.needs_choice]'");
  step(`api searches/$ID/start --json '{"tiers": {"frozen": "search"}}' | jq -r .state`);
  await until("complete");
  step("api searches/$ID | jq -c '.state, (.report.results[] | {ioc, result, events})'");
  for (const theme of themes) {
    writeFileSync(join(images, `api-${theme}.svg`), session(steps, theme, "A script makes a search with an API key, starts it, and reads that it is complete and what matched"));
  }
}

/// What an analyst does on each page of the guide
const GUIDE = {
  async home(film, page) {
    await page.locator("#home").getByText("Phishing: login.bad.example").first().waitFor();
    await film.begin();
    await film.click(page.locator("#look-up-iocs"), 200);
    for (const line of ["192.0.2.77", "\nlogin.bad.example", "\n198.51.100.0/24"]) {
      await page.keyboard.insertText(line);
      await film.shot(250);
    }
    await page.locator("#look-up-past li").nth(1).waitFor();
    await film.shot(2500);
    await film.click(page.locator("#home").getByRole("button", { name: "Team" }), 1500);
    await film.click(page.locator("#home").getByRole("button", { name: "Mine" }), 2500);
  },

  async "new-search"(film, page) {
    await page.locator("#nav").getByRole("link", { name: "Searches" }).click();
    await page.locator("#searches").getByRole("link", { name: "New search" }).click();
    await page.locator("#template-choices").getByText("Firewall", { exact: true }).waitFor();
    await film.begin();
    await film.click(page.locator("#search-name"), 150);
    await film.type("Phishing kit, December");
    await film.click(page.getByRole("textbox", { name: "IOC", exact: true }).first(), 300);
    await paste(page, ["hxxp://login[.]bad[.]example/", "192.0.2.77", "198.51.100.0/24"]);
    await page.locator("#iocs").getByText(/^Match/).first().waitFor();
    await film.shot(2500);
    await page.locator("#range").selectOption("180");
    await film.shot(900);
    for (const name of ["Firewall", "DNS"]) {
      await tick(film, page, name);
      await page.waitForTimeout(600); // it can add a line, which moves the button
      await film.shot(700);
    }
    await film.click(page.getByRole("button", { name: "Check coverage" }), 100);
    await page.getByRole("button", { name: "Start search" }).waitFor();
    await film.shot(3500);
  },

  async template(film, page, made) {
    await page.goto(`${site}/#/template/${made.template}`);
    await page.getByRole("link", { name: "Edit" }).click();
    const table = page.locator("#template .coverage table");
    await table.getByText("client_ip").first().waitFor();
    await film.begin();
    await film.click(table.getByRole("button", { name: "Leave out gateway_ip" }).first(), 100);
    await page.waitForTimeout(600); // the table is drawn again
    await film.shot(1500);
    await film.click(table.getByRole("button", { name: /observer.ip/ }).first(), 100);
    await page.waitForTimeout(600);
    await film.shot(1800);
    await film.click(page.getByRole("button", { name: "Save template" }), 100);
    await page.locator("#template").getByRole("heading", { name: "Firewall", level: 1, exact: true }).waitFor();
    await page.locator("#template .coverage table").waitFor();
    await film.shot(3000);
  },

  async results(film, page, made) {
    await page.goto(`${site}/#/search/${made.first}`);
    await page.locator("#search").getByRole("heading", { name: "Coverage: complete" }).waitFor();
    await film.begin(2000);
    await film.click(page.locator("#search button[data-ioc='192.0.2.77']").first(), 100);
    const events = page.locator("#search table.events");
    await events.getByRole("button", { name: "Event details" }).first().waitFor();
    await film.shot(2200);
    await film.click(events.getByRole("button", { name: "Event details" }).first(), 1500);
    await film.click(events.getByRole("button", { name: /^Filter for host.name / }).first(), 100);
    await page.waitForTimeout(600);
    await film.shot(3000);
  },

  async investigation(film, page, made) {
    await page.goto(`${site}/#/investigation/${made.investigation}`);
    const table = page.locator("#investigation table").first();
    await table.getByText("203.0.113.250").waitFor();
    await film.begin(1800);
    await film.click(table.getByRole("button", { name: "Say what the match of 192.0.2.77 is" }), 700);
    await film.click(page.getByRole("textbox", { name: "Reason", exact: true }), 150);
    await film.type("Server of the phishing kit");
    await film.click(page.locator("dialog").getByRole("button", { name: "Save" }), 100);
    await table.getByText("Server of the phishing kit").waitFor();
    await film.shot(2000);
    await film.scroll(page.getByLabel("New note"), "center");
    await film.click(page.getByLabel("New note"), 150);
    await film.type("Blocked it on the firewall.");
    await film.click(page.getByRole("button", { name: "Add note" }), 100);
    await page.locator(".note-card", { hasText: "Blocked it" }).waitFor();
    await film.shot(3000);
  },
};

/// What an admin does
const ADMIN = {
  async admin(film, page) {
    await page.goto(`${site}/#/admin/limits`);
    await page.getByRole("heading", { name: "Limits" }).waitFor();
    await film.begin();
    await film.scroll(page.getByRole("heading", { name: "Limits" }));
    const each = page.getByLabel("Searches at once").first();
    await film.click(each, 150);
    await film.type("5");
    await page.getByLabel("Frozen data from").selectOption("20");
    await film.shot(1200);
    await film.click(page.getByRole("button", { name: "Save limits" }), 100);
    await page.getByText("Last changed by").waitFor();
    await film.shot(3000);
  },

  async audit(film, page) {
    await page.goto(`${site}/#/admin/audit`);
    const rows = page.locator("#admin tbody tr");
    await rows.nth(4).waitFor();
    await film.begin(2200);
    await film.click(page.locator("#admin").getByRole("button", { name: /^Filter by what/i }), 900);
    await film.click(page.locator(".column-filter").getByRole("radio", { name: "Opened results" }), 1500);
    await page.keyboard.press("Escape");
    await film.shot(3000);
  },
};

async function main() {
  const wanted = (name) => only.length === 0 || only.includes(name);
  mkdirSync(images, { recursive: true });
  for (const theme of themes) {
    writeFileSync(join(images, `hero-${theme}.svg`), hero(theme, false));
    writeFileSync(join(images, `hero-phone-${theme}.svg`), hero(theme, true));
    writeFileSync(join(images, `gaps-${theme}.svg`), gaps(theme));
    writeFileSync(join(images, `tiers-${theme}.svg`), tiers(theme));
    writeFileSync(join(images, `setup-${theme}.svg`), setup(theme));
    writeFileSync(join(images, `release-${theme}.svg`), flow(RELEASE, theme));
    writeFileSync(join(images, `update-${theme}.svg`), flow(UPDATE, theme));
  }
  if (only.length === 1 && only[0] === "drawings") return;
  const build = spawnSync("cargo", ["build", "--locked", "--bin", "lauger"], { cwd: root, stdio: "inherit" });
  if (build.status !== 0) throw new Error("lauger did not build");
  const cluster = await start("cargo", ["test", "--locked", "--bin", "lauger", "demo_server", "--", "--ignored", "--nocapture"], {}, /http:\/\/127\.0\.0\.1:\d+/);

  if (wanted("terminal")) {
    const iocs = join(work, "iocs.txt");
    writeFileSync(iocs, `${IOCS.join("\n")}\n`);
    const { stdout, stderr } = run(program, ["search", "logs-*", "--iocs", "iocs.txt", "--last", "180d", "--yes", "--out", "results.ndjson"],
      { cwd: work, env: { ...process.env, ELASTIC_URL: cluster, ELASTIC_API_KEY: "made-up" } });
    for (const theme of themes) writeFileSync(join(images, `terminal-${theme}.svg`), terminal(stdout, stderr, theme));
  }

  await start(program, ["serve", "--sign-in", "--admin-role", "lauger_admin", "--port", "8766", "--dir", join(work, "searches")], { ELASTIC_URL: cluster }, /lauger is running/);
  const browser = await chromium.launch({ channel: process.env.BROWSER_CHANNEL });
  try {
    const maya = await newPage(browser, "maya", false);
    await makeTemplates(maya);
    await maya.reload();
    const sam = await newPage(browser, "sam", false);
    await quickly(sam, "Beacon, week 50", "203.0.113.90\n203.0.113.91", "20d");
    const made = await prepare(await newPage(browser, "maya", false));
    // Several at once, each on a page of its own
    const together = async (names) => {
      const films = await Promise.all(names.filter(wanted).map(async (name) => {
        const page = await newPage(browser, ADMIN[name] ? "admin" : "maya", false);
        const film = new Film(page, name, false);
        await (ADMIN[name] ?? GUIDE[name])(film, page, made).catch((error) => { throw new Error(`${name}: ${error.message}`); });
        await page.close();
        return film;
      }));
      films.forEach((film) => film.save()); // not before, because this stops the others
    };
    await together(["home", "new-search", "results", "investigation"]);
    const phone = await newPage(browser, "maya", true);
    await Promise.all([
      wanted("search") && search(maya, "search", false),
      wanted("search-phone") && search(phone, "search-phone", true),
    ]);
    if (wanted("searches")) await searches(maya, sam);
    if (wanted("api")) await script();
    // The admin's frozen hours would keep the searches above waiting
    await together(["template", "admin", "audit"]);
  } finally {
    await browser.close();
  }
}

try {
  await main();
} finally {
  for (const child of started) {
    try { process.kill(-child.pid); } catch { /* it ended already */ }
  }
  if (process.env.KEEP) console.log(work);
  else rmSync(work, { recursive: true, force: true });
}
