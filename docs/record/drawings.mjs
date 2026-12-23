// The animated drawings. GitHub shows SVG files as images: CSS animations play, but
// scripts, links and fonts from elsewhere don't work. Without its animation, a drawing
// is at its end, which is what people see who asked for less motion.

import { readFileSync } from "node:fs";

// The colors of web/style.css
const COLORS = {
  light: {
    text: "#182126", dim: "#586670", line: "#d3dade", panel: "#ffffff", bg: "#f4f6f7", accent: "#0b6470",
    bad: "#b3261e", partial: "#8a5300", match: "#1f7a3d", tiers: ["#0b6470", "#3a8b97", "#7ab3bc", "#abd0d6"],
    onTier: ["#ffffff", "#ffffff", "#182126", "#182126"], found: "#ffc44d", steel: "#e8eef0", steelDark: "#8fa0a8", hole: "#182126",
  },
  dark: {
    text: "#e2e8eb", dim: "#93a1aa", line: "#303a42", panel: "#1a2127", bg: "#12171b", accent: "#56bccb",
    bad: "#ff8a80", partial: "#f0b35c", match: "#7ecb95", tiers: ["#7fd6e2", "#4aa3b0", "#327580", "#24505a"],
    onTier: ["#0b1a1d", "#0b1a1d", "#ffffff", "#ffffff"], found: "#ffd479", steel: "#dfe7ea", steelDark: "#7c8d96", hole: "#0b1013",
  },
};
/// lauger's icon, from web/icon.svg. Its lines grow one after the other, and then its tip.
const ICON = readFileSync(new URL("../../web/icon.svg", import.meta.url), "utf8").replace(/<!--.*-->\s*|<\/?svg.*>\s*/g, "").trim();
const SANS = `font-family="-apple-system, 'Segoe UI', system-ui, 'Noto Sans', Helvetica, Arial, sans-serif"`;
const MONO = `font-family="ui-monospace, SFMono-Regular, 'Cascadia Mono', Consolas, 'Liberation Mono', monospace"`;
const CALM = "@media (prefers-reduced-motion: reduce) { * { animation: none !important; } }";
const escape = (text) => text.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");

const svg = (width, height, label, style, body) =>
  `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${width} ${height}" width="${width}" height="${height}" role="img" aria-label="${escape(label)}">
<style>${style}
${CALM}</style>
${body}
</svg>
`;

/// Shows parts of a drawing at their second. After T seconds it starts again. The parts are
/// drawn as they are at the end, so without its animation the drawing is complete.
function clock(T, fade) {
  const p = (seconds) => ((seconds / T) * 100).toFixed(2);
  let rules = `.show { animation: ${T}s infinite; }\n.fill { transform-box: fill-box; transform-origin: left; animation: ${T}s infinite; }\n`;
  let id = 0;
  const add = (frames) => {
    rules += `@keyframes c${id} { ${frames} }\n`;
    return `style="animation-name:c${id++}"`;
  };
  return {
    style: () => rules,
    /// Something that shows from one second until another, or to the end
    show(inside, from, to) {
      const end = to ? `${p(to)}% { opacity: 1; } ${p(to + fade)}%, 100% { opacity: 0; }` : "96.5% { opacity: 1; } 99%, 100% { opacity: 0; }";
      return `<g class="show" ${add(`0%, ${p(from)}% { opacity: 0; } ${p(from + fade)}%, ${end}`)}${to ? ' opacity="0"' : ""}>${inside}</g>`;
    },
    /// A shape that fills from the left
    fill(shape, from, took = 0.5) {
      return shape.replace("<rect", `<rect class="fill" ${add(`0%, ${p(from)}% { transform: scaleX(0); opacity: 1; } ${p(from + took)}%, 96.5% { transform: none; opacity: 1; } 99%, 100% { transform: none; opacity: 0; }`)}`);
    },
    /// Something that moves through [second, x, y]
    move(inside, places) {
      const steps = places.map(([at, x, y]) => `${p(at)}% { transform: translate(${x}px, ${y}px); }`).join(" ");
      const [, x, y] = places.at(-1);
      return `<g class="show" transform="translate(${x} ${y})" ${add(`${steps} 100% { transform: translate(${x}px, ${y}px); }`)}>${inside}</g>`;
    },
  };
}

const panel = (c, width, height) => `<rect x=".75" y=".75" width="${width - 1.5}" height="${height - 1.5}" rx="12" fill="${c.panel}" stroke="${c.line}" stroke-width="1.5"/>`;

/// Always the same "random" numbers, so that a new recording changes nothing else
function dice(seed) {
  let state = seed;
  return () => (state = (state * 48271) % 2147483647) / 2147483647;
}

/// An auger that goes down through the tiers, and leaves nothing out on its way
export function hero(theme, phone) {
  const c = COLORS[theme];
  const [width, height] = phone ? [500, 560] : [1000, 340];
  const box = phone ? { x: 10, y: 226, w: 480 } : { x: 540, y: 14, w: 446 };
  const layer = 78;
  const deep = 4 * layer;
  const center = box.w * 0.62;
  const names = ["hot", "warm", "cold", "frozen"];
  const random = dice(11);
  const found = new Set(["0-1", "1-0", "2-2", "3-1"]); // layer and row
  let logs = "";
  let hits = "";
  for (let n = 0; n < 4; n++) {
    for (let row = 0; row < 3; row++) {
      const y = n * layer + 19 + row * 17;
      let x = 108;
      let place = 0;
      while (x < box.w - 26) {
        const w = Math.min(16 + random() * 44, box.w - 16 - x);
        const hidden = x + w > center - 38 && x < center + 38;
        if (hidden) {
          x = center + 38;
          continue;
        }
        logs += `<rect x="${x.toFixed(1)}" y="${y}" width="${w.toFixed(1)}" height="6" rx="3" fill="${c.onTier[n]}"/>`;
        if (found.has(`${n}-${row}`) && place === (n % 2 ? 1 : 2)) {
          const at = (8 + ((y + 3) / deep) * 52).toFixed(1);
          hits += `<g class="hit" style="animation-name:hit${n}"><rect x="${(x - 5).toFixed(1)}" y="${y - 5}" width="${(w + 10).toFixed(1)}" height="16" rx="8" fill="${c.found}"/></g>`;
          hits += `<style>@keyframes hit${n} { 0%, ${at}% { opacity: 0; transform: scale(.4); } ${Number(at) + 2}% { opacity: 1; transform: scale(1.25); } ${Number(at) + 4}%, 95% { opacity: 1; transform: none; } 99%, 100% { opacity: 0; transform: none; } }</style>`;
        }
        x += w + 9;
        place++;
      }
    }
  }
  const layers = names.map((name, n) => `<rect y="${n * layer}" width="${box.w}" height="${layer + 1}" fill="${c.tiers[n]}"/>`).join("");
  const labels = names.map((name, n) => `<text x="18" y="${n * layer + 46}" fill="${c.onTier[n]}" font-size="21" font-weight="600" ${SANS}>${name}</text>`).join("");
  let blades = "";
  for (let y = -16; y < 760; y += 26) {
    blades += `<path d="M-29 ${y + 9}Q0 ${y + 24} 29 ${y - 5}V${y + 4}Q0 ${y + 35} -29 ${y + 18}Z" fill="${c.steel}"/><path d="M-29 ${y + 18}Q0 ${y + 35} 29 ${y + 4}V${y + 8}Q0 ${y + 40} -29 ${y + 21}Z" fill="${c.steelDark}"/>`;
  }
  const words = phone
    ? { x: 250, anchor: "middle", icon: 80, iconY: 22, iconSize: 62, nameX: 286, name: 72, title: 78, lines: 29, first: 126, chip: 172 }
    : { x: 14, anchor: "start", icon: 14, iconY: 41, iconSize: 78, nameX: 108, name: 88, title: 112, lines: 30, first: 170, chip: 238 };
  const chipX = phone ? 250 - 121 : 14;
  const style = `
.drill { animation: down 11s infinite; }
.blades { animation: turn 11s infinite; }
.searched { transform-box: fill-box; transform-origin: top; animation: reveal 11s infinite; }
.hit { transform-box: fill-box; transform-origin: center; animation: 11s infinite; }
.chip { animation: chip 11s infinite; }
@keyframes down { 0% { transform: translateY(-${deep + 40}px); } 8% { transform: translateY(-${deep}px); } 60%, 90% { transform: none; } 99%, 100% { transform: translateY(-${deep + 40}px); } }
@keyframes turn { 0% { transform: translateY(0); } 62%, 90% { transform: translateY(-312px); } 100% { transform: translateY(-260px); } }
@keyframes reveal { 0%, 8% { transform: scaleY(0); opacity: 1; } 60%, 95% { transform: none; opacity: 1; } 99%, 100% { transform: none; opacity: 0; } }
@keyframes chip { 0%, 62% { opacity: 0; transform: translateY(6px); } 66%, 95% { opacity: 1; transform: none; } 99%, 100% { opacity: 0; } }
.mark path { transform-box: fill-box; transform-origin: center; animation: mark 11s infinite both; }
.mark path:nth-child(2) { animation-delay: .25s; }
.mark path:nth-child(3) { animation-delay: .5s; }
.mark > path { animation-delay: .75s; }
@keyframes mark { 0%, 1% { transform: scale(0); } 5%, 95% { transform: none; } 99%, 100% { transform: scale(0); } }
.lit { animation: lit 11s infinite; }
@keyframes lit { 0%, 8% { clip-path: inset(0 0 100% 0); opacity: .92; } 60%, 95% { clip-path: inset(0 0 0 0); opacity: .92; } 99%, 100% { clip-path: inset(0 0 0 0); opacity: 0; } }`;
  const text = `<g class="mark" transform="translate(${words.icon} ${words.iconY}) scale(${words.iconSize / 64})">${ICON}</g>
<g ${SANS} text-anchor="${words.anchor}">
<text x="${words.nameX}" y="${words.title}" font-size="${words.name}" font-weight="700" fill="${c.text}" letter-spacing="-2" ${MONO}>lauger</text>
<text x="${words.x}" y="${words.first}" font-size="${words.lines}" fill="${c.text}">Search months of logs for IOCs.</text>
<text x="${words.x}" y="${words.first + 38}" font-size="${words.lines}" fill="${c.dim}">Know exactly what was searched.</text>
</g>
<g class="chip"><rect x="${chipX}" y="${words.chip + (phone ? 6 : 0)}" width="242" height="38" rx="19" fill="none" stroke="${c.match}" stroke-width="2"/>
<path d="M${chipX + 20} ${words.chip + (phone ? 26 : 20)}l6 6 11-13" fill="none" stroke="${c.match}" stroke-width="3" stroke-linecap="round" stroke-linejoin="round"/>
<text x="${chipX + 48}" y="${words.chip + (phone ? 32 : 26)}" font-size="19" font-weight="600" fill="${c.match}" ${SANS}>Coverage: complete</text></g>`;
  const ground = `<defs><clipPath id="box"><rect width="${box.w}" height="${deep}" rx="14"/></clipPath><clipPath id="body"><path d="M-30 -500H30V${deep - 30}L0 ${deep - 4}L-30 ${deep - 30}Z"/></clipPath></defs>
<g transform="translate(${box.x} ${box.y})"><g clip-path="url(#box)">
${layers}
<g opacity=".3">${logs}</g>
<g class="lit" opacity=".92">${logs}</g>
<rect class="searched" x="${center - 33}" width="66" height="${deep}" fill="${c.hole}" opacity=".85"/>
${hits}
${labels}
<g transform="translate(${center} 0)"><g class="drill"><g clip-path="url(#body)"><rect x="-6" y="-500" width="12" height="${deep + 500}" fill="${c.steelDark}"/><g class="blades">${blades}</g></g>
<path d="M-7 ${deep - 26}L0 ${deep - 2}L7 ${deep - 26}Z" fill="${c.found}"/></g></g>
</g></g>`;
  return svg(width, height, "lauger: an auger drills through hot, warm, cold and frozen logs, and finds matches on its way", style, text + ground);
}

/// What happens to data that can't be searched at first
export function gaps(theme) {
  const c = COLORS[theme];
  const [left, size, step, high] = [20, 68, 75, 34];
  const at = (n) => left + n * step;
  const { style, show, fill: grow } = clock(12, 0.25);
  let body = panel(c, 640, 410);
  /// A piece that fills from the left at some second
  const fill = (x, y, w, color, from) => grow(`<rect x="${x}" y="${y}" width="${w}" height="${high}" rx="4" fill="${color}"/>`, from);
  const word = (x, y, text, color, more = "") => `<text x="${x}" y="${y}" font-size="19" fill="${color}" ${more || SANS}>${text}</text>`;
  const rows = [["firewall", 30], ["dns", 128], ["vpn", 226]];
  for (const [name, y] of rows) {
    body += word(left, y + 8, name, c.text, `font-weight="600" ${MONO}`);
    for (let n = 0; n < 8; n++) body += `<rect x="${at(n)}" y="${y + 20}" width="${size}" height="${high}" rx="4" fill="${c.bg}" stroke="${c.line}"/>`;
  }
  const right = (y, text, color) => word(620, y + 8, text, color, `text-anchor="end" ${SANS}`);
  const speed = 0.42;
  // All of it is searched
  for (let n = 0; n < 8; n++) body += fill(at(n), 50, size, c.accent, 0.4 + n * speed);
  body += show(right(30, "searched", c.dim), 4.2);
  // One slice times out, is cut in half, and then works
  for (let n = 0; n < 8; n++) if (n !== 4) body += fill(at(n), 148, size, c.accent, 0.7 + n * speed);
  body += show(`<rect x="${at(4)}" y="148" width="${size}" height="${high}" rx="4" fill="${c.partial}"/>`, 2.4, 4.4);
  body += show(right(128, "timed out", c.partial), 2.4, 4.4);
  body += fill(at(4), 148, size / 2 - 2, c.accent, 4.8) + fill(at(4) + size / 2 + 2, 148, size / 2 - 2, c.accent, 5.3);
  body += show(right(128, "cut in half, then searched", c.dim), 5.8);
  // One slice never works, and stays visible
  for (let n = 0; n < 8; n++) if (n !== 6) body += fill(at(n), 246, size, c.accent, 1 + n * speed);
  for (const from of [3.5, 4.5, 5.9]) body += show(`<rect x="${at(6)}" y="246" width="${size}" height="${high}" rx="4" fill="${c.partial}"/>`, from, from + 0.45);
  body += show(right(226, "failed, trying again", c.partial), 3.5, 6.9);
  body += show(`<rect x="${at(6) + 1}" y="247" width="${size - 2}" height="${high - 2}" rx="4" fill="${c.panel}" stroke="${c.bad}" stroke-width="2.5" stroke-dasharray="6 4"/>`, 7.2);
  body += show(right(226, "still failed: a gap", c.bad), 7.2);
  body += `<path d="M1 310H639" stroke="${c.line}"/>`;
  const verdict = (y, ioc, result, color, why) =>
    word(left, y, ioc, c.text, MONO) + word(212, y, result, color, `font-weight="700" ${SANS}`) + word(292, y, why, c.dim);
  body += show(verdict(346, "192.0.2.77", "match", c.match, "in firewall and dns"), 8.2);
  body += show(verdict(382, "203.0.113.250", "partial", c.partial, "it could still be in the gap"), 8.8);
  return svg(640, 410, "A slice that times out is cut in half and searched. One that keeps failing is a gap, so an IOC that was not found is partial, not no match.", style(), body);
}

const [WIDE, HIGH] = [9.03, 23]; // of a letter and a line in a terminal

const terminalWindow = (c, width, height, body) => `${panel(c, width, height)}
<path d="M1 40H${width - 1}" stroke="${c.line}"/>${[24, 44, 64].map((x) => `<circle cx="${x}" cy="21" r="6" fill="${c.line}"/>`).join("")}<g font-size="15" ${MONO}>${body}</g>`;

/// A command that is typed a letter at a time
const typed = (c, command, y, show, from, each) => `<text x="22" y="${y}" fill="${c.accent}" font-weight="700">$</text>${
  [...command].map((letter, i) => letter === " " ? "" : show(`<text x="${(22 + (i + 2) * WIDE).toFixed(1)}" y="${y}" fill="${c.text}">${escape(letter)}</text>`, from + i * each)).join("")}`;

/// A real search on the command line, from what it printed
export function terminal(output, progress, theme) {
  const c = COLORS[theme];
  const from = (start) => output.split("\n").findIndex((line) => line.startsWith(start));
  const lines = output.split("\n");
  const table = lines.slice(from("TIER"), from("TIER") + 6);
  const last = lines.map((line) => line.startsWith("RESULT  ")).lastIndexOf(true);
  const end = from("Coverage:");
  const steps = progress.split("\n").filter((line) => /^\[\d+\/\d+\]/.test(line));
  const some = [0.02, 0.1, 0.2, 0.33, 0.47, 0.6, 0.74, 0.88, 1].map((part) => steps[Math.min(steps.length - 1, Math.floor(part * steps.length))]);
  const command = "lauger search \"logs-*\" --iocs iocs.txt --last 180d --yes";
  const { style, show } = clock(16, 0.01);
  const [wide, high] = [WIDE, HIGH];
  const width = Math.ceil(44 + Math.max(...lines.slice(last, last + 4).map((line) => line.length)) * wide);
  let body = "";
  let y = 74;
  const color = (line) =>
    line.startsWith("match") ? c.match : line.startsWith("partial") ? c.partial : line.startsWith("Coverage") ? c.accent
      : /^(TIER|RESULT)/.test(line) ? c.dim : c.text;
  const bold = (line) => /^(match|Coverage)/.test(line) ? ' font-weight="700"' : "";
  const text = (line, at) => `<text x="22" y="${at}" fill="${color(line)}"${bold(line)} xml:space="preserve" textLength="${(line.length * wide).toFixed(1)}">${escape(line)}</text>`;
  body += typed(c, command, y, show, 0.5, 0.045);
  let time = 3.4;
  y += high * 1.4;
  for (const line of table) {
    body += show(text(line, y), time);
    time += 0.08;
    y += high;
  }
  y += high * 0.4;
  some.forEach((line, i) => { body += show(text(line, y), 4.6 + i * 0.4, 5 + i * 0.4); });
  time = 8.3;
  for (const line of [...lines.slice(last, last + 4), "", lines[end]]) {
    if (line) body += show(text(line, y), time);
    time += 0.18;
    y += line ? high : high * 0.4;
  }
  const height = Math.round(y);
  return svg(width, height, `${command}, with its output: totals by tier, three results and "Coverage: complete"`, style(), terminalWindow(c, width, height, body));
}

/// Commands and what they printed, as [command, output]
export function session(steps, theme, label) {
  const c = COLORS[theme];
  const all = steps.flatMap(([command, output]) => [`$ ${command}`, ...output]);
  const T = 5 + steps.length * 2.4;
  const { style, show } = clock(T, 0.01);
  const width = Math.ceil(44 + Math.max(...all.map((line) => line.length)) * WIDE);
  let body = "";
  let y = 74;
  steps.forEach(([command, output], n) => {
    const from = 0.4 + n * 2.4;
    const prompt = typed(c, command, y, show, from, 1.2 / command.length);
    body += n === 0 ? prompt : show(prompt, from - 0.2);
    y += HIGH;
    output.forEach((line) => {
      body += show(`<text x="22" y="${y}" fill="${c.match}" xml:space="preserve" textLength="${(line.length * WIDE).toFixed(1)}">${escape(line)}</text>`, from + 1.5);
      y += HIGH;
    });
    y += HIGH * 0.5;
  });
  const height = Math.round(y - HIGH * 0.5);
  return svg(width, height, label, style(), terminalWindow(c, width, height, body));
}

/// An index on its way through the data tiers, which rename it
export function tiers(theme) {
  const c = COLORS[theme];
  const { style, show, move } = clock(12, 0.3);
  const [left, high] = [150, 78];
  const rows = [
    ["hot", "firewall-000042", "New events are written here"],
    ["warm", "firewall-000042", "Only read from now on"],
    ["cold", "restored-firewall-000042", "Mounted from a snapshot"],
    ["frozen", "partial-firewall-000042", "Mostly in the snapshot, so slow to read"],
  ];
  let body = panel(c, 640, 332);
  const at = (n) => 0.5 + n * 2.4;
  const y = (n) => 10 + n * high;
  rows.forEach(([tier, name, what], n) => {
    body += `<rect x="10" y="${y(n)}" width="118" height="${high - 2}" rx="6" fill="${c.tiers[n]}"/>
<text x="69" y="${y(n) + 45}" text-anchor="middle" font-size="21" font-weight="600" fill="${c.onTier[n]}" ${SANS}>${tier}</text>`;
    body += show(`<text x="${left + 14}" y="${y(n) + 34}" font-size="20" font-weight="600" fill="${c.text}" ${MONO}>${
      name.replace(/^(restored-|partial-)/, `<tspan fill="${c.partial}">$1</tspan>`)}</text>
<text x="${left + 14}" y="${y(n) + 60}" font-size="18" fill="${c.dim}" ${SANS}>${what}</text>`, at(n) + 0.3);
  });
  const places = rows.flatMap((_, n) => [[n === 0 ? 0 : at(n), left, y(n)], [n === 3 ? 12 : at(n + 1) - 0.4, left, y(n)]]);
  body += move(`<rect width="480" height="${high - 2}" rx="6" fill="none" stroke="${c.accent}" stroke-width="2.5"/>`, places);
  return svg(640, 332, "An index moves from hot to warm, cold and frozen. In cold its name starts with restored-, and in frozen with partial-.", style(), body);
}

/// Steps that follow each other, as [name, what happens]
export function flow(steps, theme) {
  const c = COLORS[theme];
  const { style, show, fill } = clock(3 + steps.length * 1.5, 0.3);
  const high = 74;
  const height = steps.length * high + 20;
  let body = panel(c, 640, height);
  steps.forEach(([name, what], n) => {
    const y = 47 + n * high;
    const from = 0.5 + n * 1.5;
    if (n + 1 < steps.length) {
      body += `<path d="M46 ${y}v${high}" stroke="${c.line}" stroke-width="4"/>`;
      body += `<g transform="translate(48 ${y}) rotate(90)">${fill(`<rect width="${high}" height="4" fill="${c.match}"/>`, from + 0.5, 1)}</g>`;
    }
    body += `<circle cx="46" cy="${y}" r="16" fill="${c.panel}" stroke="${c.line}" stroke-width="3"/>`;
    body += show(`<circle cx="46" cy="${y}" r="17.5" fill="${c.match}"/><path d="M38 ${y}l6 6 11-12" fill="none" stroke="${c.panel}" stroke-width="3.5" stroke-linecap="round" stroke-linejoin="round"/>`, from);
    body += `<text x="84" y="${y - 3}" font-size="21" font-weight="600" fill="${c.text}" ${SANS}>${escape(name)}</text>
<text x="84" y="${y + 22}" font-size="18" fill="${c.dim}" ${SANS}>${escape(what)}</text>`;
  });
  return svg(640, height, `${steps.map(([name, what]) => `${name}: ${what}`).join(". ")}.`, style(), body);
}

/// Who talks to whom when a team uses lauger
export function setup(theme) {
  const c = COLORS[theme];
  const { style, show, move } = clock(12, 0.3);
  let body = panel(c, 640, 386);
  const box = (x, w, name) => `<rect x="${x}" y="22" width="${w}" height="196" rx="10" fill="${c.bg}" stroke="${c.line}" stroke-width="1.5"/>
<text x="${x + w / 2}" y="54" text-anchor="middle" font-size="20" font-weight="600" fill="${c.text}" ${SANS}>${name}</text>`;
  body += box(20, 132, "Analysts") + box(250, 132, "lauger") + box(470, 150, "Elasticsearch");
  [88, 130, 172].forEach((y) => {
    body += `<circle cx="86" cy="${y - 4}" r="8" fill="${c.accent}"/><path d="M70 ${y + 21}a16 14 0 0 1 32 0Z" fill="${c.accent}"/>`;
  });
  body += `<rect x="272" y="82" width="88" height="42" rx="6" fill="${c.accent}"/><text x="316" y="109" text-anchor="middle" font-size="18" font-weight="600" fill="${c.panel}" ${SANS}>search</text>`;
  body += show(`<path d="M284 152v40c0 14 64 14 64 0v-40" fill="${c.panel}" stroke="${c.match}" stroke-width="2.5"/><ellipse cx="316" cy="152" rx="32" ry="10" fill="${c.panel}" stroke="${c.match}" stroke-width="2.5"/>`, 7.6);
  ["hot", "warm", "cold", "frozen"].forEach((tier, n) => {
    body += `<rect x="493" y="${72 + n * 34}" width="104" height="30" rx="5" fill="${c.tiers[n]}"/><text x="545" y="${93 + n * 34}" text-anchor="middle" font-size="17" fill="${c.onTier[n]}" ${SANS}>${tier}</text>`;
  });
  const arrow = (x, y, w, back) => `<path d="M${x} ${y}h${w}M${back ? `${x + 9} ${y - 7}l-9 7 9 7` : `${x + w - 9} ${y - 7}l9 7-9 7`}" fill="none" stroke="${c.dim}" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"/>`;
  body += arrow(162, 103, 78) + arrow(390, 103, 72) + arrow(390, 172, 72, true) + arrow(162, 172, 78, true);
  const dot = (y, color, from, start, end) =>
    show(move(`<circle r="8" fill="${color}"/>`, [[0, start, y], [from, start, y], [from + 1.2, end, y], [12, end, y]]), from - 0.2, from + 1.2);
  body += dot(103, c.accent, 0.7, 168, 234) + dot(103, c.accent, 3, 398, 464) + dot(172, c.found, 5.3, 464, 398) + dot(172, c.found, 9, 234, 168);
  const line = (n, text, from) => show(`<circle cx="38" cy="${252 + n * 34}" r="13" fill="${c.accent}"/><text x="38" y="${258 + n * 34}" text-anchor="middle" font-size="17" font-weight="600" fill="${c.panel}" ${SANS}>${n + 1}</text>
<text x="62" y="${258 + n * 34}" font-size="19" fill="${c.text}" ${SANS}>${text}</text>`, from);
  body += line(0, "Analysts sign in with their own Elasticsearch access.", 0.7) + line(1, "lauger searches as them, and only reads.", 3)
    + line(2, "Searches and the audit log stay on the server.", 7.6) + line(3, "Each analyst sees only what they may read.", 9);
  return svg(640, 386, "Analysts sign in to lauger with their own Elasticsearch access. lauger searches as them, only reads, and keeps searches and the audit log on the server.", style(), body);
}
