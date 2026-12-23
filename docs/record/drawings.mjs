// The animated drawings. GitHub shows SVG files as images: CSS animations play, but
// scripts, links and fonts from elsewhere don't work. Without its animation, a drawing
// is at its end, which is what people see who asked for less motion.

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
    ? { x: 250, anchor: "middle", name: 72, title: 78, lines: 29, first: 126, chip: 172 }
    : { x: 14, anchor: "start", name: 88, title: 112, lines: 30, first: 170, chip: 238 };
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
.lit { animation: lit 11s infinite; }
@keyframes lit { 0%, 8% { clip-path: inset(0 0 100% 0); opacity: .92; } 60%, 95% { clip-path: inset(0 0 0 0); opacity: .92; } 99%, 100% { clip-path: inset(0 0 0 0); opacity: 0; } }`;
  const text = `<g ${SANS} text-anchor="${words.anchor}">
<text x="${words.x}" y="${words.title}" font-size="${words.name}" font-weight="700" fill="${c.text}" letter-spacing="-2" ${MONO}>lauger</text>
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
  let style = "";
  let body = `<rect x=".75" y=".75" width="638.5" height="408.5" rx="12" fill="${c.panel}" stroke="${c.line}" stroke-width="1.5"/>`;
  let id = 0;
  const T = 12;
  /// A piece that fills from the left at some second
  const fill = (x, y, w, color, from, took = 0.5) => {
    const name = `f${id++}`;
    const p = (seconds) => ((seconds / T) * 100).toFixed(1);
    style += `@keyframes ${name} { 0%, ${p(from)}% { transform: scaleX(0); opacity: 1; } ${p(from + took)}%, 96% { transform: none; opacity: 1; } 99%, 100% { transform: none; opacity: 0; } }\n`;
    return `<rect class="fill" style="animation-name:${name}" x="${x}" y="${y}" width="${w}" height="${high}" rx="4" fill="${color}"/>`;
  };
  /// Something that shows from one second until another, or to the end
  const show = (inside, from, to) => {
    const name = `s${id++}`;
    const p = (seconds) => ((seconds / T) * 100).toFixed(1);
    const end = to ? `${p(to)}% { opacity: 1; } ${p(to + 0.2)}%, 100% { opacity: 0; }` : "96% { opacity: 1; } 99%, 100% { opacity: 0; }";
    style += `@keyframes ${name} { 0%, ${p(from)}% { opacity: 0; } ${p(from + 0.25)}%, ${end} }\n`;
    return `<g class="show" style="animation-name:${name}"${to ? ' opacity="0"' : ""}>${inside}</g>`;
  };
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
  style = `.fill { transform-box: fill-box; transform-origin: left; animation: ${T}s infinite; }\n.show { animation: ${T}s infinite; }\n${style}`;
  return svg(640, 410, "A slice that times out is cut in half and searched. One that keeps failing is a gap, so an IOC that was not found is partial, not no match.", style, body);
}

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
  const [size, wide, high, T] = [15, 9.03, 23, 16];
  const width = Math.ceil(44 + Math.max(...lines.slice(last, last + 4).map((line) => line.length)) * wide);
  let style = "";
  let body = "";
  let y = 74;
  let n = 0;
  const p = (seconds) => ((seconds / T) * 100).toFixed(2);
  const color = (line) =>
    line.startsWith("match") ? c.match : line.startsWith("partial") ? c.partial : line.startsWith("Coverage") ? c.accent
      : /^(TIER|RESULT)/.test(line) ? c.dim : c.text;
  const bold = (line) => /^(match|Coverage)/.test(line) ? ' font-weight="700"' : "";
  const text = (line, at) => `<text x="22" y="${at}" fill="${color(line)}"${bold(line)} xml:space="preserve" textLength="${(line.length * wide).toFixed(1)}">${escape(line)}</text>`;
  const show = (inside, seconds, until) => {
    const name = `l${n++}`;
    const gone = until ? `${p(until)}% { opacity: 1; } ${p(until + 0.01)}%, 100% { opacity: 0; }` : "97% { opacity: 1; } 99%, 100% { opacity: 0; }";
    style += `@keyframes ${name} { 0%, ${p(seconds)}% { opacity: 0; } ${p(seconds + 0.01)}%, ${gone} }\n`;
    return `<g class="show" style="animation-name:${name}"${until ? ' opacity="0"' : ""}>${inside}</g>`;
  };
  // Typed a letter at a time
  body += `<text x="22" y="${y}" fill="${c.accent}" font-weight="700">$</text>`;
  [...command].forEach((letter, i) => {
    if (letter !== " ") body += show(`<text x="${(22 + (i + 2) * wide).toFixed(1)}" y="${y}" fill="${c.text}">${escape(letter)}</text>`, 0.5 + i * 0.045);
  });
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
  style = `.show { animation: ${T}s infinite; }\n${style}`;
  const frame = `<rect x=".75" y=".75" width="${width - 1.5}" height="${height - 1.5}" rx="12" fill="${c.panel}" stroke="${c.line}" stroke-width="1.5"/>
<path d="M1 40H${width - 1}" stroke="${c.line}"/>${[24, 44, 64].map((x) => `<circle cx="${x}" cy="21" r="6" fill="${c.line}"/>`).join("")}`;
  return svg(width, height, `${command}, with its output: totals by tier, three results and "Coverage: complete"`, style, `${frame}<g font-size="${size}" ${MONO}>${body}</g>`);
}
