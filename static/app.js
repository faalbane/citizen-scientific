/* The hub's public page. It asks the same public interface that everybody can use, and draws the answers.
 *
 * Nearly every string that comes back was written by a stranger: names, titles, error messages. They only ever become
 * text or the values of harmless attributes (see `patch`), and an address from a manifest becomes a link only if it
 * leads to a web site (see `webLink`).
 */

const $ = (id) => document.getElementById(id);

// --- elements --------------------------------------------------------------------------------------------------------

const SVG = "http://www.w3.org/2000/svg";

/** Describe an element. Attributes that are null or false are left out; names starting with "on" are event handlers. */
const h = (tag, attributes, ...children) => ({ tag, attributes: attributes ?? {}, children });

const described = new WeakMap(); // element -> the description it was last made to match

/** Make the children of `parent` match `wanted`, changing only what differs.
 *
 * Elements are reused, so focus, scroll positions, selected text and opened details survive an update. In lists that
 * grow or change their order, a `key` says which element is which.
 */
function patch(parent, ...wanted) {
  const items = wanted.flat(Infinity).filter((item) => item !== null && item !== undefined && item !== false);
  const keys = new Set(items.map((item) => item.attributes?.key));
  const keyed = new Map();
  for (const child of [...parent.children]) {
    const key = described.get(child)?.attributes.key;
    if (key === undefined) continue;
    if (keys.has(key)) keyed.set(key, child);
    else child.remove();
  }
  let next = parent.firstChild;
  for (const item of items) {
    const node = reusable(item, next, keyed) ?? create(item, parent);
    if (node === next) next = next.nextSibling;
    else parent.insertBefore(node, next);
    if (typeof item !== "object") {
      if (node.data !== String(item)) node.data = String(item);
    } else if (described.get(node) !== item) {
      dress(node, item.attributes);
      described.set(node, item);
      patch(node, item.children);
    }
  }
  while (next) {
    const rest = next.nextSibling;
    next.remove();
    next = rest;
  }
}

function reusable(item, candidate, keyed) {
  if (typeof item !== "object") return candidate?.nodeType === Node.TEXT_NODE ? candidate : null;
  if (item.attributes.key !== undefined) return keyed.get(item.attributes.key) ?? null;
  const unkeyed = candidate && described.get(candidate)?.attributes.key === undefined;
  return unkeyed && candidate.localName === item.tag ? candidate : null;
}

function create(item, parent) {
  if (typeof item !== "object") return document.createTextNode("");
  const isDrawing = item.tag === "svg" || parent.namespaceURI === SVG;
  return isDrawing ? document.createElementNS(SVG, item.tag) : document.createElement(item.tag);
}

function dress(node, attributes) {
  const before = described.get(node)?.attributes ?? {};
  for (const name of new Set([...Object.keys(before), ...Object.keys(attributes)])) {
    const value = attributes[name] ?? null;
    if (name === "key" || value === (before[name] ?? null)) continue;
    if (name.startsWith("on")) node[name] = value;
    else if (name === "style") Object.assign(node.style, value); // the page's policy forbids style attributes, not this
    else if (value === null || value === false) node.removeAttribute(name);
    else node.setAttribute(name, value === true ? "" : value);
  }
}

// --- words and numbers -----------------------------------------------------------------------------------------------

const exactly = new Intl.NumberFormat("en-US");
const roughly = new Intl.NumberFormat("en-US", { maximumSignificantDigits: 3 });

const count = (value) => exactly.format(value);
const plural = (value, one, many = `${one}s`) => `${count(value)} ${value === 1 ? one : many}`;
const capital = (text) => text.charAt(0).toUpperCase() + text.slice(1);
const shortId = (id) => id.replace("ed25519:", "").slice(0, 12); // as the command line shortens it

function scaled(value, units) {
  const [size, unit] = units.find(([least]) => value >= least) ?? units.at(-1);
  return `${roughly.format(value / size)} ${unit}`.trim();
}

const bytes = (value) => scaled(value, [[1e9, "GB"], [1e6, "MB"], [1e3, "kB"], [1, "B"]]);

const instructions = (value) =>
  scaled(value, [
    [1e18, "quintillion"], [1e15, "quadrillion"], [1e12, "trillion"], [1e9, "billion"], [1e6, "million"],
    [1e3, "thousand"], [1, ""],
  ]);

function duration(seconds) {
  if (seconds < 60) return `${Math.round(seconds)} s`;
  if (seconds < 5400) return `${Math.round(seconds / 60)} min`;
  if (seconds < 129600) return `${Math.round(seconds / 3600)} h`;
  return plural(Math.round(seconds / 86400), "day");
}

let hubIsAhead = 0; // seconds between the hub's clock and the one of this computer

function ago(at) {
  const seconds = Date.now() / 1000 + hubIsAhead - at;
  const moment = new Date(at * 1000);
  const text = seconds < 10 ? "just now" : `${duration(seconds)} ago`;
  return h("time", { datetime: moment.toISOString(), title: moment.toLocaleString() }, text);
}

/** Text from a stranger, kept from rearranging the text around it. */
const quoted = (text) => h("bdi", null, text);

const code = (text, attributes = null) => h("code", attributes, text);

/** Items with commas between them. */
const listing = (items) => items.map((item, index) => [index ? ", " : "", item]);

/** A command that breaks between words and not within them. */
const command = (text) =>
  text.split(" ").map((word, index) => [index ? " " : "", h("span", { class: "nowrap" }, word)]);

/** A link out of a manifest, together with the site it really leads to. Anything but a web address stays text. */
function webLink(address, text) {
  let url;
  try {
    url = new URL(address);
  } catch {
    return quoted(address);
  }
  if (url.protocol !== "https:" && url.protocol !== "http:") return quoted(address);
  const link = h("a", { href: url.href, rel: "noopener noreferrer nofollow", target: "_blank" }, quoted(text));
  return [link, h("span", { class: "muted" }, ` (${url.host})`)];
}

const entryLink = (index) => h("a", { href: recorded(`/v1/log/entries/${index}`) }, `#${count(index)}`);

const fileLink = (name, digest, savedAs = name.split("/").at(-1)) =>
  h("a", { href: recorded(`/v1/blobs/${digest}`), download: savedAs }, code(name));

/** A term, and what there is to say about it. */
const fact = (term, ...text) => [h("dt", null, term), h("dd", null, text)];

// --- asking the hub --------------------------------------------------------------------------------------------------

const PATIENCE_MS = 20000;

class BadAnswer extends Error {}
class NotFound extends BadAnswer {}

const recorded = (path) => `.${path}${path.startsWith("/v1/blobs/") ? "" : ".json"}`;

async function get(path, how = "json") {
  const response = await fetch(recorded(path), { signal: AbortSignal.timeout(PATIENCE_MS) });
  if (response.status === 404) throw new NotFound(path);
  // An unhealthy hub answers 503 there, and says why.
  if (!response.ok && path !== "/healthz") throw new BadAnswer(`HTTP ${response.status}`);
  return response[how]();
}

/** What the hub said last. */
const hub = { info: null, stats: null, health: null, runs: null, overview: null };

let shown = null; // the computation on display, or null for the overview
let trouble = null; // the error, while the hub does not answer
let answeredAt = null;

async function refresh() {
  const run = shown;
  // One question is enough to find out whether the hub is back. It may have been upgraded in the meantime.
  const hello = trouble ? await get("/v1/hub") : hub.info ?? get("/v1/hub");
  const [info, stats, health, runs] = await Promise.all([
    hello,
    get("/v1/stats"),
    get("/healthz"),
    run ? hub.runs : get("/v1/runs"),
  ]);
  if (info !== hub.info) hubIsAhead = info.time - Date.now() / 1000;
  Object.assign(hub, { info, stats, health, runs });
  render(); // the rest can take another moment
  // The longer lists are fetched again only when something happened, and that always shows in the statistics.
  const asOf = JSON.stringify(stats);
  if (run) await refreshRun(run, asOf);
  else if (hub.overview?.asOf !== asOf) await refreshOverview(asOf);
}

async function refreshOverview(asOf) {
  const [{ workers }, { entries }, checkpoint, { retracted }] = await Promise.all([
    get("/v1/workers"),
    get("/v1/log/recent"),
    get("/v1/log/checkpoint", "text"),
    get(`/v1/log/retracted/${hub.stats.log_size}`),
  ]);
  hub.overview = { asOf, workers, entries, checkpoint, retracted };
}

/** A computation to look at. */
const openRun = (id) => ({
  id,
  missing: false,
  asOf: "",
  about: null, // the hub's description
  progress: "", // a letter for every task, see STATES
  nodes: [], // the tasks, in the hub's order
  pageSize: 0, // how many of them the hub returns at a time
  stages: null, // known once all tasks are
  children: [], // task -> the tasks that need it
  contributors: [],
  receipts: new Map(), // log index -> entry, for tasks that somebody looked at
  previews: new Map(), // digest -> the text of a small result, or null if it is not text
  task: null, // the selected one
  only: null, // the letter of the state to show, if not all
  rows: 100, // shown in the list
});

async function refreshRun(run, asOf) {
  const isNews = run.about === null || run.about.state === "running" || run.asOf !== asOf;
  if (isNews) {
    try {
      run.about = await get(`/v1/runs/${run.id}`);
    } catch (error) {
      run.missing = error instanceof NotFound;
      if (run.missing) return;
      throw error;
    }
    run.missing = false;
    run.progress = run.about.progress;
  }
  if (run.stages === null) await fetchGraph(run);
  else for (const offset of pagesInUse(run, isNews)) await fetchTasks(run, offset);
  if (run !== shown) return; // somebody turned to something else, and this carries on when they come back
  await lookCloser(run);
  if (run.asOf !== asOf) run.contributors = (await get(`/v1/runs/${run.id}/contributors`)).contributors;
  await fetchPreviews(run);
  run.asOf = asOf;
}

/** One page of tasks. It is newer than the progress letters, so it corrects them too. */
async function fetchTasks(run, offset) {
  const page = await get(`/v1/runs/${run.id}/nodes/${offset}`);
  const letters = page.nodes.map((node) => node.progress).join("");
  run.progress = run.progress.slice(0, offset) + letters + run.progress.slice(offset + letters.length);
  for (const node of page.nodes) run.nodes[node.seq] = node;
  run.pageSize ||= page.nodes.length;
  return page.next;
}

/** All tasks, once. Later, letters are enough: names and dependencies never change. */
async function fetchGraph(run) {
  for (let offset = run.nodes.length; offset !== null; ) {
    render(); // say how far it got
    offset = await fetchTasks(run, offset);
    if (run !== shown) return;
  }
  run.children = run.nodes.map(() => []);
  for (const { seq, parents } of run.nodes) for (const parent of parents) run.children[parent].push(seq);
  run.stages = stagesOf(run.nodes);
  render();
}

/** Pages worth asking for again. In a large graph, only those that somebody is reading, outdated ones first. */
function pagesInUse(run, isNews) {
  if (run.nodes.length <= run.pageSize) return isNews ? [0] : [];
  const read = $("list").open ? listed(run).slice(0, run.rows) : [];
  if (run.task !== null) read.unshift(run.task);
  const outdated = read.filter((seq) => run.nodes[seq].progress !== run.progress[seq]);
  const due = isNews ? [...outdated, ...read] : outdated;
  return [...new Set(due.map((seq) => seq - (seq % run.pageSize)))].slice(0, 2);
}

/** What the panel shows about the selected task beyond the picture: who signed for the result, and what was run. */
async function lookCloser(run) {
  const node = run.nodes[run.task];
  if (!node) return;
  if (node.progress !== run.progress[node.seq]) await fetchTasks(run, node.seq);
  const { receipt } = run.nodes[node.seq];
  if (receipt !== null && !run.receipts.has(receipt)) {
    run.receipts.set(receipt, await get(`/v1/log/entries/${receipt}`));
  }
}

const PREVIEWS = 3;
const PREVIEW_BYTES = 4096;

/** The first few results if they are small. Often, that is the answer to the whole question. */
async function fetchPreviews(run) {
  const small = finalFiles(run).filter((file) => file.size <= PREVIEW_BYTES).slice(0, PREVIEWS);
  for (const { digest } of small) {
    if (!run.previews.has(digest)) run.previews.set(digest, plainText(await get(`/v1/blobs/${digest}`, "arrayBuffer")));
  }
}

function plainText(data) {
  try {
    const text = new TextDecoder("utf-8", { fatal: true }).decode(data);
    return /[^\P{Cc}\t\r\n]/u.test(text) ? null : text;
  } catch {
    return null;
  }
}

// --- the state of a task ---------------------------------------------------------------------------------------------

/** The letters the hub uses, in the order of the legend. */
const STATES = {
  d: { name: "done", label: "done" },
  c: { name: "checking", label: "being checked" },
  p: { name: "started", label: "in progress" },
  w: { name: "waiting", label: "waiting" },
  f: { name: "failed", label: "failed" },
  s: { name: "skipped", label: "skipped" },
  x: { name: "cancelled", label: "cancelled" },
};

/** How many tasks are in each state that occurs: pairs of letter and number, in the order of the legend. */
function tally(letters) {
  const found = new Map();
  for (const letter of letters) found.set(letter, (found.get(letter) ?? 0) + 1);
  return Object.keys(STATES).filter((letter) => found.has(letter)).map((letter) => [letter, found.get(letter)]);
}

const TINY = 8; // pixels; below that, a square has no room for details

/** The mark of a task: a square that fills up as the task gets on. States differ in shape and not only in colour. */
function mark(letter, left, top, size) {
  const box = (x, y, width, height) => `M${left + x} ${top + y}h${width}v${height}h${-width}z`;
  const whole = box(0, 0, size, size); // what follows is cut out of it
  const rim = size >= 12 ? 1.5 : 1;
  const inner = size - 2 * rim;
  if (letter === "d" || (size < TINY && (letter === "f" || letter === "w"))) return whole;
  if (letter === "w") return whole + box(rim, rim, inner, inner);
  if (letter === "p") return whole + box(rim, rim, inner, inner / 2);
  if (letter === "x") {
    const half = (inner - rim) / 2;
    return whole + box(rim, rim, inner, half) + box(rim, size - rim - half, inner, half);
  }
  if (letter === "s") {
    const leg = inner - rim;
    return `${whole}M${left + rim} ${top + rim}h${leg}l${-leg} ${leg}z` +
      `M${left + size - rim} ${top + size - rim}h${-leg}l${leg} ${-leg}z`;
  }
  if (letter === "c") {
    const hole = Math.max(1, Math.round(size / 3));
    return whole + box((size - hole) / 2, (size - hole) / 2, hole, hole);
  }
  const reach = size * 0.26;
  const arm = size * 0.1;
  const corners = [
    [-reach, arm - reach], [arm - reach, -reach], [0, -arm], [reach - arm, -reach], [reach, arm - reach], [arm, 0],
    [reach, reach - arm], [reach - arm, reach], [0, arm], [arm - reach, reach], [-reach, reach - arm], [-arm, 0],
  ];
  const [x, y] = [left + size / 2, top + size / 2];
  return `${whole}M${corners.map(([dx, dy]) => `${(x + dx).toFixed(2)} ${(y + dy).toFixed(2)}`).join("L")}z`;
}

const drawing = (path) => h("svg", { class: "sign", viewBox: "0 0 16 16", "aria-hidden": "true" }, path);

const SIGNS = Object.fromEntries(
  Object.entries(STATES).map(([letter, { name }]) =>
    [letter, drawing(h("path", { class: name, d: mark(letter, 1, 1, 14) }))]),
);
const sign = (letter) => SIGNS[letter];

const stateOf = (letter) => h("span", { class: "nowrap" }, sign(letter), STATES[letter].label);

/** The letter whose mark suits a computation as a whole. */
const RUN_LETTERS = { running: "p", succeeded: "d", failed: "f", cancelled: "x", retracted: "f" };

const runState = (state) => h("span", { class: "nowrap" }, sign(RUN_LETTERS[state]), state);

/** A thin bar in parts, given as pairs of class and size. The words beside it say the same, to everybody. */
const bar = (parts) =>
  h("span", { class: "bar", "aria-hidden": "true" },
    parts.filter(([, size]) => size > 0)
      .map(([name, size]) => h("span", { key: name, class: name, style: { flexGrow: size } })));

// --- the overview ----------------------------------------------------------------------------------------------------

/** What fails, in the words of somebody who is not the operator. That the hub waits for a decision has its own notice. */
const AILMENTS = {
  housekeeping: "Its housekeeping has stalled, so tasks that volunteers abandoned are not handed out again.",
  referee: "The part that checks results itself has stopped, so disagreements stay undecided.",
  disk: "It is low on disk space and has stopped handing out work.",
};

function notices() {
  const notice = (title, text) =>
    h("p", { key: title, class: "notice" },
      drawing(h("path", { class: "warning", d: "M8 1 15.5 14.5H.5zM7.2 6v4.5h1.6V6zm0 5.5v1.6h1.6v-1.6z" })),
      h("strong", null, title), " ", text);
  if (trouble) {
    const problem = trouble instanceof BadAnswer ? "answers with errors" : "cannot be reached";
    const old = answeredAt ? `What you see is from ${answeredAt.toLocaleTimeString()}. ` : "";
    return notice(`This hub ${problem} at the moment.`, `${old}This page keeps trying.`);
  }
  const found = [];
  if (hub.health && !hub.health.ok) {
    const failing = Object.entries(hub.health.checks ?? {}).filter(([name, passes]) => !passes && name !== "operator");
    const reasons = failing.map(([name]) => AILMENTS[name] ?? `Its check "${name}" fails.`);
    if (reasons.length) found.push(notice("This hub needs attention from its operator.", reasons.join(" ")));
  }
  if (hub.stats?.needs_operator) {
    found.push(notice("This hub has stopped settling disagreements until its operator has looked at them.",
      "It had to overrule unusually many volunteers within a day. A fault that makes some computers calculate " +
      "differently is then more likely than so many wrong volunteers. Everything that is not in dispute continues."));
  }
  return found;
}

function numbers({ results: accepted, tasks, volunteers, megafuel, log_size: logSize, retracted }) {
  const figure = (label, value, note, alarming = false) =>
    h("div", { class: alarming ? "alarming" : null },
      h("dt", null, label), h("dd", { class: "value" }, value), h("dd", { class: "remark" }, note));
  return [
    figure("Accepted results", count(accepted), `for ${plural(tasks.accepted, "different task")}`),
    figure("Volunteers active now", count(volunteers.active), `of ${count(volunteers.total)} so far`),
    figure("Verified compute", instructions(megafuel * 1e6), "instructions executed"),
    figure("Log entries", count(logSize), "public and append-only"),
    figure("Retractions", count(retracted),
      retracted ? "results that turned out wrong" : "no accepted result found wrong", retracted > 0),
  ];
}

function runRow(run) {
  const when = run.finished_at === null ? ["started ", ago(run.created_at)] : ["ended ", ago(run.finished_at)];
  return h("li", { key: run.id },
    h("h3", null, h("a", { href: `#/runs/${run.id}` }, quoted(run.title))),
    h("p", { class: "muted" }, runState(run.state), " · ", code(run.id), " · ", when),
    h("p", { class: "progress" }, bar([["done", run.done], ["rest", run.tasks - run.done]]),
      h("span", null, `${count(run.done)} of ${plural(run.tasks, "task")}`)));
}

const expanded = new Set(); // names of the lists that somebody wants to see in full

/** The first few of many items, and a button for the rest. */
function atFirst(few, name, items) {
  if (items.length <= few) return [items, null];
  const full = expanded.has(name);
  const toggle = () => {
    if (full) expanded.delete(name);
    else expanded.add(name);
    render();
  };
  const button = h("button", { type: "button", onclick: toggle }, full ? "Show fewer" : "Show more");
  return [full ? items : items.slice(0, few), button];
}

/** The hub does not return endless lists. Whoever reads a shortened one should know. */
const shortened = (listed, total, which) =>
  total > listed && h("p", { class: "muted small" }, `The ${which} ${count(listed)} of ${count(total)}.`);

const table = (titles, rows) =>
  h("table", null,
    h("thead", null, h("tr", null, titles.map((title) => h("th", { scope: "col" }, title)))),
    h("tbody", null, rows));

const PLATFORMS = {
  "linux-x86_64": "Linux x86-64",
  "linux-arm64": "Linux ARM",
  "macos-arm64": "macOS ARM",
  "macos-x86_64": "macOS x86-64",
  "windows-x86_64": "Windows x86-64",
};

function people(workers, total) {
  if (workers.length === 0) return h("p", null, "Nobody yet. Yours could be the first computer.");
  const [some, button] = atFirst(10, "people", workers);
  const activity = ({ status, active }) =>
    status === "active" ? active && [" · ", h("span", { class: "active" }, "active")] : ` · ${status}`;
  const row = (worker, index) =>
    h("tr", { key: worker.id },
      h("td", null, index + 1),
      h("td", null, h("span", { class: "name" }, quoted(worker.name)),
        h("span", { class: "muted small" },
          h("span", { class: "id", title: worker.id }, code(shortId(worker.id)), " · "),
          PLATFORMS[worker.platform] ?? "Other system", activity(worker))),
      h("td", null, count(worker.accepted)),
      h("td", null, instructions(worker.megafuel * 1e6)));
  return [
    table(["#", "Volunteer", "Results", "Instructions"], some.map(row)),
    button,
    shortened(workers.length, total, "first"),
  ];
}

function entryText(entry) {
  if (entry.kind === "run") {
    return ["Computation ", h("a", { href: `#/runs/${entry.run}` }, code(entry.run)), " submitted"];
  }
  if (entry.kind === "audit") return ["Recomputed: ", entryLink(entry.refers_to), " stands"];
  if (entry.kind === "retract") return [h("strong", null, "Retracted: "), entryLink(entry.refers_to), " was wrong"];
  const why = {
    quorum: `${plural(entry.votes, "volunteer")} agree`,
    certificate: "the checker program passed it",
    audit: "the hub computed it itself",
  }[entry.method];
  return [
    `${entry.status === "ok" ? "Accepted" : "Failure confirmed"}: ${why}`,
    entry.dissent > 0 && `, ${plural(entry.dissent, "different answer")} rejected`,
    entry.retracted && [". ", h("strong", null, "Retracted since")],
  ];
}

function entryList(entries) {
  if (entries.length === 0) return h("p", null, "Empty so far.");
  const [some, button] = atFirst(12, "entries", entries);
  const row = (entry) => {
    const alarming = entry.kind === "retract" || entry.retracted;
    return h("li", { key: entry.index, class: alarming ? "alarming" : null },
      entryLink(entry.index), h("span", null, alarming && sign("f"), entryText(entry)),
      h("span", { class: "muted" }, ago(entry.at)));
  };
  return [h("ol", { class: "entries" }, some.map(row)), button];
}

function retractions(retracted) {
  const latest = retracted.slice(-20).reverse();
  const earlier = retracted.length - latest.length;
  if (latest.length === 0) return null;
  return h("p", null, sign("f"), h("strong", null, `${plural(retracted.length, "result")} retracted so far: `),
    listing(latest.map(entryLink)), earlier > 0 && ` and ${count(earlier)} earlier ones`);
}

function renderOverview() {
  const { info, stats, runs, overview } = hub;
  if (info) {
    patch($("hub-name"), quoted(info.name));
    patch($("hub-facts"), `Works with csci ${info.version}. `,
      info.registration === "approved" && "The operator approves new volunteers before they get work. ",
      "This hub's identity is ", code(info.hub), ".");
  }
  if (stats) patch($("numbers"), numbers(stats));
  if (runs) {
    const none = h("p", null, "None yet. They appear here as soon as a scientist submits one.");
    const total = Object.values(stats.runs).reduce((sum, number) => sum + number, 0);
    patch($("runs"), runs.runs.length ? h("ul", null, runs.runs.map(runRow)) : none,
      shortened(runs.runs.length, total, "latest"));
  }
  if (overview) {
    patch($("people"), people(overview.workers, stats.volunteers.total));
    patch($("retractions"), retractions(overview.retracted));
    patch($("entries"), entryList(overview.entries));
    const selection = getSelection();
    const isBeingCopied = !selection.isCollapsed && $("checkpoint").contains(selection.anchorNode);
    if (!isBeingCopied) patch($("checkpoint"), overview.checkpoint);
  }
}

// --- the picture of a computation ------------------------------------------------------------------------------------

const SMALL_GRAPH = 150; // tasks that can be drawn one by one, with lines between them
const MANY_LINES = 600;
const MANY_STAGES = 24;
const PICTURE_HEIGHT = 29; // times the size of the text: what a large graph is made to fit into, if it can
const SQUARES = [18, 16, 14, 12, 10, 9, 8, 7, 6, 5, 4, 3];

/** Tasks by stage. A task belongs to the stage after the latest one that it needs something from. */
function stagesOf(nodes) {
  const stage = [];
  const stages = [];
  for (const { seq, parents } of nodes) {
    stage[seq] = parents.reduce((latest, parent) => Math.max(latest, stage[parent] + 1), 0);
    (stages[stage[seq]] ??= []).push(seq);
  }
  return stages;
}

let layout = null;

/** Decide where everything goes, in pixels, unless that is still as it was.
 *
 * A small graph is a diagram: a row for every stage, and lines from task to task. In a large one the tasks of a stage
 * are packed into a grid of squares. If there are very many stages, as in a long simulation, every stage is a column.
 */
function arrange(run) {
  const rem = parseFloat(getComputedStyle(document.documentElement).fontSize);
  const full = $("picture").clientWidth;
  if (layout?.stages === run.stages && layout.full === full && layout.rem === rem) return;
  const wide = full >= 34 * rem;
  const names = wide ? 9.5 * rem : 0; // room for the names of the stages, to the left
  const width = Math.max(Math.floor(full - names), 4 * rem); // a window can have no size at all for a moment
  const dependencies = run.nodes.reduce((sum, node) => sum + node.parents.length, 0);
  const deep = run.stages.length > MANY_STAGES;
  const diagram = !deep && run.nodes.length <= SMALL_GRAPH && dependencies <= MANY_LINES;
  const place = (size) => {
    if (deep) {
      const title = `Stages 1 to ${count(run.stages.length)}`;
      return [{ title, tasks: run.stages.flat(), ...columns(run.stages, width, size) }];
    }
    return run.stages.map((tasks, index) =>
      ({ title: `Stage ${index + 1}`, tasks, ...(diagram ? spread : pack)(tasks.length, width, size) }));
  };
  const fits = (size) => place(size).reduce((sum, band) => sum + band.height, 0) <= PICTURE_HEIGHT * rem;
  const size = diagram ? rem : SQUARES.find(fits) ?? SQUARES.at(-1);
  layout = { stages: run.stages, full, rem, wide, deep, diagram, size, bands: place(size) };
}

const STEPS = { ArrowLeft: [-1, 0], ArrowRight: [1, 0], ArrowUp: [0, -1], ArrowDown: [0, 1] };

/* Three ways to place the tasks of a band, which are numbered from 0 here. `at` says where a task is, `find` which one
 * is at a place, and `move` which one an arrow key leads to as long as it stays within the band. */

/** Evenly spread over as few rows as possible.
 *
 * Tasks run down the columns. Those that are used together usually follow each other, so this puts them right above the
 * task that uses them, and the lines between them do not cross.
 */
function spread(total, width, size) {
  const rows = Math.ceil(total / Math.floor(width / (1.5 * size)));
  const room = width / Math.ceil(total / rows);
  const named = room >= 4.75 * size; // with less room, too little of a name would be left
  const rowHeight = (named ? 2.75 : 1.5) * size;
  return {
    height: rows * rowHeight,
    room,
    named,
    rowHeight,
    at: (index) => ({ x: (Math.floor(index / rows) + 0.5) * room, y: (index % rows) * rowHeight }),
    move: (index, [across, down]) => {
      const row = (index % rows) + down;
      return row < 0 || row >= rows ? undefined : index + across * rows + down;
    },
  };
}

/** Squares in reading order. */
function pack(total, width, size) {
  const perRow = Math.floor(width / size);
  return {
    width: perRow * size,
    height: Math.ceil(total / perRow) * size,
    at: (index) => ({ x: (index % perRow) * size, y: Math.floor(index / perRow) * size }),
    find: (x, y) => Math.floor(y / size) * perRow + Math.min(Math.floor(x / size), perRow - 1),
    move: (index, [across, down]) => index + across + down * perRow,
  };
}

/** A column for every stage. Where the picture ends, the next columns continue below, like lines of text. */
function columns(stages, width, size) {
  const perLine = Math.floor(width / size);
  const lineHeight = (stages.reduce((most, tasks) => Math.max(most, tasks.length), 0) + 1) * size;
  const starts = [];
  const stageAt = [];
  stages.forEach((tasks, stage) => {
    starts.push(stageAt.length);
    tasks.forEach(() => stageAt.push(stage));
  });
  const rowOf = (index) => index - starts[stageAt[index]];
  const indexOf = (stage, row) => (row >= 0 && row < (stages[stage]?.length ?? 0) ? starts[stage] + row : undefined);
  return {
    width: perLine * size,
    height: Math.ceil(stages.length / perLine) * lineHeight - size,
    at: (index) => {
      const stage = stageAt[index];
      return { x: (stage % perLine) * size, y: Math.floor(stage / perLine) * lineHeight + rowOf(index) * size };
    },
    find: (x, y) => {
      const column = Math.min(Math.floor(x / size), perLine - 1);
      return indexOf(Math.floor(y / lineHeight) * perLine + column, Math.floor((y % lineHeight) / size));
    },
    move: (index, [across, down]) => indexOf(stageAt[index] + across, rowOf(index) + down),
  };
}

function drawBands(run) {
  return h("ol", { class: layout.wide ? "wide" : null }, layout.bands.map((band, index) =>
    h("li", { key: index }, describeBand(run, band),
      layout.diagram ? drawLinks(run, band) : drawGrid(run, band, index))));
}

function describeBand(run, { title, tasks, named }) {
  const [first, last] = [tasks[0], tasks.at(-1)].map((seq) => code(run.nodes[seq].id));
  const states = layout.diagram ? [] : tally(tasks.map((seq) => run.progress[seq]));
  return h("div", { class: "band" }, h("h3", null, title), " ", h("span", null, plural(tasks.length, "task")), " ",
    !named && tasks.length > 1 && [h("span", null, first, " … ", last), " "],
    states.map(([letter, number]) => [h("span", null, `${count(number)} ${STATES[letter].label}`), " "]));
}

const isDimmed = (run, letter) => run.only !== null && run.only !== letter;

function drawLinks(run, band) {
  const links = band.tasks.map((seq, index) => {
    const { x, y } = band.at(index);
    const { id } = run.nodes[seq];
    const letter = run.progress[seq];
    return h("li", { key: seq, style: { left: `${x - band.room / 2}px`, top: `${y}px`, width: `${band.room}px` } },
      h("a", {
        class: isDimmed(run, letter) ? "dim" : null,
        href: `#/runs/${run.id}/${seq}`,
        "data-task": seq,
        "aria-current": seq === run.task ? "true" : null,
        "aria-label": `${id}: ${STATES[letter].label}`,
        tabindex: seq === (run.task ?? 0) ? 0 : -1, // one stop for the tab key; arrow keys lead from task to task
      }, sign(letter), band.named && h("span", { class: "name" }, id)));
  });
  return h("ul", { style: { height: `${band.height}px` } }, links);
}

function drawGrid(run, band, index) {
  const side = layout.size - (layout.size > TINY ? 2 : 1);
  const paths = {};
  band.tasks.forEach((seq, position) => {
    const { x, y } = band.at(position);
    const letter = run.progress[seq];
    paths[letter] = (paths[letter] ?? "") + mark(letter, x, y, side);
  });
  const draw = (letter) => {
    const names = [STATES[letter].name, isDimmed(run, letter) && "dim", side < TINY && "tiny"];
    return h("path", { key: letter, class: names.filter(Boolean).join(" "), d: paths[letter] });
  };
  const chosen = band.tasks.indexOf(run.task);
  const { x, y } = band.at(Math.max(chosen, 0));
  const selected = chosen >= 0 && `${run.nodes[run.task].id}: ${STATES[run.progress[run.task]].label}`;
  return h("svg", {
    class: "grid",
    width: band.width,
    height: band.height,
    "data-band": index,
    // To a screen reader, thousands of squares are a position to move along. The list has every task as a row.
    tabindex: 0,
    role: "slider",
    "aria-label": `${band.title}, ${plural(band.tasks.length, "task")}`,
    "aria-valuemin": 1,
    "aria-valuemax": band.tasks.length,
    "aria-valuenow": Math.max(chosen, 0) + 1,
    "aria-valuetext": selected || "none selected",
  },
    Object.keys(paths).map(draw),
    chosen >= 0 && h("rect", { key: "ring", class: "ring", x: x - 2, y: y - 2, width: side + 4, height: side + 4 }));
}

/** Lines from tasks to those that need them. This has to wait until the browser has decided where the stages are.
 *
 * They run from the edge of one stage to the edge of another. Those of the selected task go all the way to the task.
 */
function drawLines(run) {
  if (!layout.diagram) return null;
  const origin = $("picture").getBoundingClientRect();
  const spots = [];
  $("bands").querySelectorAll("ul").forEach((row, index) => {
    const band = layout.bands[index];
    const area = row.getBoundingClientRect();
    band.tasks.forEach((seq, position) => {
      const { x, y } = band.at(position);
      const top = area.top - origin.top;
      const end = top + y + (band.named ? band.rowHeight - 4 : layout.size + 3);
      spots[seq] = { x: area.left - origin.left + x, top: top - 3, bottom: top + band.height, start: top + y - 3, end };
    });
  });
  const curve = (from, to) => {
    const middle = (from.bottom + to.top) / 2;
    return `M${from.x} ${from.bottom}C${from.x} ${middle} ${to.x} ${middle} ${to.x} ${to.top}`;
  };
  let [far, near] = ["", ""];
  for (const { seq, parents } of run.nodes) {
    for (const parent of parents) {
      const [from, to] = [spots[parent], spots[seq]];
      if (seq !== run.task && parent !== run.task) far += curve(from, to);
      else near += `M${from.x} ${from.end}V${from.bottom}${curve(from, to)}V${to.start}`;
    }
  }
  return [h("path", { d: far }), h("path", { class: "near", d: near })];
}

// --- one computation -------------------------------------------------------------------------------------------------

function runHead(run) {
  const { title, state, detail, description, tasks, created_at: created, finished_at: finished } = run.about;
  const begun = tally(run.progress).filter(([letter]) => letter !== "w");
  const waiting = begun.reduce((left, [, size]) => left - size, tasks);
  return [
    h("h1", { tabindex: -1 }, quoted(title)),
    h("p", { class: "muted" }, runState(state), " · ", code(run.id), " · started ", ago(created),
      finished !== null && [" · ended ", ago(finished)],
      finished - created >= 1 && `, after ${duration(finished - created)}`),
    state === "retracted"
      ? h("p", { class: "notice alarming" }, sign("f"),
        h("strong", null, "Do not rely on these results."), ` ${capital(detail)}.`)
      : detail && h("p", null, `${capital(detail)}.`),
    h("p", { class: "progress" },
      bar([...begun.map(([letter, size]) => [STATES[letter].name, size]), ["rest", waiting]]),
      h("span", null, `${count(run.about.states.done ?? 0)} of ${count(tasks)} done`)),
    description && h("p", { class: "description" }, quoted(description)),
  ];
}

function legend(run) {
  const found = Object.fromEntries(tally(run.progress));
  // Cancelled tasks are rare. They stay out of the way until there are some.
  return Object.keys(STATES).filter((letter) => letter !== "x" || found.x).map((letter) => {
    const isOnly = run.only === letter;
    const toggle = () => {
      Object.assign(run, { only: isOnly ? null : letter, rows: 100 });
      render();
    };
    return h("button", {
      key: letter, type: "button", "aria-pressed": String(isOnly), disabled: !found[letter] && !isOnly, onclick: toggle,
    }, sign(letter), h("span", null, STATES[letter].label), h("span", { class: "number" }, count(found[letter] ?? 0)));
  });
}

/** What is going on with a task, in a sentence. */
function situation(run, { seq, active, parents, detail }) {
  const missing = parents.filter((parent) => run.progress[parent] !== "d").length;
  switch (run.progress[seq]) {
    case "d":
      return "Its result has been accepted.";
    case "c":
      return "The hub checks it on its own computer before it decides.";
    case "p":
      return active
        ? `${plural(active, "volunteer is", "volunteers are")} computing it now.`
        : "It waits for another volunteer to compute it too.";
    case "f":
      return `${capital(detail ?? "the reason is unknown")}.`;
    case "s":
      return `It will not run, because it ${detail}.`;
    case "x":
      return "The computation was cancelled before this was done.";
    default:
      if (missing === 0) return "It is ready for a volunteer.";
      return `It can start once ${missing === 1 ? "another task is" : `${count(missing)} other tasks are`} done.`;
  }
}

const taskLink = (run, seq) => h("a", { href: `#/runs/${run.id}/${seq}`, "data-task": seq }, code(run.nodes[seq].id));

function someTasks(run, seqs) {
  const few = seqs.slice(0, 6);
  const rest = seqs.length - few.length;
  return [listing(few.map((seq) => taskLink(run, seq))), rest > 0 && ` and ${count(rest)} more`];
}

/** The files of a result, without the empty ones: most programs write nothing to their standard error. */
const filled = (outputs) =>
  Object.entries(outputs).map(([name, file]) => ({ name, ...file })).filter((file) => file.size !== 0);

const fileSize = ({ size }) => size !== null && h("span", { class: "muted" }, ` ${bytes(size)}`);

function taskPanel(run) {
  const node = run.nodes[run.task];
  if (!node) return h("p", { class: "muted" }, "Select a task to see how it was decided and what came out.");
  const letter = run.progress[node.seq];
  const children = run.children[node.seq];
  return [
    h("div", { class: "title" }, h("h3", null, code(node.id)),
      h("button", { type: "button", "aria-label": "Close", onclick: deselect }, "×")),
    h("p", null, sign(letter), `${capital(STATES[letter].label)}. `, situation(run, node)),
    h("dl", { class: "facts" },
      fact("Verification", node.verification === "certificate"
        ? "Certificate: a checker program decides"
        : `Quorum: ${plural(node.quorum, "volunteer")} must agree`),
      fact("Votes in", count(node.votes),
        node.votes > 0 && node.receipt === null && ", secret until the task is decided"),
      node.parents.length > 0 && fact("Needs", someTasks(run, node.parents)),
      children.length > 0 && fact("Needed by", someTasks(run, children)),
      node.receipt !== null && receiptFacts(run, node)), // last, because some of these arrive a moment later
  ];
}

function receiptFacts(run, node) {
  const [files, button] = atFirst(10, "outputs", filled(node.outputs));
  const row = (file) => h("li", { key: file.name }, fileLink(file.name, file.digest), fileSize(file));
  const facts = [
    fact("Receipt", "Log entry ", entryLink(node.receipt)),
    fact("Audited", node.audited ? "Yes, the hub's own run gave this result" : "No, the hub has not repeated it"),
    fact("Outputs", files.length ? [h("ul", null, files.map(row)), button] : "None"),
  ];
  const entry = run.receipts.get(node.receipt);
  if (!entry) return facts;
  const names = new Map(run.contributors.map((person) => [person.id, person.name]));
  const signers = entry.votes.map(({ attestation: { worker } }) =>
    h("span", { title: worker }, quoted(names.get(worker) ?? shortId(worker))));
  const kernel = Object.keys(run.about.kernels).find((name) => run.about.kernels[name].digest === entry.unit.kernel);
  return [
    ...facts,
    fact("Signed by", signers.length ? listing(signers) : "Nobody, the hub computed it alone",
      entry.dissent.length > 0 && `. ${capital(plural(entry.dissent.length, "different answer"))} rejected`),
    fact("Program", code([kernel, ...entry.unit.args].join(" ").slice(0, 300))),
    // Under a certificate the amount of work is not part of what was checked, so nobody knows it.
    entry.outcome.fuel > 0 && fact("Work", `${instructions(entry.outcome.fuel)} instructions`),
  ];
}

/** The tasks that the list shows: all, or those in the chosen state. */
const listed = (run) =>
  run.nodes.map((node) => node.seq).filter((seq) => run.only === null || run.progress[seq] === run.only);

function taskList(run) {
  const tasks = listed(run);
  const row = (seq) => {
    const { verification, quorum, votes, receipt } = run.nodes[seq];
    return h("tr", { key: seq },
      h("td", null, taskLink(run, seq)),
      h("td", null, stateOf(run.progress[seq])),
      h("td", null, verification === "certificate" ? "certificate" : `quorum of ${quorum}`),
      h("td", null, count(votes)),
      h("td", null, receipt === null ? "–" : entryLink(receipt)));
  };
  const more = () => {
    run.rows += 100;
    render();
  };
  return [
    h("div", { class: "scroll" },
      table(["Task", "State", "Verification", "Votes in", "Receipt"], tasks.slice(0, run.rows).map(row))),
    tasks.length > run.rows &&
      h("button", { type: "button", onclick: more }, `Show 100 more of ${count(tasks.length)}`),
  ];
}

/** What comes out at the end: the files of the tasks that no other task needs. */
const finalFiles = (run) =>
  run.about.results.flatMap(({ node, outputs }) => filled(outputs).map((file) => ({ node, ...file })));

function results(run) {
  const files = finalFiles(run);
  if (files.length === 0) {
    const later = run.about.state === "running" ? " yet. They appear once a task is done that no other task needs" : "";
    return h("p", null, `None${later}.`);
  }
  const [some, button] = atFirst(20, "results", files);
  const row = (file) => {
    const text = run.previews.get(file.digest);
    return h("li", { key: `${file.node} ${file.name}` },
      h("p", null, code(file.node), ": ", fileLink(file.name, file.digest), fileSize(file)),
      text && h("pre", { tabindex: 0, "aria-label": `Content of ${file.name}` }, text));
  };
  // The hub lists as many final tasks as it returns tasks at a time.
  const isShortened = run.nodes.length > run.pageSize && run.about.results.length === run.pageSize;
  return [
    h("ul", { class: "files" }, some.map(row)),
    button,
    isShortened && h("p", null,
      `Only the first ${count(run.pageSize)} final tasks are listed here. To fetch all files: `,
      h("code", null, command(`csci results ${run.id} -o ${run.id} --hub ${"https://hub.example.org"}`))),
  ];
}

const EVIDENCE = [
  {
    name: "audited",
    title: "Recomputed by the hub",
    text: "It ran the task itself and got exactly this result, bit for bit.",
  },
  {
    name: "certified",
    title: "Passed a checker program, not recomputed",
    text: "Shows that the result is valid, not how hard anybody looked for it.",
    mode: "certificate",
  },
  {
    name: "voted",
    title: "Volunteers agree, not recomputed",
    text: "They signed identical results, bit for bit. Nobody has checked beyond that.",
    mode: "quorum",
  },
];

function evidence(run) {
  const { evidence: found, state, states } = run.about;
  const total = found.audited + found.certified + found.voted;
  if (total === 0) return h("p", null, "Nothing has been accepted yet.");
  const possible = EVIDENCE.filter(({ mode }) => !mode || run.nodes.some((node) => node.verification === mode));
  return [
    h("ul", { class: "evidence" }, possible.map(({ name, title, text }) =>
      h("li", { key: name }, h("strong", null, title),
        h("span", { class: "number" }, `${count(found[name])} of ${count(total)}`),
        bar([["done", found[name]], ["rest", total - found[name]]]),
        h("span", { class: "muted" }, text)))),
    found.pending > 0 && h("p", null, `${count(found.pending)} of these will still be recomputed by the hub.`),
    found.doubted > 0 && h("p", null, sign("f"), h("strong", null, `${count(found.doubted)} in doubt. `),
      "Somebody who vouched for them was later caught returning wrong results. The hub recomputes these first."),
    total < (states.done ?? 0) &&
      h("p", { class: "muted" }, "Identical tasks share one result, so there are fewer results than finished tasks."),
    state === "retracted" && h("p", null,
      "These are the corrected results. What had already been computed from the wrong ones was not computed again."),
    state === "succeeded" && invitation(run),
  ];
}

/** Everything on this page is the hub talking about itself. This is the way out of that. */
const invitation = (run) => [
  h("p", null, "All this is what the hub says. To find out for yourself, without trusting it or the volunteers:"),
  h("div", { class: "command" },
    h("code", { id: "verify" }, command(`csci export ${run.id} --hub ${"https://hub.example.org"}`), "\n",
      command(`csci verify ${run.id}.zip --replay all`)),
    h("button", { type: "button", "data-copy": "verify" }, "Copy")),
];

function contributors(everybody) {
  if (everybody.length === 0) return h("p", null, "Nobody's results have been accepted yet.");
  const [some, button] = atFirst(40, "contributors", everybody);
  return [
    h("p", { class: "muted" }, `${plural(everybody.length, "volunteer")}, with the number of accepted results.`),
    h("ul", { class: "contributors" }, some.map((person) =>
      h("li", { key: person.id, title: person.id }, quoted(person.name), " ",
        h("span", { class: "muted" }, count(person.results))))),
    button,
  ];
}

function background(run) {
  const { contact, license, url, kernels, manifest, submitter, log_index: index, created_at: created } = run.about;
  const known = run.about.known_before;
  const [programs, button] = atFirst(10, "programs", Object.entries(kernels));
  const row = ([name, { digest, source }]) =>
    h("li", { key: name }, fileLink(name, digest, `${name}.wasm`), " ",
      source ? webLink(source, "source code") : h("span", { class: "muted" }, "no link to its source code"));
  return h("dl", { class: "facts" },
    contact && fact("Contact", quoted(contact)),
    license && fact("Licence", quoted(license)),
    url && fact("Website", webLink(url, url)),
    fact("Programs", h("ul", null, programs.map(row)), button),
    fact("Submitted", ago(created), " by ", code(shortId(submitter), { title: submitter }),
      ", and written to the log as ", entryLink(index), known
        ? `. ${plural(known, "result")} ${known === 1 ? "was" : "were"} there already, from an earlier computation`
        : " before any result existed"),
    fact("Definition", fileLink("manifest.json", manifest, `${run.id}.json`), ", with all tasks and their parameters"));
}

function renderRun(run) {
  $("run-body").hidden = run.missing || run.about === null;
  if (run.missing) {
    return patch($("run-head"), h("h1", { tabindex: -1 }, "No such computation"),
      h("p", null, "This hub has no computation called ", code(run.id), "."));
  }
  if (run.about === null) {
    return patch($("run-head"), h("h1", { tabindex: -1 }, code(run.id)), h("p", null, "One moment …"));
  }
  patch($("run-head"), runHead(run));
  patch($("legend"), legend(run));
  patch($("results"), results(run));
  patch($("evidence"), evidence(run));
  patch($("contributors"), contributors(run.contributors));
  patch($("background"), background(run));
  renderTasks(run);
}

function renderTasks(run) {
  const isKnown = run.stages !== null;
  if (isKnown) arrange(run);
  if (isKnown && !run.nodes[run.task]) run.task = null; // an address can name a task that does not exist
  const reading = `Reading the graph: ${count(run.nodes.length)} of ${plural(run.about.tasks, "task")}`;
  patch($("bands"), isKnown ? drawBands(run) : h("p", { class: "muted" }, reading));
  patch($("lines"), isKnown && drawLines(run));
  patch($("hint"), isKnown && hint());
  patch($("task"), isKnown && taskPanel(run));
  $("task").classList.toggle("chosen", isKnown && run.task !== null);
  patch($("list-title"), "Tasks as a list", run.only !== null && `: only those ${STATES[run.only].label}`);
  patch($("list-rows"), isKnown && $("list").open && taskList(run));
}

const hint = () => [
  `Each square is a task${layout.deep ? ", and each column a stage" : ""}. `,
  `A task can start when all it needs, from the ${layout.deep ? "columns before" : "stages above"}, is done.`,
  !layout.diagram && " Select one to see what that is.",
];

// --- pointing, selecting and moving between tasks --------------------------------------------------------------------

/** The task under the pointer. In a grid that takes arithmetic, because the squares are not elements. */
function taskAt(event) {
  const link = event.target.closest("[data-task]");
  if (link) return Number(link.dataset.task);
  const area = event.target.closest("[data-band]");
  if (!area) return null;
  const { left, top } = area.getBoundingClientRect();
  const { tasks, find } = layout.bands[area.dataset.band];
  return tasks[find(Math.max(0, event.clientX - left), Math.max(0, event.clientY - top))] ?? null;
}

const bandOf = (seq) => layout.bands.findIndex(({ tasks }) => tasks.includes(seq));

/** The element of the picture that has the focus while a task is selected with the keyboard. */
const placeOf = (seq) =>
  $("bands").querySelector(layout.diagram ? `[data-task="${seq}"]` : `[data-band="${bandOf(seq)}"]`);

function showTip(event) {
  const seq = shown?.stages && event.pointerType !== "touch" ? taskAt(event) : null;
  $("tip").hidden = seq === null;
  if (seq === null) return;
  patch($("tip"), code(shown.nodes[seq].id), stateOf(shown.progress[seq]));
  const { offsetWidth: width, offsetHeight: height } = $("tip");
  const left = Math.min(event.clientX + 12, innerWidth - width - 8);
  const top = event.clientY + 16 + height > innerHeight ? event.clientY - height - 8 : event.clientY + 16;
  Object.assign($("tip").style, { left: `${left}px`, top: `${top}px` });
}

let closerLook = 0;

function select(seq) {
  const run = shown;
  run.task = seq;
  render();
  // Somebody may be running through the tasks with an arrow key. Wait until they stop.
  clearTimeout(closerLook);
  closerLook = setTimeout(async () => {
    if (run !== shown) return;
    history.replaceState(null, "", seq === null ? `#/runs/${run.id}` : `#/runs/${run.id}/${seq}`);
    try {
      await lookCloser(run);
      render();
    } catch {
      // If the hub is gone, the next round of questions notices and says so.
    }
  }, 150);
}

function deselect() {
  const place = placeOf(shown.task);
  select(null);
  place.focus({ preventScroll: true });
}

/** Where a key leads from a task. Beyond the top and the bottom of a band is the next band. */
function neighbour(seq, key) {
  const at = bandOf(seq);
  const { tasks, move } = layout.bands[at];
  if (key === "Home") return tasks[0];
  if (key === "End") return tasks.at(-1);
  const position = tasks.indexOf(seq);
  const next = tasks[move(position, STEPS[key])];
  const [, down] = STEPS[key];
  if (next !== undefined || down === 0) return next;
  const beyond = layout.bands[at + down]?.tasks;
  return beyond?.[Math.floor(((position + 0.5) / tasks.length) * beyond.length)];
}

function pressed(event) {
  if (!shown?.stages || event.altKey || event.ctrlKey || event.metaKey) return;
  if (event.key === "Escape" && shown.task !== null) return deselect();
  const place = event.target.closest("#bands [data-task], #bands [data-band]");
  if (!place || !(event.key in STEPS || event.key === "Home" || event.key === "End")) return;
  event.preventDefault();
  const from = layout.diagram ? Number(place.dataset.task) : shown.task;
  // In a grid without a selected task, any of these keys selects the first one.
  const isHere = layout.diagram || bandOf(from) === Number(place.dataset.band);
  const next = isHere ? neighbour(from, event.key) : layout.bands[place.dataset.band].tasks[0];
  if (next === undefined) return;
  select(next);
  placeOf(next).focus();
}

/** A link to a task leads to no new page, so following it should not become a step in the browser's history. */
function followed(event) {
  if (!shown?.stages || event.metaKey || event.ctrlKey || event.shiftKey) return;
  const seq = taskAt(event);
  if (seq === null) return;
  event.preventDefault();
  select(seq);
}

async function copy(event) {
  const button = event.target.closest("[data-copy]");
  if (!button) return;
  const source = $(button.dataset.copy);
  try {
    await navigator.clipboard.writeText(source.textContent);
    button.textContent = "Copied";
  } catch {
    getSelection().selectAllChildren(source); // browsers open the clipboard only to encrypted pages
    button.textContent = "Press Ctrl+C";
  }
  setTimeout(() => { button.textContent = "Copy"; }, 2500);
}

// --- views, and keeping up to date -----------------------------------------------------------------------------------

function render() {
  patch($("notices"), notices());
  $("home").hidden = shown !== null;
  $("run").hidden = shown === null;
  if (shown) renderRun(shown);
  else renderOverview();
  const name = hub.info?.name ?? "Citizen Scientific";
  document.title = shown ? `${shown.about?.title ?? shown.id} · ${name}` : name;
  if (hub.info) {
    patch($("version"), `csci ${hub.info.version}, runtime ${hub.info.runtime}. Free software under the MIT licence.`);
  }
}

let latest = null; // the computation that was on display last, to come back to
let overviewScroll = 0;

/** Show what the address says: #/runs/<id>, #/runs/<id>/<number of a task>, or a section of the overview. */
function route() {
  const before = shown;
  const [, id, seq] = /^#\/runs\/([A-Za-z0-9][A-Za-z0-9._-]{0,127})(?:\/([0-9]{1,6}))?$/.exec(location.hash) ?? [];
  shown = null;
  if (id !== undefined) {
    shown = latest?.id === id ? latest : openRun(id);
    shown.task = seq === undefined ? null : Number(seq);
    latest = shown;
  }
  $("tip").hidden = true;
  if (before === null) overviewScroll = scrollY;
  render();
  if (before === shown) return;
  if (shown) {
    scrollTo(0, 0);
    $("run-head").firstChild.focus({ preventScroll: true }); // the link that was followed is gone
    return;
  }
  const section = $(location.hash.slice(1));
  if (section) return section.scrollIntoView();
  scrollTo(0, overviewScroll);
  $("runs").querySelector(`[href="#/runs/${before.id}"]`)?.focus({ preventScroll: true });
}

/** Tell people who cannot see the page. Used sparingly: numbers that change all the time are not news. */
function announce(news) {
  $("announcement").textContent = news;
}

const POLL_MS = 3000;
const LONGEST_PAUSE_MS = 15000;

let timer = 0;
let isAsking = false;
let askAgain = false;

/** Ask, draw, wait. Never two rounds at once, and nothing at all while nobody is looking. */
async function poll() {
  clearTimeout(timer);
  if (isAsking) {
    askAgain = true;
    return;
  }
  if (document.hidden) return;
  isAsking = true;
  const run = shown;
  const wasRunning = run?.about?.state === "running";
  const started = performance.now();
  let pause = LONGEST_PAUSE_MS / 3;
  try {
    await refresh();
    if (trouble) announce("The hub answers again.");
    if (wasRunning && run.about.state !== "running") announce(`This computation: ${run.about.state}.`);
    trouble = null;
    answeredAt = new Date();
    // A hub under load answers slowly. The least a spectator can do then is to ask less often.
    pause = Math.min(Math.max(POLL_MS, 5 * (performance.now() - started)), LONGEST_PAUSE_MS);
  } catch (error) {
    trouble = error;
  }
  isAsking = false;
  timer = setTimeout(poll, askAgain ? 0 : pause);
  askAgain = false;
  render(); // last, so that not even a mistake in drawing stops the questions
}

patch($("join"), command(`csci work ${"https://hub.example.org"}`));
$("skip").addEventListener("click", (event) => {
  event.preventDefault(); // the address belongs to the view
  $("content").focus();
});
$("picture").addEventListener("pointermove", showTip);
$("picture").addEventListener("pointerleave", () => { $("tip").hidden = true; });
$("run-body").addEventListener("click", followed);
$("run-body").addEventListener("keydown", pressed);
$("list").addEventListener("toggle", render);
document.addEventListener("click", copy);
document.addEventListener("visibilitychange", poll);
addEventListener("hashchange", () => {
  route();
  poll();
});
new ResizeObserver(() => {
  if (shown?.stages && $("picture").clientWidth !== layout?.full) render();
}).observe($("picture"));
route();
poll();
