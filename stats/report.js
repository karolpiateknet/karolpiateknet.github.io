// Prints how posts are read. Usage: npm run stats [slug]
import { execFileSync } from 'node:child_process';
import { readdirSync, readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const postsDir = new URL('../src/content/posts/', import.meta.url);
const wordsPerMinute = 238; // average silent reading speed for adults
const fewViews = 30; // below this, a percentage says more than the data does
const wrangler = 'wrangler@4.177.0'; // exact, so a new release never runs here unasked

// "🏛️ What “one way” covers" and `# 🏛️ What "one way" covers` are the same heading.
const plain = (heading) => heading.toLowerCase().replace(/[^\p{L}\p{N}]+/gu, ' ').trim();

export function readPost(markdown) {
  const [, front, body] = markdown.match(/^---\n([\s\S]*?)\n---\n([\s\S]*)$/);
  const prose = body.replace(/^```[\s\S]*?^```/gm, '').replace(/<svg[\s\S]*?<\/svg>/g, '').replace(/<[^>]+>/g, ' ');
  const tldr = front.match(/^tldr:\n((?:  .*\n?)+)/m)?.[1] ?? '';
  const words = `${tldr} ${prose}`.split(/\s+/).filter((word) => /[\p{L}\p{N}]/u.test(word)).length;
  return {
    title: front.match(/^title:\s*["']?(.+?)["']?\s*$/m)[1],
    date: front.match(/^date:\s*(\S+)/m)[1],
    seconds: Math.round((words / wordsPerMinute) * 60),
    // Only `#` is a section, as in "On this page".
    sections: [...prose.matchAll(/^# (.+)$/gm)].map(([, heading]) => heading.replace(/^[^\p{L}\p{N}]+/u, '').trim()),
  };
}

const median = (numbers) => {
  const sorted = [...numbers].sort((a, b) => a - b);
  const middle = sorted.length >> 1;
  return sorted.length % 2 ? sorted[middle] : Math.round((sorted[middle - 1] + sorted[middle]) / 2);
};

const count = (values) => {
  const counts = new Map();
  for (const value of values) counts.set(value, (counts.get(value) ?? 0) + 1);
  return [...counts].sort((a, b) => b[1] - a[1]);
};

export function summarize(rows, post) {
  const groups = { intro: [], partway: [], skimmed: [], read: [] };
  for (const row of rows) {
    if (row.depth < 95) groups[row.section ? 'partway' : 'intro'].push(row);
    // At the end in under half of the reading time: they scrolled, they did not read.
    else groups[row.seconds * 2 < post.seconds ? 'skimmed' : 'read'].push(row);
  }
  const order = post.sections.map(plain);
  // Anyone can send any text as a section, so print only headings that the post has.
  const heading = (row) => post.sections[order.indexOf(plain(row.section))];
  const furthest = (row) => (row.depth < 95 ? order.indexOf(plain(row.section)) : order.length);
  return {
    views: rows.length,
    typical: median(rows.map((row) => row.seconds)),
    groups,
    stoppedAt: count(groups.partway.map(heading).filter(Boolean))[0]?.[0],
    reached: post.sections.map((name, i) => [name, rows.filter((row) => furthest(row) >= i).length]),
    askedAi: rows.filter((row) => row.asked_ai).length,
    linkedin: rows.filter((row) => row.linkedin).length,
    sources: count(rows.map((row) => row.source.replace(/^www\./, '') || 'unknown')),
  };
}

const time = (seconds) => `${Math.floor(seconds / 60)}:${String(seconds % 60).padStart(2, '0')}`;

export function describe(post, stats, withSections = false) {
  const share = (n) => (stats.views < fewViews ? `${n} of ${stats.views}` : `${Math.round((n / stats.views) * 100)}%`).padStart(9);
  const { intro, partway, skimmed, read } = stats.groups;
  const lines = [
    `${post.title} (${stats.views} ${stats.views === 1 ? 'view' : 'views'})`,
    `  Typical time ${time(stats.typical)}, reading all of it takes ${time(post.seconds)}`,
    `${share(intro.length)}  left in the intro`,
    `${share(partway.length)}  stopped on the way${stats.stoppedAt ? `, most often at "${stats.stoppedAt}"` : ''}`,
    `${share(skimmed.length)}  scrolled to the end, too fast to read it`,
    `${share(read.length)}  read to the end`,
    `  Clicks: ${stats.askedAi} on the AI buttons, ${stats.linkedin} on LinkedIn`,
    `  Came from: ${stats.sources.slice(0, 5).map(([name, n]) => `${name} ${n}`).join(', ')}`,
  ];
  if (withSections) {
    lines.push('  How many got to each section:');
    for (const [name, n] of stats.reached) lines.push(`${share(n)}  ${name}`);
  }
  return lines.join('\n');
}

const fail = (message) => {
  console.error(message);
  process.exit(1);
};

function loadRows() {
  const query = ['d1', 'execute', 'swiftyfriday-reads', '--remote', '--json', '--command', 'SELECT * FROM reads'];
  const options = { cwd: new URL('.', import.meta.url), encoding: 'utf8', maxBuffer: 256 * 1024 * 1024 };
  try {
    return JSON.parse(execFileSync('npx', ['--yes', wrangler, ...query], options))[0].results;
  } catch (error) {
    return fail(`${error.stdout || error.message}\nCloudflare did not return the numbers. Not signed in? Run: npx ${wrangler} login`);
  }
}

function main(only) {
  const posts = readdirSync(postsDir)
    .filter((file) => file.endsWith('.md') && (!only || file === `${only}.md`))
    .map((file) => ({ slug: file.slice(0, -3), ...readPost(readFileSync(new URL(file, postsDir), 'utf8')) }))
    .sort((a, b) => b.date.localeCompare(a.date));
  if (!posts.length) fail(`There is no post "${only}" in src/content/posts.`);

  const rows = loadRows();
  const blocks = posts
    .map((post) => [post, rows.filter((row) => row.slug === post.slug)])
    .filter(([, own]) => own.length)
    .map(([post, own]) => describe(post, summarize(own, post), Boolean(only)));
  console.log(blocks.join('\n\n') || 'No views yet.');
}

if (process.argv[1] === fileURLToPath(import.meta.url)) main(process.argv[2]);
