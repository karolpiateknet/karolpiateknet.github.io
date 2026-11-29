// Lists every social preview card as "name<TAB>file URL" for render.sh:
// the site default, the series page, and one per post (from its frontmatter).
// Run with: node --experimental-strip-types scripts/og/cards.mjs
import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';

const root = new URL('../../', import.meta.url).pathname;
const { seriesStart, seriesLevels } = await import(pathToFileURL(join(root, 'src/data/ai-series.ts')).href);

// Series posts get "AI for teams · <level>" above the title.
const kickers = new Map([[seriesStart.slug, 'AI for teams · Start here']]);
for (const level of seriesLevels) {
  for (const step of level.steps) if (step.slug) kickers.set(step.slug, `AI for teams · ${level.name}`);
}

const cards = [
  {
    name: 'default',
    kicker: 'Swifty Friday',
    title: 'Making AI agents useful in engineering teams.',
    sub: 'Guardrails, workflow and testing, from building with agents every day on a production iOS team.',
  },
  {
    name: 'ai-for-teams',
    kicker: 'AI for teams',
    title: 'AI for teams, step by step',
    sub: 'From one engineer and an agent, through guardrails and team flow, to owning AI like CI.',
  },
];

// Frontmatter values are single-line strings, quoted or not.
const field = (fm, key) => {
  const m = fm.match(new RegExp(`^${key}:\\s*(.+)$`, 'm'));
  if (!m) return undefined;
  const raw = m[1].trim();
  return /^["']/.test(raw) ? JSON.parse(raw.replace(/^'(.*)'$/, '"$1"')) : raw;
};

const postsDir = join(root, 'src/content/posts');
for (const file of readdirSync(postsDir).filter((f) => f.endsWith('.md')).sort()) {
  const fm = readFileSync(join(postsDir, file), 'utf8').match(/^---\n([\s\S]*?)\n---/)?.[1] ?? '';
  if (field(fm, 'redirectTo')) continue; // these pages only redirect to the original article
  const slug = file.replace(/\.md$/, '');
  cards.push({
    name: slug,
    kicker: kickers.get(slug) ?? 'Swifty Friday',
    title: field(fm, 'title') ?? slug,
    sub: field(fm, 'description') ?? '',
  });
}

const template = pathToFileURL(join(root, 'scripts/og/template.html')).href;
for (const { name, ...text } of cards) {
  console.log(`${name}\t${template}?${new URLSearchParams(text)}`);
}
