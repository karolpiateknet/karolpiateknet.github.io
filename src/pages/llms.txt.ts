import { getCollection } from 'astro:content';
import type { APIContext } from 'astro';
import { allSteps } from '../data/ai-series';

// llms.txt (https://llmstxt.org): a short map of the site for AI tools,
// pointing at the Markdown version of every post.
export async function GET({ site }: APIContext) {
  const base = site ?? new URL('https://swiftyfriday.com');
  const posts = (await getCollection('posts', (p) => !p.data.redirectTo))
    .sort((a, b) => b.data.date.getTime() - a.data.date.getTime());
  const inSeries = new Set(allSteps.map((s) => s.slug).filter(Boolean));
  const line = (p: (typeof posts)[number]) =>
    `- [${p.data.title}](${new URL(`/${p.id}.md`, base)})${p.data.description ? `: ${p.data.description}` : ''}`;

  const text = [
    '# Swifty Friday',
    '',
    '> Karol Piątek on making AI useful in engineering teams: guardrails, workflow and an AI SDLC, with iOS as the worked example.',
    '',
    '## AI for teams series',
    '',
    ...posts.filter((p) => inSeries.has(p.id)).map(line),
    '',
    '## Other posts',
    '',
    ...posts.filter((p) => !inSeries.has(p.id)).map(line),
    '',
  ].join('\n');

  return new Response(text, { headers: { 'Content-Type': 'text/plain; charset=utf-8' } });
}
