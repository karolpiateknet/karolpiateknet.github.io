import type { CollectionEntry } from 'astro:content';

// A post as plain Markdown for AI tools: the "Copy for your agent" button,
// /<slug>.md and llms.txt all use this. Inline SVG diagrams become one line
// with their description, and leftover HTML tags are dropped, but only
// outside fenced code blocks, so code like `Array<Int>` stays intact.
export function postMarkdown(post: CollectionEntry<'posts'>, site: URL | undefined) {
  const url = new URL(`/${post.id}`, site ?? 'https://swiftyfriday.com').toString();
  const body = (post.body ?? '')
    .split(/(^```[\s\S]*?^```)/m)
    .map((part, i) => {
      if (i % 2 === 1) return part; // fenced code: untouched
      return part
        .replace(/<svg[\s\S]*?<\/svg>/g, (svg) => {
          const label = svg.match(/aria-label="([^"]*)"/)?.[1];
          return label ? `\n*Diagram: ${label}*\n` : '';
        })
        .replace(/<(script|style)[\s\S]*?<\/\1>/g, '')
        .replace(/<\/?[a-zA-Z][^>]*>/g, '')
        .replace(/\n{3,}/g, '\n\n');
    })
    .join('')
    .trim();

  const head = [
    `# ${post.data.title}`,
    '',
    `By Karol Piątek, ${post.data.date.toISOString().slice(0, 10)}. Source: ${url}`,
  ];
  if (post.data.tldr?.length) {
    head.push('', '## TL;DR', '', ...post.data.tldr.map((item) => `- ${item}`));
  }
  return `${head.join('\n')}\n\n${body}\n`;
}
