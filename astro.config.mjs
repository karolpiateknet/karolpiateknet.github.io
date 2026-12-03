import { defineConfig } from 'astro/config';
import sitemap from '@astrojs/sitemap';
import { readdirSync, readFileSync } from 'node:fs';
import remarkGemoji from 'remark-gemoji';

// Posts are written with `#` for their sections, but the page title is the
// one real <h1>. Shift every heading down a level (h1 -> h2, h2 -> h3 ...)
// in any post that uses `#`, so each page has a single h1 and a correct
// outline for screen readers and search engines.
function rehypeDemoteHeadings() {
  const levels = ['h1', 'h2', 'h3', 'h4', 'h5', 'h6'];
  const walk = (node, fn) => {
    fn(node);
    (node.children ?? []).forEach((child) => walk(child, fn));
  };
  return (tree) => {
    let hasH1 = false;
    walk(tree, (n) => { if (n.type === 'element' && n.tagName === 'h1') hasH1 = true; });
    if (!hasH1) return;
    walk(tree, (n) => {
      if (n.type !== 'element') return;
      const i = levels.indexOf(n.tagName);
      if (i !== -1) n.tagName = levels[Math.min(i + 1, 5)];
    });
  };
}

// Pages are built as directories (/post/index.html), so their canonical
// URL ends in "/". Posts link to each other as /post; add the slash so
// those links skip GitHub Pages' 301 redirect. Files (/rss.xml) and
// anchors keep their form.
function rehypeTrailingSlash() {
  const walk = (node) => {
    if (node.type === 'element' && node.tagName === 'a') {
      const href = node.properties?.href;
      if (typeof href === 'string') {
        const m = href.match(/^(\/[^?#]*?)([?#].*)?$/);
        if (m && !m[1].endsWith('/') && !/\.[a-z0-9]+$/i.test(m[1])) {
          node.properties.href = `${m[1]}/${m[2] ?? ''}`;
        }
      }
    }
    (node.children ?? []).forEach(walk);
  };
  return walk;
}

// Sitemap: only pages worth ranking. Posts that redirect to another site
// and the app legal pages (kept for the App Store) stay out.
const redirectSlugs = new Set(
  readdirSync('./src/content/posts')
    .filter((f) => f.endsWith('.md'))
    .filter((f) => /^redirectTo:/m.test(readFileSync(`./src/content/posts/${f}`, 'utf8')))
    .map((f) => f.replace(/\.md$/, '')),
);
const sitemapFilter = (page) => {
  const slug = new URL(page).pathname.split('/').filter(Boolean)[0] ?? '';
  return !redirectSlugs.has(slug) && !/^(unavoid|ekspozycja|focus-rewards)-/.test(slug);
};

export default defineConfig({
  site: 'https://swiftyfriday.com',
  trailingSlash: 'ignore',
  build: {
    format: 'directory',
  },
  // Ekspozycja is the Polish name of Unavoid; keep its App Store links working.
  redirects: {
    '/ekspozycja-tc-pl': '/unavoid-tc-pl/',
  },
  integrations: [sitemap({ filter: sitemapFilter })],
  markdown: {
    remarkPlugins: [remarkGemoji],
    rehypePlugins: [rehypeDemoteHeadings, rehypeTrailingSlash],
    shikiConfig: {
      themes: {
        light: 'github-light',
        dark: 'github-dark',
      },
      wrap: false,
    },
  },
});
