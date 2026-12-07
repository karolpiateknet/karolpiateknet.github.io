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

// On phones a table row becomes a stacked block (see "Tables on phones" in
// global.css). Each cell carries its column name for that layout, and the
// roles keep it a table for screen readers once CSS changes its display.
function rehypeStackableTables() {
  const text = (n) => (n.type === 'text' ? n.value : (n.children ?? []).map(text).join(''));
  const find = (n, tags) =>
    (n.children ?? []).flatMap((c) => (tags.includes(c.tagName) ? [c] : find(c, tags)));
  const walk = (node) => {
    if (node.tagName !== 'table') return (node.children ?? []).forEach(walk);
    const labels = find(node, ['th']).map((th) => text(th).trim());
    node.properties.role = 'table';
    find(node, ['thead', 'tbody']).forEach((g) => { g.properties.role = 'rowgroup'; });
    find(node, ['tr']).forEach((tr) => {
      tr.properties.role = 'row';
      find(tr, ['th', 'td']).forEach((cell, i) => {
        cell.properties.role = cell.tagName === 'th' ? 'columnheader' : 'cell';
        if (cell.tagName !== 'td') return;
        // The first cell is the row's heading, unless it has no words (a
        // checkmark, an image): then it needs its column name too.
        const isHeading = i === 0 && /\p{L}/u.test(text(cell));
        if (!isHeading && labels[i]) cell.properties.dataLabel = labels[i];
        // One wrapper, so the label and the value are two grid columns.
        cell.children = [{ type: 'element', tagName: 'span', properties: {}, children: cell.children }];
      });
    });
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
    // The stylesheet is about 8 KB compressed. Inlined, the first paint does
    // not wait for a second request.
    inlineStylesheets: 'always',
  },
  // Fetch pages behind visible links in the background, so a tap opens them
  // at once. Astro skips it on slow connections and with data saver on.
  prefetch: { prefetchAll: true, defaultStrategy: 'viewport' },
  // Ekspozycja is the Polish name of Unavoid; keep its App Store links working.
  redirects: {
    '/ekspozycja-tc-pl': '/unavoid-tc-pl/',
  },
  integrations: [sitemap({ filter: sitemapFilter })],
  markdown: {
    remarkPlugins: [remarkGemoji],
    rehypePlugins: [rehypeDemoteHeadings, rehypeTrailingSlash, rehypeStackableTables],
    shikiConfig: {
      themes: {
        light: 'github-light',
        dark: 'github-dark',
      },
      wrap: false,
    },
  },
});
