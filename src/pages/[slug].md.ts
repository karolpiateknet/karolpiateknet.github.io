import { getCollection } from 'astro:content';
import type { APIContext } from 'astro';
import { postMarkdown } from '../lib/post-markdown';

// /<slug>.md: each post as plain Markdown, for AI tools and agents.
export async function getStaticPaths() {
  const posts = await getCollection('posts', (post) => !post.data.redirectTo);
  return posts.map((post) => ({ params: { slug: post.id }, props: { post } }));
}

export function GET({ props, site }: APIContext) {
  return new Response(postMarkdown(props.post, site), {
    headers: { 'Content-Type': 'text/markdown; charset=utf-8' },
  });
}
