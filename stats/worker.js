// Cloudflare Worker: saves how long posts are read.
// The reports come from src/components/ReadingCounter.astro.

// One row per page view. Later reports of the same view only raise its numbers.
const save = `
  INSERT INTO reads (id, day, slug, seconds, depth, section, asked_ai, linkedin, source)
  VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
  ON CONFLICT (id) DO UPDATE SET
    section = iif(excluded.seconds >= seconds, excluded.section, section),
    seconds = max(seconds, excluded.seconds),
    depth = max(depth, excluded.depth),
    asked_ai = max(asked_ai, excluded.asked_ai),
    linkedin = max(linkedin, excluded.linkedin)`;

const bots = /bot|crawl|spider|headless|lighthouse/i;

// Anyone can send a fake report, so nothing in it is trusted.
const number = (value, max) => Math.min(max, Math.max(0, Math.round(Number(value)) || 0));
const text = (value, max) => String(value ?? '').replace(/\p{Cc}/gu, '').slice(0, max);

const matches = (value, pattern) => typeof value === 'string' && pattern.test(value);
const host = (value) => (matches(value, /^[\w.-]{1,100}$/) ? value : ''); // like www.linkedin.com

const parse = (body) => {
  try {
    const report = JSON.parse(body);
    const valid = matches(report.id, /^[0-9a-f-]{36}$/) && matches(report.slug, /^[\w-]{1,80}$/);
    return valid ? report : null;
  } catch {
    return null;
  }
};

const reply = (status) => new Response(null, { status });

export default {
  async fetch(request, env) {
    if (request.method !== 'POST' || new URL(request.url).pathname !== '/read') return reply(404);
    if (request.headers.get('Origin') !== env.SITE) return reply(403);
    if (bots.test(request.headers.get('User-Agent') ?? '')) return reply(204);

    const report = parse(await request.text());
    if (!report) return reply(400);

    await env.DB.prepare(save).bind(
      report.id,
      new Date().toISOString().slice(0, 10),
      report.slug,
      number(report.seconds, 3600),
      number(report.depth, 100),
      text(report.section, 120),
      report.askedAi === true ? 1 : 0,
      report.linkedin === true ? 1 : 0,
      host(report.source),
    ).run();
    return reply(204);
  },
};
