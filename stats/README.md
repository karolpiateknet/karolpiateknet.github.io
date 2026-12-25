# Reading stats

How long posts are read and where readers stop. A small script on each post
([ReadingCounter.astro](../src/components/ReadingCounter.astro)) reports to a Cloudflare Worker,
which saves to a D1 database. All of it fits in Cloudflare's free plan.

## Look at the numbers

```bash
npm run stats                # every post that has views
npm run stats skill-evals    # one post, section by section
```

## What is saved

One row per page view: the day, the post, seconds of reading, how far down they got, the last
section, clicks on the AI buttons and on LinkedIn, and the site they came from.

No cookies, no IP addresses and no visitor id. So one person who comes twice counts as two views.

The clock stops when the tab is hidden, and after 90 seconds without a scroll, a touch or a key.

## Keep your own visits out

Open any post once with `#skip-me` at the end of the address, in each browser you use:
`https://swiftyfriday.com/ai-is-a-system/#skip-me`

## Change the Worker

After a change in `worker.js`, run in this folder:

```bash
npx wrangler@4.177.0 deploy
```

## Set it up from zero

Only for a new Cloudflare account. Run in this folder:

```bash
npx wrangler@4.177.0 login
npx wrangler@4.177.0 d1 create swiftyfriday-reads    # paste the id into wrangler.jsonc
npx wrangler@4.177.0 d1 execute swiftyfriday-reads --remote --file=schema.sql
npx wrangler@4.177.0 deploy                          # prints the address of the Worker
```

Put that address plus `/read` into `liveUrl` in `ReadingCounter.astro` and publish the site.
To turn the counter off, make `liveUrl` empty again.

The free plan takes 100,000 requests and 100,000 saved rows a day. Past that the counter stops
until midnight UTC. The site does not notice.

## What is public

Everything in this folder can be public. There is no password or key in it, and the database id
opens nothing without a login to the Cloudflare account. That login stays outside the repository,
in `~/Library/Preferences/.wrangler`. Never copy it here.

The Worker only takes reports, it never gives the numbers out. Anyone can send it fake ones, so
at worst the numbers are wrong, or the counter stops until midnight UTC. Free accounts are not
billed for that. Accounts on the paid Workers plan are.

## Tests

```bash
node --test stats/stats.test.js
```
