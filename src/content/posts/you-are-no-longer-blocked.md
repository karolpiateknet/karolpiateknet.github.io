---
title: "You are no longer blocked: propose the fix instead of filing the ticket"
date: 2026-11-29
tags: ["AI", "development", "process"]
description: "A missing API field used to mean a ticket and a two-week wait. With an agent, proposing the fix is faster than reporting it. Here is when that works."
tldr:
  - "A small backend gap used to mean a ticket and two weeks of waiting. With an agent, proposing the fix in their repo is cheaper than reporting it, and the PR is the better bug report."
  - "Small fixes that are easy to undo go straight in as a PR, bigger decisions as a draft marked as a proposal, sensitive code never. Ask first and wait for the owners to approve."
  - "The same works with design and product: propose a default grounded in the design system or the data, instead of waiting for an answer."
  - "If you lead a team: agree with the teams around you that a small PR is welcome instead of a ticket."
---

You are building a screen. The design shows an estimated reading time under the article title. You open the API response, and the field is not there.

You know what happens next. You write a ticket for the backend team. It goes into their backlog, behind their own priorities. Maybe it lands next sprint, maybe the one after. Meanwhile you ship the screen without the label, or you hack a workaround in the app that someone will have to remove later. A five-line change on the backend just cost you two weeks and a TODO.

That used to be the rational choice. It is not anymore.

# 🧱 Why you were blocked

It was never about skill. Any decent engineer can add a field to a response. It was about the cost of context.

The backend lives in a different repo, in a different language, with its own frameworks, conventions and test setup. To make that five-line change yourself, you first had to spend a day learning where things are and how they are done. Writing a ticket took ten minutes. So you wrote the ticket, and you waited.

# 🔄 What changed

A good model reads an unfamiliar repo in minutes. It finds where the response is built, follows the repo's own patterns, writes the test the way that repo writes tests, and runs its build. And it does not have to be a separate trip: one agent session can now work across several repos at once, the app and the backend side by side. The day of context you used to need is gone.

For a small change, proposing the fix is now cheaper than reporting the problem. Not because you suddenly became a backend engineer, but because the expensive part, getting oriented in someone else's code, is what agents are best at.

<div class="viz">
<svg viewBox="0 0 680 200" role="img" aria-label="Two paths for a small backend gap. The ticket path: report, wait for their sprint, they investigate, they fix, review, deploy. The pull request path: you and an agent diagnose and fix, they review, deploy." xmlns="http://www.w3.org/2000/svg">
  <text x="20" y="34" style="fill: var(--color-muted); font-family: var(--font-sans); font-size:12px; font-weight:600">Ticket</text>
  <rect x="20" y="44" width="90" height="40" rx="6" style="fill: var(--color-code-bg); stroke: var(--color-line)"/>
  <text x="65" y="69" text-anchor="middle" style="fill: var(--color-fg); font-family: var(--font-sans); font-size:12px">Report</text>
  <rect x="118" y="44" width="180" height="40" rx="6" style="fill: var(--color-code-bg); stroke: var(--color-line); stroke-dasharray:5 4"/>
  <text x="208" y="69" text-anchor="middle" style="fill: var(--color-muted); font-family: var(--font-sans); font-size:12px">Wait for their sprint</text>
  <rect x="306" y="44" width="120" height="40" rx="6" style="fill: var(--color-code-bg); stroke: var(--color-line)"/>
  <text x="366" y="69" text-anchor="middle" style="fill: var(--color-fg); font-family: var(--font-sans); font-size:12px">They investigate</text>
  <rect x="434" y="44" width="70" height="40" rx="6" style="fill: var(--color-code-bg); stroke: var(--color-line)"/>
  <text x="469" y="69" text-anchor="middle" style="fill: var(--color-fg); font-family: var(--font-sans); font-size:12px">They fix</text>
  <rect x="512" y="44" width="70" height="40" rx="6" style="fill: var(--color-code-bg); stroke: var(--color-line)"/>
  <text x="547" y="69" text-anchor="middle" style="fill: var(--color-fg); font-family: var(--font-sans); font-size:12px">Review</text>
  <rect x="590" y="44" width="70" height="40" rx="6" style="fill: var(--color-code-bg); stroke: var(--color-line)"/>
  <text x="625" y="69" text-anchor="middle" style="fill: var(--color-fg); font-family: var(--font-sans); font-size:12px">Deploy</text>
  <text x="20" y="128" style="fill: var(--color-accent); font-family: var(--font-sans); font-size:12px; font-weight:600">Pull request</text>
  <rect x="20" y="138" width="190" height="40" rx="6" style="fill: color-mix(in srgb, var(--color-accent) 14%, var(--color-bg)); stroke: var(--color-accent)"/>
  <text x="115" y="163" text-anchor="middle" style="fill: var(--color-fg); font-family: var(--font-sans); font-size:12px; font-weight:600">You + agent: diagnose, fix</text>
  <rect x="218" y="138" width="70" height="40" rx="6" style="fill: var(--color-code-bg); stroke: var(--color-line)"/>
  <text x="253" y="163" text-anchor="middle" style="fill: var(--color-fg); font-family: var(--font-sans); font-size:12px">Review</text>
  <rect x="296" y="138" width="70" height="40" rx="6" style="fill: var(--color-code-bg); stroke: var(--color-line)"/>
  <text x="331" y="163" text-anchor="middle" style="fill: var(--color-fg); font-family: var(--font-sans); font-size:12px">Deploy</text>
</svg>
<p class="viz__caption">The owning team keeps the part that matters, the review. The waiting and the investigating drop out.</p>
</div>

# 🧾 The pull request is the bug report

A ticket describes a problem. A pull request describes the problem, the diagnosis, the fix and the test that proves it. It is a better bug report.

That changes the job of the team that owns the code. They no longer have to schedule the work, find the cause and write the fix. They review a small, tested diff in a repo they know by heart, which takes them minutes.

The first time I did it, I expected some pushback about a mobile engineer touching their service. There was none. The backend team was happy: they did not have to do it themselves, only review the code. Nobody likes small tickets from other teams sitting in their backlog. A ready PR is a ticket that closes itself.

# ✅ When it fits

Anything that is not sensitive and is easy to undo. The smaller and more obvious it is, the faster it gets merged:

- a missing field in a response the data already exists for,
- a wrong mapping or a wrong default,
- a validation rule that rejects a valid value,
- a typo or a wrong value in configuration,
- an error code or message the app cannot handle,
- and, as a proposal, a new endpoint or a change in a business rule.

# ❌ When it doesn't

- **Anything sensitive.** Auth, payments, permissions, data deletion. Even if the change is one line, the owners should drive it.
- **Anything hard to undo.** Migrations, schema changes other clients depend on, anything that rewrites data. A wrong mapping is fixed by the next PR. A wrong migration is not.

A new endpoint or a change in a business rule is different. It still fits, but as a proposal: a draft PR with "Proposal" in the title, opened after a short message to the owners. It is the most concrete way to start that conversation. You make a reasonable default, they decide.

# 🤝 How not to annoy the owning team

A drive-by PR can cost its reviewers more than the fix saved. These rules keep it a gift instead of a burden:

1. **Ask before the first one.** "Mind if I open small PRs for things like this, instead of tickets?" Almost every team says yes. Some have rules about it; follow them.
2. **Follow their repo, not yours.** Their conventions, their CI, their contributing guide, their PR template.
3. **Keep it tiny.** One concern, one PR. The smaller it is, the faster it gets reviewed.
4. **Open it as a draft.** Before you mark it ready, have the agent review the diff in a fresh subagent that did not write it, the same local review as in the [guardrails pyramid](/ai-guardrails-pyramid). Then read the diff yourself and wait for green CI. In someone else's repo, this review matters even more.
5. **Wait for their approval.** CODEOWNERS and branch protection usually make it required anyway. Once they approve, merge it the way their team does, which in many repos means you. They can also say no, and that is fine.
6. **Write the description for them, with proof.** What the app needs, why, what changed, and how it was tested, with the test output and a screenshot or video from the app attached. They should not have to ask you a single question, or take your word for anything.
7. **Learn from their review.** Every comment they leave is a gap, either in your prompt or in what their repo tells an agent. Fix the code, then point out which one it was. Both teams get fewer comments next time.

# 🛡️ Why the owning team should want these PRs

Platform experts rarely see what their repo does not tell an agent. They correct their own agent as they go: "no, we use the other client", "tests go in that folder". That knowledge lives in their heads and their prompts, so their agents look reliable and make few mistakes.

An engineer from another platform cannot do that. Their agent follows only what the repo says. So every mistake in their PR points at something missing from CLAUDE.md, a skill or a lint rule. That is why I am happy when someone from another platform opens a PR in our repo. Each review comment on it is a hole we can close, the same way as when [mining review comments](/mine-review-comments-with-ai).

Your agent is only as good as what the repo tells it. Teams that receive these PRs get far better ones when their repo has:

- a short CLAUDE.md or README that says how to build, test and where things live,
- formatters, linters and CI that fail loudly, the bottom of the [guardrails pyramid](/ai-guardrails-pyramid),
- CODEOWNERS, so the right reviewer gets the PR automatically.

The same setup that makes their own agents reliable makes your agent a decent contributor to their code.

# 🛠️ How to do it

Clone the backend repo and add it to the same agent session as your app, so the agent sees both (in Claude Code, `claude --add-dir ../backend` or `/add-dir` in a running session). Then give it a precise task:

```
Our iOS app needs `estimatedReadTime` in the
GET /articles/{id} response.
Read this repo's CLAUDE.md or README first.
1. Find where the article response is built and where
   the value is available.
2. Propose the smallest change that adds the field,
   following this repo's patterns. Stop and show me
   the plan before writing any code.
3. Add or update a test for the endpoint.
4. Run the repo's build, tests and linter.
   Fix until they pass.
5. Write a PR description: what the app needs, why,
   what changed, how it was tested.
Do not change anything outside this endpoint.
Do not touch migrations.
```

Read the plan before it writes code. If the plan surprises you, or grows beyond a few files, stop and write the ticket instead, now with a much better description, because you understand the problem.

With both repos in one session, the PR is a side effect of work you were doing anyway. The agent runs the backend locally, points the app at it and checks the screen end to end: the label shows up, with the right value, for a real article. You were going to verify that the feature works. Now the backend fix is already part of that, and the screenshot from the app goes straight into the PR description.

# 🎨 It is not only the backend

The same thing happens with design and product. The blocker is not a missing field, it is a missing answer. And the fix is the same: do not wait for the answer, propose one.

**Design.** You are implementing a screen and you hit a corner case the design does not cover. A name too long for one line. An empty state nobody drew. An error in the middle of the flow. The old move was a message to the designer and a screen on hold until they had time.

Now the agent can look at the latest designs and the design system and propose a solution that fits: the components the app already uses, the spacing and typography from the tokens, the way similar screens handle the same case. You build it, take a screenshot, and send it to the designer as a proposal, not a question. "The design does not cover this, here is what I did, based on how the profile screen handles it. Change it if you want."

The designer is happy too. Instead of an open question to think through, they get a screenshot to check. Most of the time it is fine, and they add it to the design file. When it is not, they tell you what to change.

**Product.** You have a question nobody wrote down the answer to. What should happen when the user has no saved cards? Should the reminder repeat if they skip it? The old move was to ask the product manager and wait for the next refinement.

Now you can check the analytics yourself, with the agent querying the data, and often propose an answer that makes sense. Give it read-only access to aggregated data, never personal data. "12% of users reach this screen with no saved cards, and most of them leave. I made the empty state lead straight to adding a card." The product manager gets an answer backed by data to approve, instead of one more question for the next refinement. They can still decide it should be different.

Same as a proposal PR for a new endpoint: you are not making the decision for anyone. You are making a reasonable default, so the decision is no longer what blocks the work. If product or design want something else, the cost of changing it is often one prompt.

The rules are the same as with the backend PR:

- **Say what you assumed.** Every proposal states the gap and the choice you made, in the PR description and in the message to the designer or product manager.
- **Ground it.** In the design system, in existing screens, in the data. Not in taste.
- **Attach the proof.** A screenshot or video of the screen working, the query and the numbers behind a product answer, the test output for a PR. You checked it before sending it, and the attachment shows that. Without it, a proposal is just AI output someone else has to verify.
- **Make it easy to say no.** Small, isolated, easy to swap. The owner decides, you just did not wait for them.

# 📌 Summary

- **The old deal:** a small backend gap meant a ticket, two weeks of waiting and a workaround in the app.
- **What changed:** an agent gets you oriented in an unfamiliar repo in minutes and works on the app and the backend in one session, so for small changes, proposing the fix is cheaper than reporting the problem.
- **The PR is the better bug report:** diagnosis, fix and test in one. The owners review instead of investigate, and every mistake in it shows them a hole in what their repo tells an agent.
- **The limits:** nothing sensitive, nothing hard to undo. A new endpoint or a business rule comes as a proposal PR. Ask first, follow their rules, keep it tiny, wait for their approval.
- **Design and product too:** a missing corner case or an open question is not a reason to stop. Propose a solution grounded in the design system or the data, say what you assumed, attach the proof, and let the owner change it. Changing it is often one prompt.

<div class="banner">
  <p class="banner__big">Don't report it. Propose it.</p>
  <p class="banner__sub">Team boundaries used to be knowledge boundaries. Agents make the knowledge cheap, so the boundary is just the review. Bringing this into your team and want to talk through where to start? <a href="https://www.linkedin.com/in/karolpiatek/">Message me on LinkedIn</a>.</p>
</div>
