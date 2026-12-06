---
title: "There is no I in the company anymore: one way to write code across every repo"
date: 2026-12-05
tags: ["AI", "development", "process"]
description: "With agents, engineers work in every service, not only their own team's. Personal code taste now costs everyone onboarding time, so pick one company way to write code and make every repo follow it."
tldr:
  - "Agents made every repo everyone's repo. An engineer who used to live in two services now ships changes in ten, and mobile engineers open PRs in the backend."
  - "A repo built around its owner's taste is a tax on everyone else, and on every agent, which copies whatever pattern it finds nearest."
  - "Onboarding and adding a feature matter more than code taste. Start by making every backend repo the same, then every repo on each platform. With one structure per platform, one set of skills works everywhere and every fix reaches every repo automatically."
  - "If you lead a team: make the company standard a repo template with the same commands, lint rules and skills, and let disagreement change the standard, not fork it."
---

Picture a company with a few dozen repos. Open three of its backend services. One is layered into controllers, services and repositories. One has ports and adapters. One has use cases, because its author had just read a book about them. They call other services with two different HTTP clients, handle errors in three different ways, and one of them builds with a script in `bin/` that only works on its author's laptop. Each was set up by a good engineer who knew exactly how they liked their code.

The mobile repos are no different: each has its own idea of where a feature goes.

That used to be fine, because the engineer who liked it that way was also the only one working in it. It is not fine anymore. With agents, every engineer works in every repo, and so does every agent. The question is no longer "how do I like my code?". It is "how fast can anyone add a feature here?".

# 🔄 What changed

A year ago, you worked in your own team's services and reached everything else through a ticket. Today [proposing the fix is cheaper than filing the ticket](/you-are-no-longer-blocked). So a backend engineer opens a pull request in another team's service, a mobile engineer adds a field to the API they need, and one agent session runs three services side by side and tests them together.

So the number of people who work in a repo went up, and the time each of them spends there went down. Most contributors to your repo are now visitors. They come for one feature, they need to find their way in an hour, and then they leave.

A visitor does not care how elegant your folder layout is. They care whether it looks like the last repo they were in.

# 🤖 Agents copy the nearest pattern

An agent does not know your taste. It knows what it can read. When it adds a feature, it looks at the files next to the one it is changing and writes more of the same.

In a repo with one way of doing things, that is exactly what you want. In a repo with three ways, it is a coin toss:

- **Two HTTP clients**, the old one and the half-finished migration. The agent picks whichever file it opened first, and the new endpoint calls the client you are trying to remove.
- **Two ways to handle errors**, exceptions in old endpoints and a result type in new ones. The agent copies an old endpoint, and the new one throws where its neighbors return.
- **A repo-specific wrapper** nobody else uses, like a custom base controller or a home-grown dependency container. The agent that just came from another service does not know it exists and reaches for the framework default.

Every one of those is a review comment, and every one is caused by the codebase, not by the agent. [A cleaner codebase makes every agent better](/migrate-codebase-with-ai), because it has fewer patterns to guess between. The same holds across repos: the fewer company patterns there are, the better every agent is in every repo.

# 🧭 Taste is not the goal

Every engineer has opinions about code, and many of them are good. Layered or hexagonal. Exceptions or result types. A package per feature or a package per layer. Most of these debates have no winner. Both sides run fine services.

What does have a cost is having both. When each repo follows its owner's choice, everyone else pays for it:

- **Onboarding.** A new engineer, or an engineer from another team, relearns the structure in every repo. An agent needs a longer CLAUDE.md to explain the local quirks, and still misses some.
- **Adding a feature.** "Where does this go?" has a different answer in every repo. A feature that touches three repos means three sets of conventions in one pull request.
- **Skills and tooling.** A skill, a lint rule or a Danger check written for one repo does not work in the next one, because the paths and patterns are different. So every team writes its own `create-pr`, its own architecture skill, its own review rules. That is extra work up front and extra maintenance forever: ten repos means ten versions of the same skill, each with its own bugs, each tested (or not) on its own.
- **No automatic improvements.** When one team fixes its skill after a bad PR, nobody else gets the fix. Their agents keep making the same mistake until someone notices and copies the change by hand, which usually means never.
- **Review.** A reviewer from another team cannot tell a real problem from a local convention.

So the rule is simple: **a consistent okay choice beats a perfect choice made differently in every repo.** You give up a little taste. Everyone, including you in the next repo, gets the time back.

# 🏛️ What "one way" covers

Start with one platform at a time. Every backend repo the same. Then every iOS repo the same, and every Android repo the same. That is where most of the gain is: these repos share a language, a framework and most of their problems, so there is no good reason for them to differ, and most engineers move between them every week.

**Identical on a platform: start here.**

- **Folder structure.** One layout for a service, in every backend repo. One layout for a feature module, in every iOS repo, and one in every Android repo.
- **Architecture.** One layering, one way to handle errors, one way to inject dependencies.
- **Shared building blocks.** One HTTP client, one logger, one way to read config, one test setup for the database. Not one per repo.
- **Skills and lint rules.** One set per platform, written once, used by every repo on it.

A backend engineer opening any service, and their agent, should know where the controller is, how errors come back and how to run the tests before they open a single file.

**The same everywhere, whatever the platform:**

Some things do not even depend on the platform, so they can be the same in every repo in the company from day one.

- **Commands.** Every repo builds, tests and lints with the same entry points. A visitor, and a hook, never has to look them up.
- **Agent setup.** The same CLAUDE.md shape, the same hooks, the same `create-pr` workflow, the same AI reviewer.
- **PR rules.** The same size limit, the same description template, the same Danger checks.
- **Where docs live.** One `docs/` folder with the same sections, not a wiki for one repo and a README for another.

The commands are the cheapest win. Pick the names once, and every repo maps them to its own tools:

```make
# Makefile, the same targets in every repo
build:
	./gradlew assemble
test:
	./gradlew test
lint:
	./gradlew ktlintCheck detekt
format:
	./gradlew ktlintFormat
```

| | `make build` | `make test` | `make lint` |
|---|---|---|---|
| **Kotlin** | `./gradlew assemble` | `./gradlew test` | ktlint, detekt |
| **TypeScript** | `npm run build` | `npm test` | `npm run lint` |
| **iOS** | `xcodebuild build` | `xcodebuild test` | SwiftFormat, SwiftLint |

Now the hook that runs the linter before an agent stops, the CI job and the onboarding doc are the same in every repo. Write them once.

# 📦 Make the standard a thing, not a wiki page

A standard that lives in a document drifts the day after it is written. A standard that lives in code gets enforced, the same way every rule in the [guardrails pyramid](/ai-guardrails-pyramid) should be pushed down as low as it will go.

**A repo template.** New repos start from it: folder structure, Makefile, CI, Dangerfile, `.claude/settings.json`, CLAUDE.md skeleton. A new repo is consistent on day one, for free.

**One set of skills per platform.** This is where one way of writing code pays off the most. When every repo on a platform has the same structure, one skill works in all of them. Your `create-pr` workflow, your architecture skill and your review rules belong to the platform, not to one repo. Nobody writes their own version, nobody maintains a copy, and every improvement reaches everyone without anyone doing anything.

The design system is the clearest example. Every repo that builds UI needs a skill for it: which component to use when, which tokens exist, what never to build by hand. Left alone, each app team writes its own, and soon there are four design system skills that disagree about the same button. You want exactly one, owned next to the design system itself. When a component changes, one skill changes, and every app builds the new screen the right way.

A fix to a skill reaches every repo at once, with no pull request in each repo. So does a fix found by [mining review comments](/mine-review-comments-with-ai): the rule you add after a comment in one repo stops the same comment in all of them. And since a skill is only a guardrail with an eval, its evals are written once too, and test it for every repo.
<!-- TODO: link the evals post (/skill-evals) once it is published -->

# 🗳️ Disagree with the standard, not around it

None of this means the standard is frozen, or that the person who wrote it was right about everything. It means changes happen in one place.

- **Think the standard is wrong?** Propose a change to the standard: a short pull request to the template or the shared skills, with the reason. If it is accepted, every repo gets it.
- **Need an exception?** Write it down in the repo, next to the config, with the reason. An exception nobody can explain gets removed.
- **Never fork it silently.** A repo that quietly drifts from the standard is how you end up with three networking layers again.

When the standard changes, existing repos do not have to follow in one giant PR. Put the migration in the bucket for the [1% migrator](/migrate-codebase-with-ai), and agents move each repo across one small PR at a time. That is also what makes changing the standard affordable: the cost of a better idea is a bucket of small tasks, not a quarter of somebody's time.

# 🌉 Next: one concept across platforms

This part is an idea I am still thinking through, not something I have running. But it follows from everything above.

If every backend service looks the same, why stop at the backend? Engineers now move between platforms too: a mobile engineer adds the API field they need, a backend engineer checks how the app uses an endpoint. What if the iOS app, the Android app and the backend described the same feature with the same names and similar patterns?

- **The same names for the same things.** The feature is `Articles` in the API, the iOS module, the Android module and the backend package. Not `Feed` on iOS, `News` on Android and `content` on the backend. Names come from the product and the API, not from whoever created the folder.
- **A domain model that follows the API.** `readingTimeMinutes` everywhere, not `readTime` on iOS and `durationMin` on Android.
- **Mirrored patterns, where the platforms allow it.** A repository over an API client in both apps, the same layer names in the backend, code grouped by feature everywhere.

| | iOS | Android | Backend |
|---|---|---|---|
| **Feature folder** | `features/articles/` | `features/articles/` | `features/articles/` |
| **Data access** | `ArticleRepository` | `ArticleRepository` | `ArticleRepository` |
| **Domain model** | `Article` | `Article` | `Article` |
| **API** | `ArticleAPI` | `ArticleAPI` | `ArticleAPI` |

The last row is the interesting one. In the apps, `ArticleAPI` calls the endpoint. In the backend, it serves it. Usually that becomes `ArticleClient` on one side and `ArticleController` on the other, but it is the same contract seen from two ends, so it can have one name. Search for `ArticleAPI` and you find both sides of the endpoint, on every platform.

An engineer moving from iOS to Android to backend would search for a name they already know and land in the right file. An agent asked to "implement the Android side of this iOS pull request" could map file to file instead of guessing. And one architecture skill could describe all three platforms in a single table. The same goes for the design system: if a component has the same name on iOS and Android, one design system skill can cover both apps.

The platforms will never be identical, and they should not pretend to be. But "close enough that a name you know finds the code" is a much lower bar, and I think it is worth trying.

# ⚠️ Common mistakes

- **A standards document nobody enforces.** If a rule is not in a template, a shared config, a lint rule or a skill, it is a suggestion. Push it down.
- **Standardizing taste, not the expensive parts.** Arguing about brace style while every repo has a different build command. Start with commands, structure and agent setup, where visitors lose the most time.
- **One person's taste as the company standard.** The standard should be boring and argued for, not the favorite style of whoever wrote the template. Review it like any other shared code.
- **Waiting for a rewrite.** "We will align it when we rewrite the app" means never. New code follows the standard today, old code moves a little every day.

# 🛠️ Set it up

1. **Pick the commands.** `build`, `test`, `lint`, `format`, the same names in every repo.
2. **Make every backend repo the same first:** folder layout, layering, error handling, dependencies. One page, decided once. Then do the same for iOS and for Android.
3. **Build a repo template** with the structure, Makefile, CI, Dangerfile and agent setup.
<!-- TODO: link the AI starter kit once it is public -->
4. **Write one set of skills per platform**, with their evals, and use it in every repo on that platform.
5. **Agree on how the standard changes:** a pull request to the standards repo, reviewed by people from more than one team.
6. **Put the gap in the migration bucket.** Every repo that differs from the standard gets small, mechanical tasks for the daily migrator.

# 📌 Summary

- **The change:** agents and cross-repo work made every repo everyone's repo. Most contributors to a service are now visitors.
- **The cost of taste:** a repo built around its owner's preferences slows down every visitor, and confuses every agent, which copies the nearest pattern.
- **The priority:** onboarding and adding a feature matter more than code taste. A consistent okay choice beats a perfect choice made differently everywhere.
- **Where to start:** every backend repo the same, then every repo on each platform. Same structure, same building blocks, one set of skills per platform.
- **The standard as code:** a repo template, the same commands, the same lint rules, and one set of skills per platform with their evals.
- **One set of skills:** skills per repo mean every team writes and maintains its own copy, and a fix in one never reaches the others. Shared skills are written once, maintained once and improve everywhere at the same time.
- **Changing it:** disagree with the standard, not around it. Changes land in one place and reach every repo, and the migrator moves old code across.
- **The next step:** the same names and similar patterns on iOS, Android and backend, so a name you know finds the code on every platform. Still an idea, but it follows from the rest.

<div class="banner">
  <p class="banner__big">It is not my repo anymore. It is ours.</p>
  <p class="banner__sub">Decide how the company writes code once, and every engineer, and every agent, feels at home in every repo.</p>
</div>
