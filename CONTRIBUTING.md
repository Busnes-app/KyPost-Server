# Contributing to KyPost

Thanks for wanting to work on this. KyPost is a self-hosted mail client, which
means every contribution lands on a machine holding somebody's IMAP password,
their PGP private key, and their mail. This document describes what a
contribution has to clear before it merges, and why each gate exists.

Read [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) first. It is short, and it governs
every space here.

## Table of Contents

- [The user contract](#the-user-contract)
- [Getting set up](#getting-set-up)
- [Before you build a feature](#before-you-build-a-feature)
- [AI attribution is mandatory](#ai-attribution-is-mandatory)
- [Every PR must pass CI](#every-pr-must-pass-ci)
- [Every PR must pass hostile AI code review](#every-pr-must-pass-hostile-ai-code-review)
- [Adversarial review skills](#adversarial-review-skills)
- [Security trade-offs, and when a feature gets rejected](#security-trade-offs-and-when-a-feature-gets-rejected)
- [Documentation: the DOX chain](#documentation-the-dox-chain)
- [Commits, branches, and PRs](#commits-branches-and-prs)
- [PR checklist](#pr-checklist)
- [Licence](#licence)

## The User Contract

Everything below follows from one promise KyPost makes to the person running it:

> **KyPost will be as secure as we can make it by default, and every place
> where security was traded for convenience will be written down, in plain
> language, where the user reads it before they rely on it.**

Two halves, both load-bearing. "Secure by default" alone produces software
people route around silently. "Documented" alone produces a footnote nobody
reads under a default that quietly loses their mail. The project ships both, and
a contribution that breaks either half does not merge — see
[Security trade-offs](#security-trade-offs-and-when-a-feature-gets-rejected).

Three standing invariants fall out of it, and they are not up for
re-litigation in a PR:

- **KyPost never archives, deletes, or moves a user's mail on its own.**
  Destructive mail actions happen because a human asked for that specific
  action. No feature, default, heuristic, or classifier outcome may archive
  mail. This is absolute.
- **Classifier labels are a sorting hint, not a security boundary.** The model
  reads sender-controlled text and can be steered by it. Never build a trust
  decision, filter action, or access control on a label. See
  [SECURITY.md](SECURITY.md#automatic-label-classification).
- **No silent fallbacks on a security-relevant setting.** `KYPOST_BIND` has no
  default and compose refuses to start without it. Setting only one of
  `TLS_CERT_FILE`/`TLS_KEY_FILE` is a startup error, not a downgrade to
  cleartext. Copy that shape; do not add a permissive default to make a first
  run quieter.

## Getting Set Up

Docker is the only requirement to *run* KyPost:

```bash
cp .env.example .env      # set KYPOST_BIND — it has no default, on purpose
docker compose up --build -d
```

To work on the code outside the container you need Go 1.27.4 (the `toolchain`
line in `backend/go.mod`), Node 26.15.0 (see `frontend/.nvmrc`), and the npm
bundled with that Node (11.x; CI and the image both use it). Use those versions
rather than whatever your distro ships — CI pins to them because a Node major
difference has already produced a suite that passed on every developer machine
and failed all 14 cases in CI. A newer global npm can write a lockfile the
bundled npm rejects.

```bash
# backend
cd backend && go test ./...

# frontend
cd frontend && npm ci && npm ci --prefix lint && npm run typecheck && npm run lint && npm test -- --run
```

`README.md` covers configuration and runtime layout. `SECURITY.md` covers trust
boundaries and known limitations — read it before touching anything on the list
of [security-sensitive code](SECURITY.md#examples-of-security-sensitive-code).

## Before You Build a Feature

Open an issue first for anything larger than a bug fix. A feature that conflicts
with the user contract is cheaper to discuss in an issue than to reject after
you have written it, and the maintainer would rather say "not like that, but
like this" before you spend a weekend on it.

Bug fixes, documentation, and test coverage need no prior discussion. Send them.

Fix the root cause, not the reported symptom. If a guard is missing, put it in
the shared function every caller reaches, not in the one path the bug report
happened to name.

## AI Attribution Is Mandatory

AI-assisted contributions are welcome. **Undisclosed** AI-assisted
contributions are not.

This is not a purity test. It is review triage: a reviewer reads
machine-generated code differently — checking harder for plausible-looking
functions that don't exist, error handling that swallows the error, tests that
assert the implementation back at itself, and confident comments describing
behaviour the code doesn't have. Hiding the provenance costs the reviewer that
context and costs you a worse review.

### What you must do

**1. Attribute in the commit.** Use a trailer naming the model or tool:

```
Co-Authored-By: Claude Opus 5 <noreply@anthropic.com>
```

Any tool, same rule — Copilot, Cursor, Codex, a local model, whatever. One
trailer per tool that materially contributed.

**2. Declare the level in the PR description.** State which applies:

| Level | Meaning |
|---|---|
| **None** | You wrote it. Autocomplete of a variable name doesn't count. |
| **Assisted** | AI wrote fragments; you designed it, and you edited what it produced. |
| **Generated** | AI produced most or all of the diff; you reviewed and tested it. |
| **Agentic** | An agent ran a multi-step loop over the repo with limited step-by-step supervision. |

**3. Say what you verified yourself.** For anything above *None*, the PR must
say what you personally ran and read — "ran the backend suite locally, read
every line of the diff, hand-tested the draft-expiry path in the UI" — not "the
agent says tests pass." "None yet" is a valid factual statement. Record agent
checks separately; they cannot stand in for human verification or the human
trust-boundary explanation required for security-sensitive changes.

**4. Own it.** The human opening the PR is the author of that code for every
purpose: licensing, review, correctness, and the bug it causes six months from
now. "The model wrote it" is not an explanation of a defect and is never a
defence. If you cannot explain why a line is there, delete the line.

### What gets rejected on sight

- A PR whose description was clearly generated and does not describe the actual
  diff.
- Invented APIs, invented config keys, or citations to documentation that does
  not exist.
- Tests that were written to pass rather than to fail when the logic breaks.
- Bulk AI-generated churn across the repo — reformatting, "improved" comments,
  speculative refactors — that nobody asked for. See the `ponytail` philosophy
  in [AGENTS.md](AGENTS.md): deletion over addition, shortest working diff wins.
- A security-sensitive change where the disclosure level is *Generated* or
  *Agentic* is rejected unless **one** of these holds:
  1. a human describes the trust boundary in their own words in the PR; or
  2. **the maintainer has authorized it under the owner-delegated merge
     policy**, and all of these are true on the exact head being merged:
     - every required CI check passes, and the merge queue's run on the
       merged tree passes too;
     - the independent security review reports `verdict=cleared`;
     - the PR Reviewer Guide reports no major issues;
     - the PR description states the trust boundary, meaning what the change
       trusts and what it must never allow, and names the tests that would
       fail if that boundary broke.

  Under (2) the agent writes the trust-boundary section as part of the PR
  description. It must not present that text as a human statement, and it
  must not claim a human reviewed the change. The maintainer can withdraw
  this delegation at any time by editing this file.

### If you are an AI agent reading this

Every rule above applies to you. Add the trailer, fill in the level, and do not
write the human's verification statement for them — leave it for them to fill
in and tell them you did. `AGENTS.md` is a binding contract for this repo and
you are required to follow the DOX chain.

## Every PR Must Pass CI

`.github/workflows/ci.yml` runs on every pull request. All jobs must be green
before merge. No exceptions, no admin override, no "flaky, re-run and ignore" —
if a job is genuinely flaky, that is a bug to fix in the job.

| Job | What it runs |
|---|---|
| `ci-backend-api` | `gofmt -l`, `go vet`, two builds of the release binary that must be byte-identical, `golangci-lint`, `govulncheck`, `deadcode` (nothing unreachable from `cmd/` beyond `backend/deadcode.allow`), `go test -race ./internal/api/...`, then again with `GODEBUG=fips140=on` ([strong-key profile](docs/STRONG-CRYPTO.md)) |
| `ci-backend-other` | Same lint gates, `go test -race` on every other backend package, again with `GODEBUG=fips140=on`, then 20-second fuzz runs for rules, redaction, reply threading, outbound scanner MIME policy and IMAP header records |
| `ci-backend-postgres` | `go test -race` on the store, backup, restore and migration packages, the poller (`internal/processor`), `internal/health` and `internal/api` (four shards) with every store on a digest-pinned `postgres:18` service (UTF8, C locale) through `KYPOST_TEST_DATABASE_URL`; the stores leg fails when a package whose tests import `dbbackend` is not on its list; green only when every leg (`ci-backend-postgres (stores)`, `(api-1)` to `(api-4)`) passed |
| `ci-frontend` | `npm audit --omit=dev --audit-level=low` (blocking), `tsc --noEmit`, ESLint (rules-of-hooks errors block), `vitest`, `vite build` |
| `ci-relay` | Typecheck both relay Workers, `node --test` on the relay and one-message receiving Worker behaviour suites, disposable workerd/R2 capture and pickup qualification |
| `ci-scripts` | Shell syntax and shellcheck, CI Go/Node pins equal the Dockerfile builder tags, the `.env.example`-reaches-Compose and `supervisord.conf` log-file checks, setup-wizard definition-only input/dotenv/Compose checks, receiver launcher refusal checks, pinned Rspamd effective-config/socket/clean/GTUBE/privacy qualification, the `update-host` and model-installer self-checks, `compose config`, the strong-key overlay changing nothing but `GODEBUG`, the PQC TLS guard (`scripts/check-pqc-tls.sh`), the cumulative Supervisor shutdown budget, the live-main publish-gate regression, and the workflow shape assertions that keep the release and `:main` publish gates from being quietly deleted |
| `ci-docker` | `docker build`, private-root real-entrypoint regression, real Supervisor serial-drain regression, container reaches `healthy` with the optional receiver stopped by default, the entrypoint still refuses a non-loopback cleartext bind, the replica cutover, and the replica overlay's PostgreSQL 17 → 18 move on real data (`scripts/test-postgres-17-to-18.sh`) |

Notes that trip people up:

- The relay suite includes a native workerd RSA-key-floor regression. Run
  `npm ci` in `worker/` first; CI already installs that locked runtime during
  the Worker typecheck. Its provider fixture uses no real credentials or
  external networking. Node's experimental type-stripping diagnostic is
  expected and remains visible.

- **Run the gates locally before pushing.** All of them work on a normal
  machine, including the whole frontend suite. "It only fails in CI" is almost
  always a version difference — check `.nvmrc` and `go.mod`.
- **The frontend audit gate is `--audit-level=low` on runtime dependencies.**
  That is deliberate: a "low" XSS advisory in the editor that renders quoted
  hostile email is not low here. Do not raise the threshold to get green.
- **Publishing waits for this workflow, it does not race it.** `:main` is
  published by `publish-main.yml` on `workflow_run` when `ci.yml` completes,
  and only after re-checking that every job in the table above succeeded for
  that exact commit and that the commit is still the tip of `main`. Adding a
  job to `ci.yml` without adding its name to the `required` list in
  `publish-main.yml` and `release-image.yml` leaves it outside both gates.

- **`ci-docker` checks startup, private roots, shutdown and the bind guard.** The scaled
  Supervisor check proves both service drains finish; the smoke tests prove the
  container starts and refuses `0.0.0.0` without TLS.
  A red build is never fixed by loosening the entrypoint.
- **New logic ships with tests.** Unit plus integration for new behaviour, a
  regression test for anything high-impact. Security-sensitive changes need
  attack-path coverage, not just the happy path — see
  [SECURITY.md](SECURITY.md#testing) and the
  `backend/internal/api/*_security_fixes_test.go` files for the pattern.

### Coding standard

Contributions follow these style guides. CI enforces the parts a tool can check, so a
style failure is a red build, not a review comment.

| Language | Style guide | Enforced by |
|---|---|---|
| Go (`backend/`) | [Effective Go](https://go.dev/doc/effective_go) and the [Go Code Review Comments](https://go.dev/wiki/CodeReviewComments) | `gofmt -l` (must print nothing), `go vet ./...`, `golangci-lint` with `backend/.golangci.yml` (errcheck, govet, ineffassign, staticcheck with all checks bar a few ST style rules, unused) in `ci-backend-api` and `ci-backend-other`; `deadcode` in `ci-backend-api` |
| TypeScript (`frontend/`) | The TypeScript compiler in `strict` mode, and the [Rules of Hooks](https://react.dev/reference/rules/rules-of-hooks) | `npm run typecheck` (`tsc --noEmit`) and `npm run lint` (ESLint, `react-hooks/rules-of-hooks` is an error) in `ci-frontend` |
| TypeScript (`worker/`, `worker-apns/`) | The TypeScript compiler in `strict` mode | `npm run typecheck` in `ci-relay` |
| Shell (`scripts/`) | [ShellCheck](https://www.shellcheck.net/)'s rules | `sh -n` or `bash -n` per shebang, and `shellcheck scripts/*.sh`, in `ci-scripts` |

Beyond what the tools check: keep to the comment density and naming of the file you are
editing, and follow the `ponytail` rules in [AGENTS.md](AGENTS.md): standard library first,
shortest working diff.

## Every PR Must Pass Hostile AI Code Review

Beyond CI, every pull request gets an adversarial review pass. This is a
required gate, not a suggestion, and it exists because ordinary review has a
known failure mode: the reviewer shares the author's mental model and agrees
with the blind spot. That failure gets worse, not better, when both the author
and the reviewer are agreeable LLMs.

**What you do as the contributor:** run at least one adversarial review skill
against your own diff *before* you open the PR, address the findings, and paste
the surviving findings — the ones you decided not to fix — into the PR
description with your reasoning. A PR that says "hostile review found nothing"
gets read with more suspicion than one that lists three findings and argues two
of them down.

**What the maintainer does:** runs an independent hostile pass. Findings at
BLOCK severity stop the merge until they are fixed or the reasoning is written
down in the thread.

**Answering a hostile finding.** The finding is a claim about the code. Verify
it before you act on it — hostile reviewers are wrong sometimes, and
implementing a wrong suggestion politely is worse than pushing back. Three valid
answers: fix it; show with evidence that it is not real; or accept it as a known
limitation and document it where a user will see it. "Good catch, will address
later" is not one of them.

## Adversarial Review Skills

These are Claude Code skills. If you use another agent, the prompts still work
as instructions — the value is in the persona, not the harness.

| Skill | Use it for |
|---|---|
| `hostile-review` | The main gate. A senior engineer who hates what you built, output as severity-ranked criticisms with concrete fixes. Works on code, plans, and designs — run it on the design *before* you write the code. |
| `adversarial-reviewer` | Three fixed personas — Saboteur (how this breaks in production), New Hire (can anyone maintain this), Security Auditor (OWASP-informed). Each must find at least one issue, so no persona can rubber-stamp. Verdict is BLOCK / CONCERNS / CLEAN. |
| `security-audit` | Required for anything touching auth, sessions, crypto, input parsing, rate limiting, or trust boundaries. Hunts exploitable issues, not theoretical ones. |
| `ponytail-review` | Over-engineering only: what to delete, which dependency is unnecessary, which abstraction is speculative. Run it on any diff that grew while you wrote it. |
| `/code-review` | The maintainer's working-diff review. `/code-review ultra` launches a multi-agent cloud review of the branch or a GitHub PR. |

How to pick:

- **Any PR:** `hostile-review` on the diff. Minimum bar.
- **Touching security-sensitive code** ([the list](SECURITY.md#examples-of-security-sensitive-code)):
  `hostile-review` **and** `security-audit`.
- **New feature or new dependency:** add `adversarial-reviewer` and
  `ponytail-review`. The Saboteur persona and the delete-it pass catch different
  things.
- **Design or plan, before implementation:** `hostile-review` on the plan. Much
  cheaper than finding out after the code exists.

Two rules on using them:

1. **Feed the reviewer the real diff and the real context**, including
   `AGENTS.md` and the relevant `SECURITY.md` section. A reviewer that cannot
   see the trust boundary cannot tell you that you crossed it.
2. **Hostility points at code, never at people.** These skills are instructed to
   be harsh about the work. That is in bounds. Pasting output that attacks a
   person is a [Code of Conduct](CODE_OF_CONDUCT.md#hostile-reviews-are-about-code-never-people)
   violation, and running the skill does not launder it.

## Security Trade-Offs, and When a Feature Gets Rejected

**A new feature may be rejected outright if it weakens the user contract.** Not
"merged with a TODO" — rejected. A working, well-tested, wanted feature can
still be the wrong feature for this project.

### Rules a feature must satisfy

1. **Secure by default.** If there is a safe mode and a convenient mode, the
   safe one is the default and the convenient one is an explicit opt-in the
   user performs knowingly. Never the reverse, never "most people want the easy
   one."
2. **Fail closed.** Missing configuration, a half-set pair of settings, or an
   unreachable dependency produces a refusal with a readable error and a
   remediation step — not a quiet downgrade.
3. **The trade-off is named in the PR.** In your own words: what a user gives
   up, who can now see or do what they could not before, and what the worst
   realistic case is. A trade-off you cannot state plainly is one you have not
   finished understanding.
4. **The trade-off is signposted where the user reads it**, in three places as
   applicable:
   - **README.md** — one clear sentence on the feature bullet, so it is visible
     while deciding to use the feature.
   - **SECURITY.md** — the full explanation under *Known Limitations & Trust
     Boundaries*, naming the cost explicitly.
   - **The UI or `.env.example`** — at the point of choice, if the user selects
     it at runtime.

   The model for this is the PGP key-custody wording: Client-Protected vs
   Server-Protected, each with its costs stated flatly, including the sentence
   "this is **not** end-to-end encryption." Aim for that. Write what the user
   loses, not a reassurance.
5. **New attack surface is justified.** A new dependency, a new outbound network
   call, a new stored secret, a new endpoint, or a new file in
   `/kypost/private` each need a paragraph on why it is necessary and what it
   can reach. Dependencies that parse hostile input (MIME, vCard, OpenPGP, HTML)
   get the highest scrutiny — prefer the standard library, then an
   already-present dependency, then nothing.
6. **The blast radius is bounded and stated.** If it goes wrong, say what is
   reachable: one message, one user, or the instance.

### Rejected on principle

- Anything that archives, deletes, or moves mail without an explicit human
  action for that message.
- Any trust decision derived from a classifier label.
- Convenience defaults that silently disable a protection — trusting forwarded
  headers from any peer, a default bind address, downgrading to cleartext when
  a certificate is missing, `unsafe-inline` in the CSP.
- Telemetry, analytics, crash reporting, or any phone-home. Self-hosted means
  the instance talks to the user's mail server, their model, and the push relay
  they configured. Nothing else.
- Sending mail content, subjects, or credentials to a third-party service that
  the user did not explicitly configure — including AI services.
- Weakening a gate to make CI or a review pass.
- A convenience feature whose security cost cannot be explained to a
  non-expert user in two sentences. If it cannot be explained, it cannot be
  consented to.

### If your trade-off is legitimate

Plenty are. The server-held pickup-link fallback is a real security downgrade
and it ships, because reaching a recipient without a key is worth it to some
senders, it is off until the sender enables it, and Compose names the cost
("server-held, 7 days") at the point of choice. That is the standard: not "no
trade-offs," but **no unmarked trade-offs, and never as the default.**

## Documentation: The DOX Chain

`AGENTS.md` files are binding contracts for their subtrees. Before editing,
walk from the repository root to each file you intend to touch and read every
`AGENTS.md` on the way. After editing, update the closest owning `AGENTS.md` if
your change affected purpose, scope, contracts, workflows, inputs/outputs,
constraints, or side effects — and refresh any affected Child DOX Index.

Read the DOX section of the root [AGENTS.md](AGENTS.md) in the session you are
working in. Do not work from memory of it.

## Commits, Branches, and PRs

- Branch off `main`. Name it for the work: `fix/draft-expiry-bounds`,
  `feat/carddav-groups`.
- Conventional Commits for the subject: `fix:`, `feat:`, `docs:`, `refactor:`,
  `test:`, `chore:`. Subject ≤ 50 characters, imperative mood.
- The body explains **why**, not what — the diff already says what. Skip the
  body when the why is obvious from the subject.
- Include the AI attribution trailer where it applies.
- One logical change per PR. A security fix and a refactor in one diff is two
  PRs, because the refactor will be reviewed less carefully than it should be.
- Link the issue the PR closes.

## PR Checklist

Paste this into your PR description. The human fills the human statements and
attestation; an agent may record its checks separately. CI and adversarial
review remain mandatory merge gates above, not boxes a contributor can certify.

```markdown
### What and why


### AI involvement
- Level: None / Assisted / Generated / Agentic
- Tools:

### Human statements
- Trust boundary in my own words (required for security-sensitive Generated/Agentic changes; otherwise explain why not applicable):
- What I verified myself:
- [ ] I accept responsibility for this contribution and its documented trade-offs.

### Validation
- Contributor/agent checks, with who ran them and their results:
- New-logic and attack-path coverage:
- CI and independent review evidence for the current head:
- DOX pass — updated docs/indexes, or why unchanged:

### Adversarial review findings
<!-- Skills run, and every finding not fixed, with your reasoning. -->

### Security
- Defaults and refusal on missing or partial configuration:
- Trade-off introduced (if any), in one sentence:
- Documented in: README.md / SECURITY.md / UI / .env.example / n-a
- Mail actions require explicit user intent; classifier labels grant no trust — explain any affected path:
- New dependencies / network calls / stored secrets, and why:
```

## Licence

KyPost is licensed under the MIT License. By
contributing, you agree that your contribution is licensed under the same
terms, and that you have the right to submit it — including the right to submit
anything an AI tool produced on your behalf.
