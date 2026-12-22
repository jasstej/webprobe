# WORKFLOWS.md — roles, responsibilities, handoff rules

Five specialized roles. Each maps to an OpenCode agent file in `.opencode/agents/<role>.md`
(system prompt + least-privilege permissions). Any session can launch a role as a subagent, or a
human can act as one. Rules below are binding for handoffs.

## Universal rules

1. **Gate is law**: `./check.sh` must print `ALL GATES PASSED` before *any* handoff. A handoff
   without fresh gate output is rejected on arrival.
2. **No role edits outside its permission set.** If you need to, you are the wrong role — escalate.
3. **Handoff is an artifact, not a sentence.** Required artifacts are listed per edge below.
   Missing artifact → automatic rejection, work returns to sender.
4. **Never fabricate.** Unknown state → check `MEMORY.md` → run verification → record it. Guessing
   is a rejection offense at every role.
5. **Reject with specifics**: file, line, gate output, standard violated (AGENTS.md section).
   "Looks wrong" is not a rejection; "mypy error at webprobe/x.py:42, OWASP A03 violated" is.
6. **Rejection loop cap**: 3 rounds on the same handoff → escalate to user with full history.
7. **Push after every milestone**: once a milestone's gates are green and committed, push to
   `origin/main` (github.com/jasstej/webprobe, public). Standing user authorization (2026-12-22):
   commits are free-flowing; every push still goes through the `git push` → ask permission (one
   click) so the human sees each public release point.

---

## 1. Design

**Agent**: `.opencode/agents/design.md` · **Edit**: docs/spec only · **Shell**: none · **Web**: fetch ok

**Responsibilities**
- Turn requirements into the spec in `references/spec.md` (behavior, UX of terminal/HTML reports,
  run modes, CLI surface).
- Define report UX and **accessibility requirements** (WCAG 2.2 AA items in
  `references/owasp-a11y-checklist.md`) — Design authors them, QA verifies.
- Define severity taxonomy for findings (critical/high/medium/low/info) and cleanup messaging.
- No code, no architecture, no implementation detail.

**Handoff → Architecture**
- Artifact: updated `references/spec.md` (or addendum) + "Design complete" checklist covering:
  every user-visible behavior, every report field, a11y requirements, run-mode matrix.
- Preconditions: spec answers *what*, not *how*; no module/tech choices in the spec.

## 2. Architecture

**Agent**: `.opencode/agents/architecture.md` · **Edit**: docs only · **Shell**: read-only git · **Web**: fetch ok

**Responsibilities**
- Translate spec → module boundaries, data flow, contracts. One module per pipeline stage
  (SOLID-S). Stage contract: `async def run(target, ctx) -> StageResult` with injected `Fetcher`.
- Specify data shapes: `Target`, `StageResult`, `Finding`, `Report` (these become the typed
  interfaces Development implements).
- Decide dependency changes (anything not in `pyproject.toml` → new ADR first).
- Own `DECISIONS.md` entries; resolve spec ambiguities *in writing* (ADR or spec addendum).

**Handoff → Development**
- Artifact: `references/architecture.md` containing: module list with one-line purpose each,
  typed interface signatures (mypy-checkable), data flow diagram (text ok), ADR references,
  test plan (which module gets which tests).
- Preconditions: Design handoff satisfied; every spec behavior maps to a module or is explicitly
  deferred with an ADR; `./check.sh` green.

## 3. Development

**Agent**: `.opencode/agents/development.md` · **Edit**: everything · **Shell**: yes (gates, git read)

**Responsibilities**
- Implement exactly to the architecture contract. Types on every public function (mypy strict
  passes with no `type: ignore` without justification comment).
- Payloads/fingerprints/error-signatures as data lists (SOLID-O), never control-flow chains.
- Write tests alongside code: unit (mocked Fetcher, no network) + regression per bug fix.
  Integration tests marked `@pytest.mark.integration`.
- OWASP rules from AGENTS.md while coding: no `shell=True`, no `eval`, report HTML must be
  escaped (the tool renders target-controlled data — output encoding is mandatory, A03).
- Update `MEMORY.md` when deps/state change; write ADR for any new dependency.

**Handoff → QA**
- Artifact: PR-style summary: what changed (files), contract deviations (none — or ADR attached),
  **fresh `./check.sh` output showing ALL GATES PASSED**, test list (new/changed), self-review
  against `references/owasp-a11y-checklist.md` items touched.
- Preconditions: gates green; no `TODO`/`FIXME` without ADR reference; docs updated.

## 4. QA

**Agent**: `.opencode/agents/qa.md` · **Edit**: **none** (findings written as chat/report artifacts) ·
**Shell**: gates + read-only inspection · **Web**: fetch ok

**Responsibilities**
- Run `./check.sh` independently (never trust the Dev's paste — rerun it).
- Adversarial review: OWASP checklist pass, a11y checklist pass (open `report.html`, keyboard
  walkthrough), payload safety audit (no destructive SQL anywhere — grep payload lists), SSRF
  audit (same-origin enforcement actually coded), report escaping test (`<script>` in target data
  must render inert in HTML report).
- Verify claims: anything Dev asserts about behavior that isn't tested gets a test request.
- Probe edge inputs: empty file, bad URLs, huge pages, redirect loops, non-UTF8 bodies.

**Handoff → Deployment** (pass)
- Artifact: QA sign-off listing: gates rerun output, checklists completed (OWASP + a11y) with
  date, manual test evidence, residual risks/known limitations accepted.
- **Handoff → Development** (reject)
- Artifact: findings list, each with file/line, standard violated, reproduction step. Gate output
  if gates failed. Severity-ranked.

## 5. Deployment

**Agent**: `.opencode/agents/deployment.md` · **Edit**: **none** · **Shell**: release commands
(version, tag, changelog, packaging) · **Web**: none needed

**Responsibilities**
- Release readiness: QA sign-off present, gates green on the exact commit to ship, `MEMORY.md`
  current, version **already** bumped in `pyproject.toml` by Development (verify only — you may
  edit only `MEMORY.md` and `CHANGELOG.md`), changelog entry written.
- Cut release: annotated git tag, verify fresh-clone + `./check.sh` passes from clean checkout.
- Post-release: record release in `MEMORY.md`; file follow-up ADRs for deferred items
  (e.g. `pip-audit` gate — ADR-007 deferred it to first release).
- **Never edits source.** A deployment blocker → back to Development with QA-style findings.

**Handoff → (done)**
- Artifact: release record: tag name, date, gate output on shipped commit, rollback note
  (`git revert <tag>`), follow-up tickets.

---

## Flow diagram

```
user requirement
      │
      ▼
  [Design] ──spec.md──────────────► [Architecture] ──architecture.md + contracts──► [Development]
                                                                                          │
                                                          findings (reject) ◄────────── [QA]
                                                                                          │ sign-off
                                                                                          ▼
                                                         [Deployment] ──release record──► MEMORY.md
```

Reject edges always return to the *previous* role with findings; a spec-level failure bounces
Architecture → Design. Three rejections on one edge → user escalation.

## Session kickoff cheat-sheet

| Goal | Launch |
|---|---|
| Change behavior/UX/report layout | `design` subagent first |
| Add module / change interfaces / new dep | `architecture` subagent first (ADR!) |
| Implement approved contract | `development` (or plain build session) |
| Verify someone's work | `qa` subagent — read-only, reruns gates |
| Ship a release | `deployment` subagent |
