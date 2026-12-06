# Bundled release notes implementation plan

> **For agentic workers:** Use superpowers:executing-plans to implement task-by-task. Independent backend and UI tasks may run in parallel against the fixed contract.

**Goal:** Deliver the approved offline, once-per-release dialog with localized release notes and credits.

**Architecture:** Backend owns one packaged release-notes JSON and an authenticated read-only endpoint. UI owns a small controller/store, a lazy dialog and one user-menu action; the existing update/install flow is unchanged.

**Tech Stack:** Python/CherryPy, Vue/Pinia/Vue I18n, existing focus/preference helpers.

**Spec:** `docs/superpowers/specs/2026-12-06-bundled-release-notes.md`

## Global constraints

No GitHub writes, deployment, live RF operations, new runtime dependencies, generated-JS hand edits or unrelated rewrites. Preserve concurrent changes. Use the exact contract in the spec.

## Review focus

Wrong-version announcements; opening over another modal; repeating when storage is blocked; untrusted text/links; missing notes in installed distributions.

### Task 1 — Packaged data and endpoint

- [ ] Write failing tests for GET/OPTIONS/method rejection, exact stable matching, mismatch/dev, missing/malformed resource, authenticated HTTP routing and wheel resource inclusion.
- [ ] Add a focused resource loader (`repeater/release_notes.py`), endpoint in `repeater/web/update_endpoints.py`, package-data declaration and OpenAPI schema/path. Use `repeater/release_notes.json` as the sole data file; root authors release content.
- [ ] Run focused tests, formatting and OpenAPI contract checks. No live network dependency.

### Task 2 — Dialog and lifecycle

- [ ] Write failing component/controller tests for unseen/seen/preview, blocked storage, delayed other dialog, safe rendering, language switching and focus restoration.
- [ ] Add `src/types/releaseNotes.ts`, a focused store/controller, `src/components/modals/ReleaseNotesModal.vue` and a lazy-loaded menu integration in TopBar. Keep wrappers under a new `releaseNotes` namespace in the existing base locale files. Root supplies `src/assets/release-notes-banner.png`.
- [ ] Run focused tests and type-check; report changed-file lint against baseline.

### Task 3 — Content and integration

- [ ] Root authors English/German highlights/fixes and full change/credit lists from Repeater 1.1.4..HEAD, Core 1.1.3..1.1.4 and the UI work. Add brief maintainer instructions for updating the one JSON file.
- [ ] Review both implementations, run full suites/contract/package checks, and inspect production modal in synthetic browser at phone and desktop sizes.
- [ ] Commit UI source locally, build complete production output into Repeater, verify provenance and actual installed wheel inventory, then commit backend/data/bundle locally. Record any remaining limitations; publish nothing.
