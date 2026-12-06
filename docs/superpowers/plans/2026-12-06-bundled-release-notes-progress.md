# Release-notes implementation progress

- Approved: bundled manual notes, automatic once per upgrade with menu reopening,
  full-width banner and matching navy dialog. Visual reference is banner-v3 in
  the conversation’s local visualisation workspace.
- Baselines: backend `a872d80`, UI `956f33c`; both clean before this feature.
- Backend agent: `/root/implement_release_notes_backend`, owns loader/endpoint,
  package metadata, OpenAPI and focused backend tests. No data-file ownership.
- UI agent: `/root/implement_release_notes_ui`, owns modal/controller/types,
  TopBar integration, locale wrappers and UI tests. No backend ownership.
- Root: approved spec/plan, optimized WebP banner (50,250 bytes), authored data
  (40 Repeater PRs, 22 Core PRs plus local dashboard/CRC work), maintainer docs.
- Ruling: use parallel owned-file tasks against the fixed JSON contract; integrate
  and perform whole-feature review in the parent. No agent commits/pushes/deploys.
- Ruling: read the raw installed package version for announcement eligibility;
  do not strip local/dev/prerelease identifiers and accidentally announce stable
  notes for a development build.
- Review corrected bootstrap readiness (radioConfig remains pending) and detection
  of existing backdrop-only modals. Both have regression coverage; final review
  found no outstanding actionable issues.
- UI source committed locally as `2eca21d`; 643 tests passed, including 30 new
  focused tests. Type checking and generated API freshness checks passed.
- Backend full suite: 3519 passed, 8 skipped, 24 subtests passed against published
  Core 1.1.4. Authenticated real-HTTP methods, strict version eligibility, malformed
  notes, OpenAPI and offline behavior verified. Source hooks passed.
- Production bundle records clean UI source `2eca21dbd911ea362ea62d8dc8b407cffa83bb2a`:
  80 generated files verified. Packaging suite: 24 passed. Installed the built
  test wheel into an isolated target and verified its full asset inventory and
  bundled notes. The fixture wheel is not a release artifact.
- Browser checks used synthetic local APIs without radio access: automatic stable
  announcement, persistent dismissal after refresh, manual menu reopening, EN/DE,
  desktop/390px/320px layout, full 64-entry changelog scrolling, fixed reachable
  footer, Escape and focus return. Also exercised the installed-wheel dashboard.
- No GitHub publication or deployment performed.
