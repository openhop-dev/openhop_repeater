# Maintaining “What’s new”

The popup reads `repeater/release_notes.json`, which ships with the Python package.
It works without GitHub access. Edit that one file when preparing a release;
building only the frontend does not change the release content.

1. Set `id` to a new release identifier (for example `repeater-1.1.5`), `version`
   to the final Repeater version, and `core_version` to the included Core version.
2. Update the English and German `content` entries. Keep the summary and highlights
   short; place smaller fixes in `fixes` and the complete changelog in `changes`.
   Original PR titles and contributor handles may remain in their source language.
3. Confirm contributor handles and links against the merged changes. Add each
   person once, including relevant Core contributors when crediting a Core update.
4. Use GitHub HTTPS links for PRs, contributors and the full changelog. The dialog
   renders plain text and links, not executable HTML or Markdown.
5. Run the release-notes tests, OpenAPI checks and packaging tests. Confirm the
   JSON is present in the built wheel, along with the matching compiled UI.

The authenticated read-only endpoint is `GET /api/update/release_notes`.
It reports the actual installed version and whether the notes match it. Matching
stable releases can open automatically once per release ID in each browser;
dismissing the dialog records that ID in browser preferences. Clearing browser
storage makes the notes eligible to appear again.

Use **What’s new** in the user menu to reopen the dialog. Development builds and
builds with a different version can preview the bundled content manually; the
preview label distinguishes it from notes for the installed release. Missing or
malformed notes never block the repeater or its dashboard.

The reusable banner belongs to the standalone RepeaterUI source. Rebuild and
verify the [bundled frontend](frontend-packaging.md) whenever that source changes.
