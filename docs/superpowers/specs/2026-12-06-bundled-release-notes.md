# Bundled “What’s new” dialog

Approved in conversation: show automatically once after an upgrade, offer a user-menu entry to reopen, bundle manually maintained notes with each release, and use the approved branded mockup. The banner fills the desktop dialog width; the dialog uses the artwork’s dark navy (`#020711`).

## Approach

The user selected bundled notes over fetching/caching GitHub releases. One backend JSON file is the release authoring source and is included in distributions. An authenticated, read-only endpoint returns that file with the actual installed version and whether it matches. The UI renders structured text using Vue, without HTML/Markdown execution or remote avatars. No new runtime dependencies or runtime network services.

## Contract

`GET /api/update/release_notes` returns `{success:true, installed:string, applicable:boolean, release:ReleaseNotes|null}`. OPTIONS is supported; other methods are rejected. Existing API authentication applies. Missing/malformed notes return `release:null` and never obstruct startup.

`ReleaseNotes` is `{schema_version:1,id:string,version:string,core_version:string,content:{en:ReleaseContent,de:ReleaseContent},contributors:Array<{login:string,url:string}>,changelog_url:string}`.

`ReleaseContent` is `{summary:string,highlights:Array<{id:string,title:string,description:string}>,fixes:string[],changes:Array<{text:string,url?:string}>,thanks:string}`. Highlight IDs are `languages`, `mobile`, `radio`, `features` (unknown IDs use a generic icon). Contributor and change links are optional external GitHub HTTPS links; unsafe URLs are rendered as plain text. English is the fallback. Release text is authored in both languages, never translated by guessing keys.

`applicable` is true only when the actual installed stable version equals the notes’ version (normalizing an optional `v`). A dev/other version may view the bundled notes manually with an explicit preview label, but never receives an automatic announcement for mismatched notes.

## Behaviour

- After authenticated startup completes, request the notes once per installed version. No requests from login/setup or for each stats poll.
- For applicable unseen release IDs, open once; dismissing with Got it, close or Escape stores that ID as seen in existing browser preferences. Blocked storage must not break the app or repeat within the session.
- Wait for any existing modal to close before automatic opening; no competing focus traps or polling loop. A temporary observer while an announcement is pending is acceptable and must be disconnected afterwards/unmounted.
- A “What’s new” user-menu item reopens the dialog. Missing endpoint/notes has a small localized empty/error state; no startup toast.
- Focus trapping/restoration and Escape use the existing dialog helper. Bound the dialog to the visual viewport, scroll its content, keep dismissal reachable, wrap long contributor names and provide 44px touch targets.
- Use the approved reusable banner, with no version/text baked into it. All image/content ships locally. Lazy-load the dialog so the artwork is fetched when needed.
- Initial notes describe upcoming Repeater 1.1.5 / Core 1.1.4. Credits and change URLs must derive from actual merged history, not mockup placeholders. This does not create a tag or publish anything.

## Validation and release process

Test unseen/seen behaviour, version mismatch, blocked storage, existing-modal deferral, late/failed loads, safe text/links, locale changes and dismissal. Test endpoint method/auth boundaries and notes packaging in a real wheel. Run UI/backend suites, type-check, contracts, production build and a synthetic browser check. Commit UI source before rebundling its production output into Repeater. Publishing and deployment remain user-controlled.
