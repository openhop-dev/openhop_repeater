# Agent activity history

The MCP page includes an owner-facing history of **agent control requests**.
It is not a packet log, a record of every monitoring read, or proof that a radio
packet reached another device. It belongs to the same optional, manually enabled
MCP feature described in [MCP setup](mcp.md).

## What the owner can see

Each retained entry identifies the verified agent grant and its name at the time
of the request, the native control tool, affected radio/service IDs, a bounded
summary of the requested action or edited field names, and the observed result.
Agent names and IDs are labels, not bearer credentials. Revoking or expiring an
agent token does not erase the activity that was already recorded.

History deliberately excludes raw tool arguments, configuration documents,
connection addresses/passwords/tokens, owner information, coordinates and raw
exception/log text. Control arguments remain subject to the existing strict
schemas and Read-only / Read/write enforcement. Seeing a hardware feature in
capability discovery does not grant permission to operate it.

Successful monitoring reads and topology previews are not recorded. Known
mutators attempted directly by a valid Read-only agent can appear as rejected
requests; the history does not mean they were allowed to change anything.
Unauthenticated requests and arbitrary unknown tool names are not an unbounded
activity feed.

## Read the result, not just the action

- **Applied:** the domain owner reported a live application. This is not
  independent hardware-register or RF verification.
- **Saved:** desired settings were persisted. If `restart_required` is true,
  the running radio/fabric has not been changed by that save.
- **Accepted:** a local operation accepted the request; an advert is not proof
  of remote delivery.
- **Scheduled:** a service restart request was scheduled, not confirmed complete.
- **Rejected:** the request failed authorization or validation before the
  requested mutation was allowed.
- **Failed:** the domain owner explicitly reported failure. Inspect its safe
  error code and independently read relevant current state.
- **Unknown:** the request's final outcome was not established. A timeout,
  cancellation, interrupted process or failed final history confirmation must
  never be treated as permission to retry automatically.

A durable initial request is recorded before an authorized mutation is handed
through. If initial recording is unavailable, that mutation is refused without
silently disabling monitoring. If final history confirmation fails after a
known domain result, the result must retain what is known about persistence or
application. Its optional `activity_id` and `activity_recorded` receipt fields
separate history confirmation from the requested operation. Read fresh state
before deciding what to do next.

## Storage and limits

History is held in a separate private `activity` subdirectory of Repeater's MCP
state directory. It does not change the agent-token database schema, rotate
credentials, replace identities, or write secrets into `config.yaml`.

Retention is capped at **1,000 entries and 30 days**, with pages of at most
50 entries. Expired entries are excluded from reads and pruned on subsequent
writes. This is an operator convenience, not an
immutable or complete forensic audit: old entries can be pruned, an interrupted
request can remain unknown, and a privileged filesystem owner can replace local
state. Keep separately managed backups when historical evidence is required.

The owner Web session can read existing history even while the MCP listener is
disabled. Reading absent history does not initialize a listener, token authority
or activity database. The ordinary YAML gate still controls whether the MCP
page is shown; this does not add a WebUI enable switch.

## Owner API

`GET /api/mcp/activity?limit=20` returns the newest retained entries first.
`limit` is 1–50. When `has_more` is true, pass `next_before_id` as the exclusive
`before_id` on the next request to read older entries. Do not treat it as an
offset or reconstruct missing entries. Retention and new requests can change
which history remains available between page reads.

```json
{
  "success": true,
  "data": {
    "entries": [],
    "has_more": false,
    "next_before_id": null
  }
}
```

Entry timestamps are fractional Unix **seconds**, not milliseconds. `saved`,
`applied` and `scheduled` can be `null`; unknown does not mean false.
The complete field definitions are in the generated OpenAPI contract.

Only the existing **header-authenticated owner Web session** may use this
endpoint. Agent credentials, ordinary API keys, URL/query credentials and
non-GET requests are rejected. Responses are `no-store`; an unavailable or
invalid history store returns an error rather than a false empty success.
