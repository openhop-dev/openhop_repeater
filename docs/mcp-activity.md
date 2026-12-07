# MCP activity history

The MCP page's **Agent activity** panel covers incoming MCP HTTP requests,
including ordinary reads. It is part of the same optional, manually enabled
feature described in [MCP setup](mcp.md). It is request metadata, not a capture
of network packets, returned monitoring data, or radio delivery.

## What appears

When recording is available, each request reaching the native HTTP edge has
its own retained entry; reads are not sampled or combined:

- **Read:** monitoring tools and radio-change previews.
- **Control:** settings, radio/fabric changes, adverts and restart requests.
- **Protocol:** discovery, initialization, tool listings, notifications and other
  recognized protocol methods, including unsupported or rejected requests.
- **Transport:** HTTP requests rejected before protocol classification, browser
  preflights and unsupported HTTP methods.

An SDK's internal tool lookup does not create another request entry. A client's
actual discovery/listing requests do. Unknown method/tool names use fixed labels,
not the client's arbitrary text. A body beyond the small classification budget
can retain a neutral HTTP label instead of a guessed operation.

Verified entries identify the dedicated agent grant and its name at verification.
A request without verified authority is explicitly an **Unverified client**;
client-supplied names, IDs or initialization metadata are never identity evidence.
Early peer/policy rejections do not read credentials or bodies just to improve
the label. Verification of a grant does not mean a request was authorized.
Revoking or expiring a token does not erase already retained history.

History excludes raw arguments/results, request IDs, headers, URLs/paths,
connection addresses, passwords/tokens, owner information, coordinates, private
query filters and exception/log text. Controls retain only bounded safe action,
field and target labels. Existing schemas and Read-only / Read/write enforcement
are unchanged; a preview or advertised capability never grants write permission.

## Results

- **Completed:** the read/protocol request returned a successful result, not that
  a configuration was saved or applied. Returned telemetry can still report its
  own unavailable or unknown measurements.
- **Applied:** the domain owner reported live application. This is not independent
  hardware-register or RF verification.
- **Saved:** desired settings were persisted. A restart-required save does not
  establish that the running radio/fabric changed.
- **Accepted:** transport acknowledgment for a notification, or local acceptance
  of a control. Acknowledgment is not proof a notification handler ran; an advert's
  local acceptance is not proof of remote delivery.
- **Scheduled:** a restart was scheduled, not confirmed complete.
- **Rejected:** authorization, policy or validation refused the request.
- **Failed:** an observed request or domain operation failed. A successful HTTP
  status alone does not turn a tool-error result into Completed.
- **Unknown:** no confirmed final outcome. A timeout, cancellation or interrupted
  write is not permission to retry a control automatically.

A request that uses its whole `request_timeout_seconds` is recorded with error
code `request_timeout`: Failed for a read or protocol request, Unknown for a
control, because an interrupted control may already have been applied. The final
record has a short bounded allowance after the deadline, so a timeout is not by
itself a recording failure.

Targets name what a validated call acted on. Identifiers supplied by a call that
is rejected for scope, argument shape or validation are not kept as targets, and
a value shaped like an agent token is never recorded as a target.

Saved/Applied/Scheduled flags describe controls only. Null means unknown, not
false. A known saved/applied domain result is preserved even when response
forwarding or final history confirmation fails.

A verified, durable request refinement must commit **before** control handoff.
A missing/pruned row or recording failure refuses the control. Monitoring and
protocol operations remain usable when history alone is unavailable; they do
not silently become confirmed recordings.

## SD-friendly recording and power loss

With the listener running, entries appear immediately in a bounded memory buffer.
**History: Pending save** means that the displayed metadata has not yet been
confirmed on disk. Distinct requests are never sampled or combined; only one
request's own metadata updates are folded together before saving.

The writer saves a batch when its oldest pending change reaches about **30
seconds**, when 64 rows are ready, for an authorized control's exact-row durability
barrier, and during orderly shutdown. Idle timers do not write. The buffer holds
at most 256 active/dirty requests, with bounded metadata per entry and one writer.
Token creation/revocation, authorization and configuration persistence keep their
existing durability. SQLite synchronization is not weakened and WAL is not enabled.

Power loss or abrupt process termination can lose unsaved activity, including a
pending final control outcome. The verified initial control attempt must already
be durable before its change starts. Thirty seconds is a healthy flush target,
not a hard loss bound: slow storage, retries or an interrupted shutdown can extend
the unsaved interval. Health reports pending count, oldest pending age and a fixed
failure reason; normal pending entries are not recording gaps.

IDs come from durably reserved blocks so a restart cannot reuse an ID that was
shown for a lost pending row. Gaps between IDs are therefore intentional, not a
count of missing requests. A changed buffer generation invalidates cached pending
pages and cursors. Space retention limits do not establish SD-card lifetime or
physical NAND write volume.

## Recording failures and bounds

Responses include `X-OpenHop-MCP-Activity-Recorded: true|false` and
`X-OpenHop-MCP-Activity-State: pending|durable|uncertain|unavailable`.
`false` with `pending` is normal: the request is visible in memory but not yet
confirmed durable. It is not a failed tool call. Controls can also return
`activity_id` and `activity_recorded` receipt fields without replacing their known
domain result. These confirmations are not proof the client received a response.

Final bounded metadata is captured in memory before waiting for recording
workers. Worker overload or an exhausted response budget can therefore leave a
known outcome pending, but does not discard it; the lifetime writer can still
save it later. If even memory capture fails, the closed request releases its
admission without inventing a final outcome. Its durable initial control attempt
can remain Unknown. Dirty or uncertain snapshots stay writer-owned until they
are reconciled, and other genuinely active controls remain protected.

The owner page includes `recording` metadata: current writer availability when
buffered (otherwise the last observed confirmation), a saturating `unconfirmed_requests`
count, and `basis: current-listener`. Missing admission, storage failure or an
unconfirmed final capture increments the count; accepted pending entries do not.
The UI warns rather than treating
an empty page with observed failures as proof of no traffic. A later successful
recording does not erase the warning count. This metadata is in memory and resets
with the listener; it does not reconstruct gaps from earlier listener lifetimes.

History uses separate private state under the MCP `activity` directory. It does
not change the token database schema, rotate credentials, replace identities or
write secrets to YAML. `storage.storage_dir` itself may be reached through a
symbolic link (for example to another volume). The `mcp` and `mcp/activity`
directories and the files inside them may not be links. Retention remains
**1,000 entries and 30 days**, newest
first. Reads exclude expired entries; later writes prune them. Frequent reads can
therefore age older controls out of the retained window.

History admission and a control's durable barrier run on their own bounded
workers, separate from token verification. Request noise or slow history storage
can leave history unconfirmed, but cannot make a valid token fail. Finite workers, finite disk and deadlines cannot promise
lossless recording under unlimited traffic, storage failure or process
interruption. Requests rejected by
the network/HTTP parser before reaching the application are outside this view.
An interrupted attempt can remain Unknown; a privileged filesystem owner can
replace local state. This is bounded operator history, not an immutable forensic
audit. Keep separately managed backups when long-term evidence is required.

## Owner API and panel

`GET /api/mcp/activity?limit=20` returns existing retained and pending entries. It
never flushes or starts a writer. `limit` is
1–50. Pass `next_before_id` as the exclusive `before_id` when `has_more` is true;
it is not an offset. Retention can change between pages.

```json
{
  "success": true,
  "data": {
    "entries": [],
    "has_more": false,
    "next_before_id": null,
    "recording": {
      "available": null,
      "unconfirmed_requests": 0,
      "basis": "current-listener"
    }
  }
}
```

Entries add `kind`, `actor_verified` and `recording_state` to fixed operation labels, safe grant
metadata, timestamps and nullable outcomes. Timestamps are fractional Unix
**seconds**, not milliseconds. The exact contract is in OpenAPI.

Only a header-authenticated owner Web session may read this GET/no-store endpoint.
Agent tokens, ordinary API keys, URL/query credentials and non-GET requests do not
gain owner authority. Existing history remains readable while the listener is
disabled, without initializing/repairing/pruning a database or loading the SDK.
Invalid/unavailable stored history returns an error, never a false empty success.

The manually enabled MCP page retains lazy loading, 20-row replacement pagination
and explicit Refresh. A failed refresh labels any retained rows as the last
verified page. There is no WebUI enable switch or background activity polling.
