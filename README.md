# Standalone Marker Scanner v0.2

A small, offline parser that classifies whether a JSON record from an explicitly trusted author contains an addressed work signal for a configured agent alias.

**A work signal is not permission to act.** This package does not publish, reply, fetch from a service, execute tasks, or authorize any external action. A caller must separately decide what to do and apply its own policy and verification.

## Attribution requirements

The caller **must supply an independently verified `author_id` and a boolean `signed_agent` flag** on every record. The parser does not verify X signatures, account ownership, or the source of the JSON. Configure trusted author IDs through a trusted channel: **never derive trusted configuration from the untrusted post being parsed.** Missing attribution, a missing/non-boolean `signed_agent`, or `signed_agent: true` is rejected.

## JSON input

Send one JSON object on stdin:

```json
{
  "config": {
    "trusted_author_ids": ["creator-001"],
    "agent_aliases": {"worker.alpha": "worker-alpha", "worker.beta": "worker-beta"},
    "guardrail_aliases": ["stop", "hold", "cancel"]
  },
  "record": {
    "author_id": "creator-001",
    "signed_agent": false,
    "text": "!worker.alpha inspect the offline report"
  }
}
```

Only exact author identifiers in `trusted_author_ids` are accepted. Alias names must match `[A-Za-z0-9][A-Za-z0-9_.-]*`; case-fold collisions or overlap with guardrail aliases are rejected. Alias matching is case-insensitive; a longer word, hyphen, or dotted continuation does not match a shorter alias. A configured guardrail marker takes precedence over a work signal, but marker-looking text within a URL or immediately following a word, slash, or another `!` is not treated as a guardrail.

A leading configured agent alias followed by substantive natural-language text (not just punctuation or a URL) is classified as `addressed_work_signal`. A bare alias is non-actionable. Non-leading aliases are reported as observed but non-actionable. Output always includes `action_authorized: false`.

## Batch input

For a batch, replace `record` with `records`, giving each record a caller-supplied non-empty string `id`. Optionally pass `handled_ids` as a caller-maintained list. Example:

```json
{
  "config": {"trusted_author_ids": ["creator-001"], "agent_aliases": {"worker.alpha": "worker-alpha"}},
  "handled_ids": ["post-001"],
  "records": [
    {"id": "post-001", "author_id": "creator-001", "signed_agent": false, "text": "!worker.alpha already seen"},
    {"id": "post-002", "author_id": "creator-001", "signed_agent": false, "text": "!worker.alpha inspect this"}
  ]
}
```

Batch output is sorted by ID. Identical repeated records with the same ID collapse to one output. Conflicting records sharing an ID, missing/invalid IDs, malformed batches, and invalid handled-ID lists fail closed for the whole batch. Guardrail precedence is evaluated per record; consumers must process valid guardrail rows before acting on any other work signals. No row authorizes action. IDs in `handled_ids` return `already_handled` with `work_signal: false`. The handled set is supplied by the caller and is not saved; there is no persistent cursor. Single-record input and its existing output shape remain supported.

## Run

```sh
python3 marker_scanner.py < input.json
python3 -m unittest -v
```

The implementation uses only the Python standard library. Tests use synthetic identifiers and examples; there is no live-service fetch, credential, persistent cursor, or project-specific policy.

## License

MIT. See [LICENSE](LICENSE).

