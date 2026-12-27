# Scoped shared-item references (v1)

`samples.json` records `credential.list_scoped` replies and `auth.watch_scoped`
notices from two isolated test stores, `a` and `b`. They start unpaired, then
pass the stores' actual outgoing sync lists directly to the receiver, without
sending or authenticating a hub envelope.
The home sign-in is saved on `a`; `b` stores the home description as a remote
copy. The recordings contain no sync lists, raw sync item IDs or credential
material.

The test checks the live references against SHA-256 of the current backing or
the home and credential IDs before recording. Static item IDs are random, so
the recorder replaces their `same_key` values with distinct 32-digit hex
aliases and normalizes any `view` that includes them. Equality and differences
are preserved across both stores and the watch. Login references are not
normalized. Row incarnations are fixed in the test stores, and the watch epoch
is normalized to zeros. The watch sends only digests, not credential rows.

The cases show the unpaired seed, the change when a reference first becomes
visible, a local-only row, read/list reach versus sign-only reach, a version
bump of the same item, replacement by the owner and by the other computer,
different in-use items in a same-name conflict, and a home and remote sign-in.

Regenerate on the build server with:

```sh
CK_EMIT_SAME_KEY_VECTORS=1 cargo test --locked -p claustrum-daemon \
  --features credentials-core/test-support --lib same_key_scoped_two_store_recordings
```

Return `samples.json` and `SHA256SUMS` from the build job. Review the diff;
never copy sync payloads or unnormalized static item IDs into the recordings.
