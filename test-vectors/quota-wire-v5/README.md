# Quota wire v5: pools the provider doesn't measure

Synthetic identities only, and a fixed clock. Every file is the exact `usage.get` reply of
the module's handler, driven by a stub provider through the real Registry.

Some accounts have an allowance for which the provider reports no usage, for example
Antigravity sign-ins of a company. Such a pool is in `usage.unmeteredPools` with `id`,
`title`, `charge` and `modelScope`. It is neither 0% nor 100% used. The entry is a normal
reading: it has no `errorClass` and may have no window at all.

`usage-get-unmetered.json` has two accounts of one provider. The first has two unmetered
pools and no window: `included` (the account has an allowance, its use is unknown) and
`pay_as_you_go` (every request costs money beyond the plan). The second has a measured
window, as before.

`usage-get-unknown-charge.json` has a `charge` value that no reader knows. It must decode,
and it means the same as `pay_as_you_go`, the cautious side.

Regenerate with:
`INSULA_WRITE_VECTORS=1 cargo test -p quota-module --bin ck-insula committed_quota_wire_v5_vectors_match`

v1 to v4 remain as they are. Consumers may verify SHA256SUMS with `shasum -a 256 -c SHA256SUMS`.
