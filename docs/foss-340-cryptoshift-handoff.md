# FOSS-340: CryptoShift inventory handoff

## Decision

CryptoMap exposes an opt-in `shift-contract` feature with a versioned `ShiftInventoryV1` transport DTO and a closed JSON Schema at [`crates/cryptomap/schemas/shift-inventory-v1.json`](../crates/cryptomap/schemas/shift-inventory-v1.json). The DTO is independent of CryptoShift's implementation and uses CryptoMap's stable identifier newtypes for assets, observations, evidence, scopes, runs, and relationships.

This is a source-fact interchange contract. CryptoMap does not assess PQC exposure, infer algorithm weakness, recommend replacements, choose a plan, or authenticate a producer. Snapshot projection and ChangeSet exchange are separate follow-on capabilities.

## Contract and compatibility

- `schema_version`, `identity_version`, and `normalization_version` are explicit and currently equal `1`. `schema_version` changes when the wire shape or closed enum set changes; `identity_version` changes when stable asset identity semantics change; `normalization_version` changes when the canonical profile token or parameter rules change. A consumer rejects unrecognized versions; it must not reinterpret old data silently.
- In v1, known family/profile strings are opaque, case-sensitive tokens emitted by the producer's normalization rules. Their spelling alone does not imply aliases, cryptographic strength, or policy. Parameters are explicit key/value pairs; consumers must not invent omitted defaults. Unsupported and unknown values retain their separate state and reason/source metadata.
- The handoff carries the source `SnapshotId`, per-scope requested sources and completeness, typed assets and facts, evidence, relationships, and safe diagnostics.
- Each requested source has at least one completeness outcome. Partial, failed, uninspected, and unsupported outcomes require a reason code.
- A source locator on evidence must match a requested source with a completeness row for the same run and scope. Located evidence cannot refer to a source that run marked failed or uninspected.
- Known, unknown, unsupported, and not-applicable values remain distinct. Configured and negotiated protocol facts are separate. Library capability and dependency presence do not assert runtime algorithm use.
- Nullable metadata may be omitted or set to `null` on input; canonical Rust serialization emits `null`. Conditional fields remain required when their state needs them, including reasons for incomplete sources and inference rules for inferred evidence.
- Contract identifiers are limited to 512 UTF-8 bytes and may not have surrounding whitespace or control characters. JSON Schema `maxLength` counts characters, so Rust applies the byte limit as an additional check.
- Timestamps use uppercase `T` and `Z` with whole or fractional seconds and either `Z` or a numeric offset. They are limited to 20–40 ASCII bytes, and Rust validates calendar dates and clock ranges.
- Every list has a canonical order. A consumer calls `validate()` before using or forwarding decoded data. Serde output for a valid DTO uses struct field order and ordered maps; the integration test compares bytes from separately constructed, semantically equal DTOs.
- This feature is opt-in and the crate is still pre-1.0. The wire version fields provide explicit format boundaries; they do not imply a stable Rust API commitment beyond the repository compatibility policy.

The canonical sample exchange is [`shift-inventory-v1.json`](../crates/cryptomap/tests/fixtures/shift-inventory-v1.json). The feature-gated [`shift_handoff` example](../crates/cryptomap/examples/shift_handoff.rs) constructs and validates a minimal complete scope using only CryptoMap's public API; integration tests validate the fixture, nullable omissions, and invalid payloads against the checked-in Draft 2020-12 schema.

## Security and data handling

`ShiftInventoryV1::validate()` checks supported versions, canonical ordering, digest representation, timestamps, completeness reasons, evidence classification, fact/asset agreement, and internal references. It does not verify that a snapshot exists, that a producer is CryptoMap, or that a caller may disclose a source locator. A downstream caller must verify source identity and scope under its own trust policy.

The snapshot and source SHA-256 values bind content only. They are not signatures, identities, freshness proofs, or authorization. Never include private-key bytes. Source locators and tenant identifiers may be sensitive and require caller authorization before export. Partial, failed, uninspected, and unsupported sources remain explicit; absence in those states is not evidence of removal.

## Tests and rollout

The public integration tests cover the golden fixture, deterministic serialization, all fact and asset kinds, unknown and unsupported values, multiple collectors and scopes, partial completeness, configured versus negotiated protocols, and negative validation cases. The initial contract tests were run before implementation and failed because the public API and schema were absent; after implementation the same test target passed on Rust 1.85.

Run the focused consumer checks from the workspace root:

```sh
cargo +1.85.0 test --locked -p cryptomap --features shift-contract --test shift_contract
cargo +1.85.0 check --locked -p cryptomap --features shift-contract --example shift_handoff
```

The feature has no runtime side effects and is disabled by default. Rollback is to disable `shift-contract` or revert the issue-specific change; no stored or remote state is changed by this transport layer.

## Architecture record

The repository has no dedicated ADR directory. This issue-scoped document is placed in the existing `docs/` directory and serves as both the functional contract guide and the lightweight decision record. The schema lives beside the `cryptomap` crate because it is part of that crate's public transport contract and package artifact.
