# Cryptomap compatibility policy — pre-1.0 developer SDK

## Versioned surfaces

| Contract | Current implementation | Compatibility policy |
|---|---|---|
| Cargo package | SDK candidate `0.1.1-alpha.1`, unpublished; registry `0.1.0` exists | No stability guarantee prior to a stable release; document every public breaking change |
| Cargo MSRV | Rust 1.85, Edition 2024 | CI checks stable, Rust 1.85 and Windows; changes to MSRV need release notes |
| Canonical asset identity | `asset:v2` | An identity-rule change must be versioned and golden-vector checked; never silently reinterpret old IDs |
| Snapshot JSON schema | `schema_version = 2` | Verify imports and reject unknown schema; no unreviewed widening/loosening of source/tenant verification |
| Raw observation contract | `RAW_CONTRACT_VERSION = 1` | Validate collector version and input records; unknown values must not be silently promoted |
| Collector descriptor | `COLLECTOR_CONTRACT_VERSION = 1` | Treat advertised permissions/modes as metadata, not authority |
| Source evidence | Canonical source digest, run and scope references | Preserve exact tenant/source binding and evidence uncertainty on change |
| Coverage / diff | Explicit failure/partial states, tentative absences | Partial collection never proves deletion or absence |
| Cryptopolicy context envelope | FOSS-335 `policy-context` DTO and `crates/cryptomap/schemas/policy-context-v1.json` | Envelope v1 pins inventory schema and normalization-registry version independently from the assessment schema; no mapper or policy engine is implied |
| CBOM interoperability | Not shipped | No CycloneDX profile or schema compatibility claim for v0.1 |
| Cryptopolicy mapping / Cryptoshift export | Not shipped | FOSS-336–339 own mapping, evidence preservation, limits and consumer acceptance; no migration export in this contract |

## Compatibility rules

1. Breaking Rust public API changes in the pre-1.0 phase require a release note and migration instructions. Use the existing `cargo-semver-checks` CI gate; do not infer a stable API guarantee from green SemVer checks alone.
2. Change canonical asset identity rules, schema or evidence/run authority only with explicit versioning and *frozen* positive/negative fixture vectors. Never auto-update golden baselines merely to make CI green.
3. A SHA-256 snapshot digest establishes self-consistency, not an independently trusted signature, producer authentication or cross-tenant authorization. Importers must validate the expected trusted scope.
4. Preserve both direct/inferred classifications and coverage completeness. Unknown algorithms, ambiguous packages and unsupported source grammars must remain unknown or explicitly unsupported rather than inferred proof.
5. The library is not a sandbox for untrusted in-process collectors, does not guarantee absence of secrets in arbitrary plugin-supplied metadata, and does not perform unapproved networking.
6. Distinguish package dependencies (capability/presence) from source-identified API calls, configured protocol settings and runtime-negotiated algorithm use. A dependency cannot be automatically promoted into observed execution.
7. Lockfile and installation parser support is restricted to documented safe profiles. Parser widening needs adversarial tests for malformed input, duplicate keys, path/tenant mixing, incorrect version resolution, credentials, resource caps and no partial-success promotion.

## FOSS-335 contract decision record

**Status:** Accepted for the v1 contract specification.

**Context:** Cryptopolicy `AssessmentContext` v1 accepts one explicit asset/use-site/activity and one operation. Cryptomap snapshots contain multiple assets, source records, relationships, conflicts and per-source coverage. Making Cryptomap depend on Cryptopolicy would couple release cycles and create a dependency direction from inventory to policy.

**Decision:** The optional `policy-context` feature defines an owned `PolicyContextV1` envelope. Its nested `assessmentContext` is structurally and semantically identical to Cryptopolicy `AssessmentContext` v1 JSON, so an external consumer can parse that member directly. The envelope carries selected asset, evidence, relationship, conflict, coverage and diagnostic references that the assessment input cannot represent. These sidecars retain original IDs and do not duplicate the observation payload. Contract version, source inventory schema, normalization registry version and nested assessment schema are separate version fields. V1 accepts only verified inventory schema 2 and records `REGISTRY_VERSION` used for exact identifier resolution.

One context represents exactly one caller-selected asset, use-site, activity and operation. Assessment ID, operation, evaluation instant and environment are explicit inputs; activity IDs are never synthesized. Each observation remains independent. The nested observation preserves the canonical ObservationId, EvidenceId, collector/source ID, exact scope, classification, operation, algorithm/profile/parameter, properties, time and confidence. Its source/evidence/time/confidence values must resolve to the sidecar records; no sibling record may fill a missing property. Dependencies map to capability/presence, configured protocol remains configuration, negotiated protocol remains negotiated activity, and direct versus inferred evidence remains distinct. Unknown or ambiguous semantics produce a typed error or stable diagnostic; there is no winner selection or inferred security judgment. Cryptomap always emits `source_quality: null`; verification belongs to an independent consumer verifier.

| Canonical source fact | Assessment classification | Boundary |
|---|---|---|
| Detailed algorithm with exact operation and selected use-site relationship | `direct_operation` only when original evidence is direct; otherwise `inferred` | A family/profile label alone is insufficient to claim operation use |
| Protocol metadata with `Configured` state | `configuration` | Never promoted to negotiated use |
| Protocol metadata with `Negotiated` state and exact selected activity | `negotiated_protocol` | Bound to that activity/session only |
| Library/dependency asset | `installed_dependency` | Presence/capability only; no algorithm-use inference |
| Provider capability asset | `provider_capability` | Advertised support only |
| Inferred observation or unresolved mapping | `inferred` or a typed diagnostic | No automatic winner or fallback |

The AssessmentContext v1 confidence vocabulary is narrower than Cryptomap's. Normalize `Unknown` and `Low` to `low`, `Medium` to `medium`, and `High` and `Confirmed` to `high`. The original value remains in the evidence sidecar; emit `confidence_normalized` whenever the spelling/value changes. Convert RFC 3339 instants to Unix milliseconds by truncating sub-millisecond precision toward the past; the evidence sidecar retains the original timestamp, and truncation emits `timestamp_precision_normalized`. A consumer must not treat either normalization diagnostic as stronger evidence.

The envelope's structural schema does not replace semantic validation. Producers and consumers also enforce unique IDs, exact reference resolution, equal nested observation/envelope scope, no future observation relative to the explicit evaluation time, `complete` coverage only when no source gaps remain, and all configured byte/count/depth limits. Identifiers in the nested assessment and v1 sidecars are limited to 128 ASCII-safe characters to match Cryptopolicy's validated identifier types; a source ID that exceeds that boundary is a typed unsupported-value error, not a truncated ID.

**Consequences:** FOSS-336 implements typed projection, FOSS-337 preserves provenance/conflicts/coverage, FOSS-338 supplies limits and redaction behavior, and FOSS-339 proves consumption from the packaged public API. The envelope itself performs no evaluation, compliance/risk scoring, network access, collection or Cryptoshift export. Cryptoshift export remains a separate dependency-gated scope.

## Release-governance requirements

Current releases are intentionally disabled via `publish=false`. A release candidate requires reviewed crate ownership, changelog/version, exact-head Linux/Windows/MSRV, clean-room source and custom collector tests, RustSec/cargo-deny, SemVer, a software SBOM, artifact provenance and post-publish validation. The publishing workflow additionally requires an explicit manual dispatch and repository variable, not an automatic push.

Before an actual alpha publication, record the crate checksum, repository commit, schema/asset/collector contracts, compiler version, feature set and deliberately declared limitations. A crate release version cannot be overwritten.

See `docs/milestone-a-release-readiness.md` and FOSS-17/FOSS-19 for outstanding closure gates.
