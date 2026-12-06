//! FOSS-340 public contract regression tests for the CryptoShift handoff.

#![cfg(feature = "shift-contract")]
#![allow(clippy::unwrap_used, clippy::expect_used)]

use cryptomap::{
    AssetId, CollectionRunId, CollectionScopeId, CollectorId, Confidence, EvidenceId, EvidenceKind,
    ObservationId, RelationshipId, SnapshotId,
    adapters::shift::{
        SHIFT_IDENTITY_VERSION, SHIFT_INVENTORY_SCHEMA_VERSION, SHIFT_NORMALIZATION_VERSION,
        ShiftAlgorithmProfileV1, ShiftAssetKindV1, ShiftAssetV1, ShiftCompletenessV1,
        ShiftDiagnosticV1, ShiftEvidenceV1, ShiftFactV1, ShiftInventoryV1, ShiftObservationV1,
        ShiftPackageV1, ShiftRelationshipKindV1, ShiftRelationshipV1, ShiftScopeV1,
        ShiftSourceCompletenessV1, ShiftValueV1,
    },
};
use std::collections::BTreeMap;

const GOLDEN: &str = include_str!("fixtures/shift-inventory-v1.json");
const SCHEMA: &str = include_str!("../schemas/shift-inventory-v1.json");

fn known<T>(value: T) -> ShiftValueV1<T> {
    ShiftValueV1::Known { value }
}

fn unknown<T>(reason_code: &str) -> ShiftValueV1<T> {
    ShiftValueV1::Unknown {
        reason_code: Some(reason_code.into()),
    }
}

fn unsupported<T>(source_version: &str, source_value: &str) -> ShiftValueV1<T> {
    ShiftValueV1::Unsupported {
        source_version: source_version.into(),
        source_value: Some(source_value.into()),
    }
}

fn profile(family: ShiftValueV1<String>, profile: ShiftValueV1<String>) -> ShiftAlgorithmProfileV1 {
    ShiftAlgorithmProfileV1 {
        family,
        profile,
        parameters: BTreeMap::new(),
    }
}

fn package(name: &str, version: ShiftValueV1<String>) -> ShiftPackageV1 {
    ShiftPackageV1 {
        ecosystem: "cargo".into(),
        name: name.into(),
        version,
        purl: unknown("purl_not_reported"),
    }
}

fn observation(id: &str, asset: &str, evidence: &str, fact: ShiftFactV1) -> ShiftObservationV1 {
    ShiftObservationV1 {
        id: ObservationId::new(id).unwrap(),
        asset: AssetId::new(asset).unwrap(),
        evidence: EvidenceId::new(evidence).unwrap(),
        fact,
    }
}

fn fixture() -> ShiftInventoryV1 {
    let scope_a = CollectionScopeId::new("scope-a").unwrap();
    let scope_b = CollectionScopeId::new("scope-b").unwrap();
    let evidence_a = EvidenceId::new("evidence-a").unwrap();
    let evidence_b = EvidenceId::new("evidence-b").unwrap();

    ShiftInventoryV1 {
        schema_version: SHIFT_INVENTORY_SCHEMA_VERSION,
        identity_version: SHIFT_IDENTITY_VERSION,
        normalization_version: SHIFT_NORMALIZATION_VERSION,
        source_snapshot_id: SnapshotId::new(format!("sha256:{}", "a".repeat(64))).unwrap(),
        scopes: vec![
            ShiftScopeV1 {
                id: scope_a.clone(),
                tenant_id: Some("tenant-a".into()),
                requested_sources: vec!["Cargo.lock".into()],
            },
            ShiftScopeV1 {
                id: scope_b.clone(),
                tenant_id: Some("tenant-a".into()),
                requested_sources: vec!["runtime/inventory.json".into()],
            },
        ],
        source_completeness: vec![
            ShiftSourceCompletenessV1 {
                run: CollectionRunId::new("run-a").unwrap(),
                scope: scope_a.clone(),
                source: "Cargo.lock".into(),
                state: ShiftCompletenessV1::Complete,
                reason_code: None,
            },
            ShiftSourceCompletenessV1 {
                run: CollectionRunId::new("run-b").unwrap(),
                scope: scope_b.clone(),
                source: "runtime/inventory.json".into(),
                state: ShiftCompletenessV1::Partial,
                reason_code: Some("source_not_fully_inspected".into()),
            },
        ],
        assets: vec![
            ShiftAssetV1 {
                id: AssetId::new("asset-algorithm").unwrap(),
                kind: ShiftAssetKindV1::AlgorithmUse,
            },
            ShiftAssetV1 {
                id: AssetId::new("asset-certificate").unwrap(),
                kind: ShiftAssetKindV1::Certificate,
            },
            ShiftAssetV1 {
                id: AssetId::new("asset-dependency").unwrap(),
                kind: ShiftAssetKindV1::Dependency,
            },
            ShiftAssetV1 {
                id: AssetId::new("asset-endpoint").unwrap(),
                kind: ShiftAssetKindV1::Endpoint,
            },
            ShiftAssetV1 {
                id: AssetId::new("asset-key").unwrap(),
                kind: ShiftAssetKindV1::Key,
            },
            ShiftAssetV1 {
                id: AssetId::new("asset-library").unwrap(),
                kind: ShiftAssetKindV1::LibraryCapability,
            },
            ShiftAssetV1 {
                id: AssetId::new("asset-protocol").unwrap(),
                kind: ShiftAssetKindV1::Protocol,
            },
            ShiftAssetV1 {
                id: AssetId::new("asset-unknown").unwrap(),
                kind: ShiftAssetKindV1::Unknown,
            },
            ShiftAssetV1 {
                id: AssetId::new("asset-unsupported").unwrap(),
                kind: ShiftAssetKindV1::Unsupported,
            },
        ],
        observations: vec![
            observation(
                "obs-algorithm-known",
                "asset-algorithm",
                "evidence-a",
                ShiftFactV1::AlgorithmUse {
                    profile: profile(known("rsa".into()), known("rsa-2048".into())),
                    operation: known("sign".into()),
                },
            ),
            observation(
                "obs-algorithm-unknown",
                "asset-algorithm",
                "evidence-b",
                ShiftFactV1::AlgorithmUse {
                    profile: profile(known("rsa".into()), unknown("profile_not_normalized")),
                    operation: unknown("operation_not_reported"),
                },
            ),
            observation(
                "obs-certificate",
                "asset-certificate",
                "evidence-a",
                ShiftFactV1::Certificate {
                    fingerprint_sha256: known("c".repeat(64)),
                    issuer: unknown("issuer_not_reported"),
                    subject: unknown("subject_not_reported"),
                    public_key_profile: known("rsa-2048".into()),
                    signature_profile: known("sha256-rsa".into()),
                },
            ),
            observation(
                "obs-configured",
                "asset-protocol",
                "evidence-a",
                ShiftFactV1::ConfiguredProtocol {
                    profile: known("TLS1.2".into()),
                },
            ),
            observation(
                "obs-dependency",
                "asset-dependency",
                "evidence-a",
                ShiftFactV1::Dependency {
                    package: package("cryptomap", known("0.1.1-alpha.1".into())),
                },
            ),
            observation(
                "obs-endpoint",
                "asset-endpoint",
                "evidence-b",
                ShiftFactV1::Endpoint {
                    transport: known("tcp".into()),
                    host: unknown("host_redacted"),
                    port: known(443),
                },
            ),
            observation(
                "obs-key",
                "asset-key",
                "evidence-a",
                ShiftFactV1::Key {
                    role: known("public".into()),
                    bits: known(2048),
                    provider: unknown("provider_not_reported"),
                },
            ),
            observation(
                "obs-library",
                "asset-library",
                "evidence-a",
                ShiftFactV1::LibraryCapability {
                    package: package("rustls", known("0.23.0".into())),
                    profiles: vec![profile(known("ed25519".into()), known("ed25519".into()))],
                },
            ),
            observation(
                "obs-negotiated",
                "asset-protocol",
                "evidence-b",
                ShiftFactV1::NegotiatedProtocol {
                    profile: unsupported("protocol-profile-v7", "TLS-hybrid-example"),
                },
            ),
            observation(
                "obs-unknown",
                "asset-unknown",
                "evidence-b",
                ShiftFactV1::Unknown {
                    source_kind: "vendor_extension".into(),
                    reason_code: Some("not_mapped_in_v1".into()),
                },
            ),
            observation(
                "obs-unsupported",
                "asset-unsupported",
                "evidence-b",
                ShiftFactV1::Unsupported {
                    source_kind: "protocol_profile".into(),
                    source_version: "profile-v7".into(),
                },
            ),
        ],
        evidence: vec![
            ShiftEvidenceV1 {
                id: evidence_a,
                collector: CollectorId::new("collector-a").unwrap(),
                collector_version: "1.0".into(),
                run: CollectionRunId::new("run-a").unwrap(),
                scope: scope_a,
                source_locator: Some("Cargo.lock".into()),
                observed_at: "2026-12-06T12:00:00Z".into(),
                kind: EvidenceKind::Direct,
                confidence: Confidence::Confirmed,
                source_sha256: None,
                inference_rule: None,
            },
            ShiftEvidenceV1 {
                id: evidence_b,
                collector: CollectorId::new("collector-b").unwrap(),
                collector_version: "2.1".into(),
                run: CollectionRunId::new("run-b").unwrap(),
                scope: scope_b,
                source_locator: None,
                observed_at: "2026-12-06T12:01:00Z".into(),
                kind: EvidenceKind::Inferred,
                confidence: Confidence::High,
                source_sha256: Some("b".repeat(64)),
                inference_rule: Some("fixture.rule".into()),
            },
        ],
        relationships: vec![ShiftRelationshipV1 {
            id: RelationshipId::new("relation-protocol-uses-algorithm").unwrap(),
            from: AssetId::new("asset-protocol").unwrap(),
            to: AssetId::new("asset-algorithm").unwrap(),
            kind: ShiftRelationshipKindV1::UsesAlgorithm,
            evidence: vec![
                EvidenceId::new("evidence-a").unwrap(),
                EvidenceId::new("evidence-b").unwrap(),
            ],
        }],
        diagnostics: vec![ShiftDiagnosticV1 {
            code: "SOURCE_PARTIAL".into(),
            subject: Some("runtime/inventory.json".into()),
        }],
    }
}

#[test]
fn public_v1_contract_matches_the_frozen_fixture_and_round_trips_deterministically() {
    let expected: ShiftInventoryV1 = serde_json::from_str(GOLDEN).unwrap();
    assert_eq!(expected, fixture());
    expected.validate().unwrap();

    let encoded = serde_json::to_vec(&expected).unwrap();
    let decoded: ShiftInventoryV1 = serde_json::from_slice(&encoded).unwrap();
    assert_eq!(decoded, expected);
    assert_eq!(serde_json::to_vec(&decoded).unwrap(), encoded);
    assert_eq!(serde_json::to_vec(&fixture()).unwrap(), encoded);
}

#[test]
fn multiple_collectors_and_partial_scope_retain_separate_evidence() {
    let inventory = fixture();
    inventory.validate().unwrap();

    let asset_evidence: Vec<_> = inventory
        .observations
        .iter()
        .filter(|observation| observation.asset == AssetId::new("asset-algorithm").unwrap())
        .map(|observation| observation.evidence.as_str())
        .collect();
    assert_eq!(asset_evidence, ["evidence-a", "evidence-b"]);
    assert_eq!(inventory.scopes.len(), 2);
    assert_eq!(
        inventory.source_completeness[1].state,
        ShiftCompletenessV1::Partial
    );
}

#[test]
fn configured_negotiated_unknown_and_unsupported_facts_remain_distinct() {
    let inventory = fixture();
    inventory.validate().unwrap();
    let fact = |id: &str| {
        &inventory
            .observations
            .iter()
            .find(|row| row.id.as_str() == id)
            .unwrap()
            .fact
    };

    assert_ne!(fact("obs-configured"), fact("obs-negotiated"));
    assert!(matches!(
        fact("obs-algorithm-unknown"),
        ShiftFactV1::AlgorithmUse {
            profile: ShiftAlgorithmProfileV1 {
                profile: ShiftValueV1::Unknown { .. },
                ..
            },
            ..
        }
    ));
    assert!(matches!(
        fact("obs-negotiated"),
        ShiftFactV1::NegotiatedProtocol {
            profile: ShiftValueV1::Unsupported { .. }
        }
    ));
    assert!(matches!(fact("obs-unknown"), ShiftFactV1::Unknown { .. }));
    assert!(matches!(
        fact("obs-unsupported"),
        ShiftFactV1::Unsupported { .. }
    ));
}

#[test]
fn validation_rejects_unsupported_versions_and_dangling_references() {
    let mut wrong_schema = fixture();
    wrong_schema.schema_version = u32::MAX;
    assert!(matches!(
        wrong_schema.validate(),
        Err(cryptomap::adapters::shift::ShiftContractError::UnsupportedSchemaVersion { .. })
    ));

    let mut wrong_identity = fixture();
    wrong_identity.identity_version = u32::MAX;
    assert!(matches!(
        wrong_identity.validate(),
        Err(cryptomap::adapters::shift::ShiftContractError::UnsupportedIdentityVersion { .. })
    ));

    let mut wrong_normalization = fixture();
    wrong_normalization.normalization_version = u32::MAX;
    assert!(matches!(
        wrong_normalization.validate(),
        Err(cryptomap::adapters::shift::ShiftContractError::UnsupportedNormalizationVersion { .. })
    ));

    let mut dangling = fixture();
    dangling.evidence.pop();
    assert!(matches!(
        dangling.validate(),
        Err(cryptomap::adapters::shift::ShiftContractError::InvalidReference { .. })
    ));

    let mut missing_completeness = fixture();
    missing_completeness.source_completeness.remove(0);
    assert!(matches!(
        missing_completeness.validate(),
        Err(
            cryptomap::adapters::shift::ShiftContractError::InvalidReference {
                field: "source_completeness.missing_source"
            }
        )
    ));
}

#[test]
fn validation_rejects_fact_kind_mismatches_and_noncanonical_order() {
    let mut wrong_kind = fixture();
    wrong_kind
        .observations
        .iter_mut()
        .find(|row| row.id.as_str() == "obs-library")
        .unwrap()
        .fact = ShiftFactV1::ConfiguredProtocol {
        profile: known("TLS1.2".into()),
    };
    assert!(matches!(
        wrong_kind.validate(),
        Err(cryptomap::adapters::shift::ShiftContractError::FactKindMismatch)
    ));

    let mut unsorted = fixture();
    unsorted.assets.reverse();
    assert!(matches!(
        unsorted.validate(),
        Err(cryptomap::adapters::shift::ShiftContractError::NonCanonicalOrder { .. })
    ));
}

#[test]
fn validation_requires_canonical_snapshot_ids_and_direct_evidence_has_no_rule() {
    let mut unprefixed_snapshot_id = fixture();
    unprefixed_snapshot_id.source_snapshot_id = SnapshotId::new("a".repeat(64)).unwrap();
    assert!(matches!(
        unprefixed_snapshot_id.validate(),
        Err(cryptomap::adapters::shift::ShiftContractError::InvalidDigest)
    ));

    let mut direct_with_rule = fixture();
    direct_with_rule.evidence[0].inference_rule = Some("unexpected.rule".into());
    assert!(matches!(
        direct_with_rule.validate(),
        Err(cryptomap::adapters::shift::ShiftContractError::InvalidEvidenceClassification)
    ));

    let mut inferred_without_rule = fixture();
    inferred_without_rule.evidence[1].inference_rule = None;
    assert!(matches!(
        inferred_without_rule.validate(),
        Err(cryptomap::adapters::shift::ShiftContractError::MissingRequiredEvidence { .. })
    ));
}

#[test]
fn schema_pins_the_v1_shape_and_explicit_version_fields() {
    let schema: serde_json::Value = serde_json::from_str(SCHEMA).unwrap();
    assert_eq!(
        schema["$schema"],
        "https://json-schema.org/draft/2020-12/schema"
    );
    assert_eq!(schema["properties"]["schema_version"]["const"], 1);
    for required in [
        "identity_version",
        "normalization_version",
        "source_snapshot_id",
        "scopes",
        "source_completeness",
        "assets",
        "observations",
        "evidence",
        "relationships",
        "diagnostics",
    ] {
        assert!(
            schema["required"]
                .as_array()
                .unwrap()
                .iter()
                .any(|value| value == required)
        );
    }
    assert_eq!(schema["additionalProperties"], false);
    assert_eq!(
        schema["$defs"]["snapshot_id"]["pattern"],
        "^sha256:[0-9a-f]{64}$"
    );

    let facts = schema["$defs"]["fact"]["oneOf"].as_array().unwrap();
    let fact_kinds: Vec<_> = facts
        .iter()
        .map(|fact| fact["properties"]["kind"]["const"].as_str().unwrap())
        .collect();
    assert_eq!(
        fact_kinds,
        [
            "algorithm_use",
            "library_capability",
            "configured_protocol",
            "negotiated_protocol",
            "key",
            "certificate",
            "dependency",
            "endpoint",
            "unknown",
            "unsupported",
        ]
    );

    assert_eq!(
        schema["$defs"]["asset_kind"]["enum"],
        serde_json::json!([
            "algorithm_use",
            "library_capability",
            "protocol",
            "key",
            "certificate",
            "dependency",
            "endpoint",
            "unknown",
            "unsupported",
        ])
    );
}

#[test]
fn the_optional_feature_exposes_only_the_versioned_public_transport_api() {
    let inventory = fixture();
    assert_eq!(inventory.schema_version, SHIFT_INVENTORY_SCHEMA_VERSION);
    assert_eq!(inventory.identity_version, SHIFT_IDENTITY_VERSION);
    assert_eq!(inventory.normalization_version, SHIFT_NORMALIZATION_VERSION);
    assert!(inventory.validate().is_ok());
}
