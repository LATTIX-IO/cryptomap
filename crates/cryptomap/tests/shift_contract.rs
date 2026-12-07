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

fn schema_validator() -> jsonschema::Validator {
    let schema: serde_json::Value = serde_json::from_str(SCHEMA).unwrap();
    jsonschema::validator_for(&schema).expect("checked-in ShiftInventory schema must compile")
}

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
    let golden_value: serde_json::Value = serde_json::from_str(GOLDEN).unwrap();
    assert_eq!(expected, fixture());
    expected.validate().unwrap();
    assert_eq!(serde_json::to_value(&expected).unwrap(), golden_value);
    assert!(
        schema_validator().is_valid(&golden_value),
        "frozen exchange fixture must satisfy the checked-in schema"
    );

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
fn validation_rejects_payloads_that_violate_schema_string_and_digest_constraints() {
    use cryptomap::adapters::shift::ShiftContractError;

    let mut empty_collector_version = fixture();
    empty_collector_version.evidence[0]
        .collector_version
        .clear();
    assert!(matches!(
        empty_collector_version.validate(),
        Err(ShiftContractError::InvalidFieldValue {
            field: "evidence.collector_version"
        })
    ));

    let mut empty_requested_source = fixture();
    empty_requested_source.scopes[0].requested_sources[0].clear();
    assert!(matches!(
        empty_requested_source.validate(),
        Err(ShiftContractError::InvalidFieldValue {
            field: "scope.requested_sources"
        })
    ));

    let mut padded_requested_source = fixture();
    padded_requested_source.scopes[0].requested_sources[0] = " Cargo.lock".into();
    assert!(matches!(
        padded_requested_source.validate(),
        Err(ShiftContractError::InvalidFieldValue {
            field: "scope.requested_sources"
        })
    ));

    let mut oversized_utf8_id = fixture();
    oversized_utf8_id.scopes[0].requested_sources[0] = "é".repeat(257);
    assert!(matches!(
        oversized_utf8_id.validate(),
        Err(ShiftContractError::InvalidFieldValue {
            field: "scope.requested_sources"
        })
    ));

    let mut padded_scope_id = fixture();
    padded_scope_id.scopes[0].id = CollectionScopeId::new(" scope-a ").unwrap();
    assert!(matches!(
        padded_scope_id.validate(),
        Err(ShiftContractError::InvalidFieldValue { field: "scope.id" })
    ));

    let mut empty_package_name = fixture();
    if let ShiftFactV1::Dependency { package } = &mut empty_package_name
        .observations
        .iter_mut()
        .find(|row| row.id.as_str() == "obs-dependency")
        .unwrap()
        .fact
    {
        package.name.clear();
    } else {
        panic!("fixture dependency fact changed");
    }
    assert!(matches!(
        empty_package_name.validate(),
        Err(ShiftContractError::InvalidFieldValue {
            field: "package.name"
        })
    ));

    let mut empty_source_version = fixture();
    if let ShiftFactV1::NegotiatedProtocol {
        profile: ShiftValueV1::Unsupported { source_version, .. },
    } = &mut empty_source_version
        .observations
        .iter_mut()
        .find(|row| row.id.as_str() == "obs-negotiated")
        .unwrap()
        .fact
    {
        source_version.clear();
    } else {
        panic!("fixture negotiated protocol fact changed");
    }
    assert!(matches!(
        empty_source_version.validate(),
        Err(ShiftContractError::InvalidFieldValue {
            field: "negotiated_protocol.profile"
        })
    ));

    let mut overlong_nullable = fixture();
    overlong_nullable.diagnostics[0].subject = Some("x".repeat(4097));
    assert!(matches!(
        overlong_nullable.validate(),
        Err(ShiftContractError::InvalidFieldValue {
            field: "diagnostic.subject"
        })
    ));

    let mut invalid_fingerprint = fixture();
    if let ShiftFactV1::Certificate {
        fingerprint_sha256, ..
    } = &mut invalid_fingerprint
        .observations
        .iter_mut()
        .find(|row| row.id.as_str() == "obs-certificate")
        .unwrap()
        .fact
    {
        *fingerprint_sha256 = known("not-a-digest".into());
    } else {
        panic!("fixture certificate fact changed");
    }
    assert!(matches!(
        invalid_fingerprint.validate(),
        Err(ShiftContractError::InvalidDigest)
    ));
}

#[test]
fn evidence_locator_matches_its_run_and_cannot_claim_an_uninspected_source() {
    use cryptomap::adapters::shift::ShiftContractError;

    let mut cross_run_locator = fixture();
    cross_run_locator.scopes[0]
        .requested_sources
        .push("runtime.json".into());
    cross_run_locator
        .source_completeness
        .push(ShiftSourceCompletenessV1 {
            run: CollectionRunId::new("run-b").unwrap(),
            scope: CollectionScopeId::new("scope-a").unwrap(),
            source: "runtime.json".into(),
            state: ShiftCompletenessV1::Complete,
            reason_code: None,
        });
    cross_run_locator
        .source_completeness
        .sort_by(|left, right| {
            (&left.run, &left.scope, &left.source).cmp(&(&right.run, &right.scope, &right.source))
        });
    cross_run_locator.evidence[0].source_locator = Some("runtime.json".into());
    assert!(matches!(
        cross_run_locator.validate(),
        Err(ShiftContractError::InvalidReference {
            field: "evidence.source_locator"
        })
    ));

    let mut not_inspected_with_direct_evidence = fixture();
    not_inspected_with_direct_evidence.source_completeness[0].state =
        ShiftCompletenessV1::NotInspected;
    not_inspected_with_direct_evidence.source_completeness[0].reason_code =
        Some("source_not_opened".into());
    assert!(matches!(
        not_inspected_with_direct_evidence.validate(),
        Err(ShiftContractError::EvidenceContradictsCompleteness)
    ));
}

#[test]
fn omitted_nullable_metadata_is_accepted_by_rust_and_the_schema() {
    let mut wire: serde_json::Value = serde_json::from_str(GOLDEN).unwrap();
    wire["scopes"][0]
        .as_object_mut()
        .unwrap()
        .remove("tenant_id");
    wire["source_completeness"][0]
        .as_object_mut()
        .unwrap()
        .remove("reason_code");
    wire["evidence"][0]
        .as_object_mut()
        .unwrap()
        .remove("source_locator");
    wire["evidence"][0]
        .as_object_mut()
        .unwrap()
        .remove("source_sha256");
    wire["evidence"][0]
        .as_object_mut()
        .unwrap()
        .remove("inference_rule");
    let observations = wire["observations"].as_array_mut().unwrap();
    let unknown_algorithm = observations
        .iter_mut()
        .find(|row| row["id"] == "obs-algorithm-unknown")
        .unwrap();
    unknown_algorithm["fact"]["profile"]["profile"]
        .as_object_mut()
        .unwrap()
        .remove("reason_code");
    let unsupported_protocol = observations
        .iter_mut()
        .find(|row| row["id"] == "obs-negotiated")
        .unwrap();
    unsupported_protocol["fact"]["profile"]
        .as_object_mut()
        .unwrap()
        .remove("source_value");
    wire["diagnostics"][0]
        .as_object_mut()
        .unwrap()
        .remove("subject");

    assert!(
        schema_validator().is_valid(&wire),
        "omitted nullable metadata must satisfy the checked-in schema"
    );
    let inventory: ShiftInventoryV1 = serde_json::from_value(wire).unwrap();
    inventory.validate().unwrap();

    let schema: serde_json::Value = serde_json::from_str(SCHEMA).unwrap();
    for (definition, optional) in [
        ("scope", "tenant_id"),
        ("source_completeness", "reason_code"),
        ("evidence", "source_locator"),
        ("evidence", "source_sha256"),
        ("evidence", "inference_rule"),
        ("diagnostic", "subject"),
    ] {
        assert!(
            !schema["$defs"][definition]["required"]
                .as_array()
                .unwrap()
                .iter()
                .any(|value| value == optional)
        );
    }
    for (variant, optional) in [(1, "reason_code"), (2, "source_value")] {
        assert!(
            !schema["$defs"]["value_string"]["oneOf"][variant]["required"]
                .as_array()
                .unwrap()
                .iter()
                .any(|value| value == optional)
        );
    }
}

#[test]
fn schema_rejects_invalid_identifiers_package_names_versions_and_fingerprints() {
    let validator = schema_validator();

    let mut empty_collector_version: serde_json::Value = serde_json::from_str(GOLDEN).unwrap();
    empty_collector_version["evidence"][0]["collector_version"] = "".into();
    assert!(!validator.is_valid(&empty_collector_version));

    let mut empty_requested_source: serde_json::Value = serde_json::from_str(GOLDEN).unwrap();
    empty_requested_source["scopes"][0]["requested_sources"][0] = "".into();
    assert!(!validator.is_valid(&empty_requested_source));

    let mut empty_package_name: serde_json::Value = serde_json::from_str(GOLDEN).unwrap();
    let dependency = empty_package_name["observations"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|row| row["id"] == "obs-dependency")
        .unwrap();
    dependency["fact"]["package"]["name"] = "".into();
    assert!(!validator.is_valid(&empty_package_name));

    let mut empty_source_version: serde_json::Value = serde_json::from_str(GOLDEN).unwrap();
    let negotiated = empty_source_version["observations"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|row| row["id"] == "obs-negotiated")
        .unwrap();
    negotiated["fact"]["profile"]["source_version"] = "".into();
    assert!(!validator.is_valid(&empty_source_version));

    let mut incomplete_source_without_reason: serde_json::Value =
        serde_json::from_str(GOLDEN).unwrap();
    incomplete_source_without_reason["source_completeness"][1]
        .as_object_mut()
        .unwrap()
        .remove("reason_code");
    assert!(!validator.is_valid(&incomplete_source_without_reason));

    let mut inferred_evidence_without_rule: serde_json::Value =
        serde_json::from_str(GOLDEN).unwrap();
    inferred_evidence_without_rule["evidence"][1]
        .as_object_mut()
        .unwrap()
        .remove("inference_rule");
    assert!(!validator.is_valid(&inferred_evidence_without_rule));

    let mut invalid_fingerprint: serde_json::Value = serde_json::from_str(GOLDEN).unwrap();
    let certificate = invalid_fingerprint["observations"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|row| row["id"] == "obs-certificate")
        .unwrap();
    certificate["fact"]["fingerprint_sha256"]["value"] = "not-a-digest".into();
    assert!(!validator.is_valid(&invalid_fingerprint));

    let mut lowercase_timestamp: serde_json::Value = serde_json::from_str(GOLDEN).unwrap();
    lowercase_timestamp["evidence"][0]["observed_at"] = "2026-12-06t12:00:00z".into();
    assert!(!validator.is_valid(&lowercase_timestamp));

    let mut out_of_range_offset: serde_json::Value = serde_json::from_str(GOLDEN).unwrap();
    out_of_range_offset["evidence"][0]["observed_at"] = "2026-12-06T12:00:00+25:00".into();
    assert!(!validator.is_valid(&out_of_range_offset));

    let mut supported_timestamp: serde_json::Value = serde_json::from_str(GOLDEN).unwrap();
    supported_timestamp["evidence"][0]["observed_at"] = "2026-12-06T12:00:00.123+23:59".into();
    assert!(validator.is_valid(&supported_timestamp));
}

#[test]
fn schema_pins_the_v1_shape_and_explicit_version_fields() {
    let schema: serde_json::Value = serde_json::from_str(SCHEMA).unwrap();
    assert_eq!(
        schema["$schema"],
        "https://json-schema.org/draft/2020-12/schema"
    );
    for version_field in [
        "schema_version",
        "identity_version",
        "normalization_version",
    ] {
        assert_eq!(schema["properties"][version_field]["const"], 1);
        assert!(
            schema["required"]
                .as_array()
                .unwrap()
                .iter()
                .any(|value| value == version_field)
        );
    }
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
    assert!(
        schema["$defs"]["id"]["pattern"]
            .as_str()
            .unwrap()
            .contains("\\u007f-\\u009f")
    );
    assert!(
        schema["$defs"]["id"]["pattern"]
            .as_str()
            .unwrap()
            .contains("$(?![\\s\\S])")
    );
    assert!(
        schema["$defs"]["id"]["description"]
            .as_str()
            .unwrap()
            .contains("UTF-8 bytes")
    );
    assert_eq!(
        schema["$defs"]["evidence"]["properties"]["observed_at"]["maxLength"],
        40
    );
    assert!(schema["$defs"]["evidence"]["properties"]["observed_at"]["pattern"].is_string());
    assert_eq!(
        schema["$defs"]["fact"]["oneOf"][5]["properties"]["fingerprint_sha256"]["$ref"],
        "#/$defs/sha256_value"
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
