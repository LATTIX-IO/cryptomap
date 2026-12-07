//! Contract DTO round-trip and unsupported-version checks for FOSS-335.
#![cfg(feature = "policy-context")]

use cryptomap::adapters::policy::{PolicyContextId, PolicyContextV1};
use serde_json::Value;

const FIXTURE: &str = include_str!("fixtures/policy/policy-context-v1.json");

#[test]
fn policy_context_golden_fixture_round_trips_without_losing_source_references()
-> Result<(), Box<dyn std::error::Error>> {
    let context: PolicyContextV1 = serde_json::from_str(FIXTURE)?;
    let encoded = serde_json::to_vec_pretty(&context)?;
    let actual: Value = serde_json::from_slice(&encoded)?;
    let expected: Value = serde_json::from_str(FIXTURE)?;

    assert_eq!(actual, expected);
    assert_eq!(
        context.inventory_schema,
        cryptomap::adapters::policy::InventorySchemaVersion::V2
    );
    assert_eq!(context.normalization_registry_version, "1.0.0");
    assert_eq!(context.assets.len(), 6);
    assert_eq!(context.evidence.len(), 6);
    assert_eq!(context.relationships.len(), 5);
    assert_eq!(context.conflicts.len(), 1);
    assert_eq!(context.assessment_context.observations.len(), 6);
    assert!(
        context
            .assessment_context
            .observations
            .iter()
            .all(|observation| observation.scope == context.assessment_context.scope)
    );
    assert_eq!(
        actual.pointer("/assessmentContext/observations/0/properties/source_quality"),
        Some(&Value::Null)
    );
    Ok(())
}

#[test]
fn unsupported_inventory_schema_and_invalid_ids_fail_closed()
-> Result<(), Box<dyn std::error::Error>> {
    let mut value: Value = serde_json::from_str(FIXTURE)?;
    value["inventorySchema"] = Value::from(3);
    assert!(serde_json::from_value::<PolicyContextV1>(value).is_err());

    assert!(PolicyContextId::parse("source with spaces").is_err());
    assert!(PolicyContextId::parse(&"a".repeat(129)).is_err());
    Ok(())
}
