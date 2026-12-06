//! Minimal consumer for the opt-in CryptoShift transport contract.

use cryptomap::adapters::shift::{
    SHIFT_IDENTITY_VERSION, SHIFT_INVENTORY_SCHEMA_VERSION, SHIFT_NORMALIZATION_VERSION,
    ShiftCompletenessV1, ShiftInventoryV1, ShiftScopeV1, ShiftSourceCompletenessV1,
};
use cryptomap::{CollectionRunId, CollectionScopeId, SnapshotId};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let scope_id = CollectionScopeId::new("example-scope")?;
    let inventory = ShiftInventoryV1 {
        schema_version: SHIFT_INVENTORY_SCHEMA_VERSION,
        identity_version: SHIFT_IDENTITY_VERSION,
        normalization_version: SHIFT_NORMALIZATION_VERSION,
        source_snapshot_id: SnapshotId::new(format!("sha256:{}", "0".repeat(64)))?,
        scopes: vec![ShiftScopeV1 {
            id: scope_id.clone(),
            tenant_id: None,
            requested_sources: vec!["Cargo.lock".into()],
        }],
        source_completeness: vec![ShiftSourceCompletenessV1 {
            run: CollectionRunId::new("example-run")?,
            scope: scope_id,
            source: "Cargo.lock".into(),
            state: ShiftCompletenessV1::Complete,
            reason_code: None,
        }],
        assets: Vec::new(),
        observations: Vec::new(),
        evidence: Vec::new(),
        relationships: Vec::new(),
        diagnostics: Vec::new(),
    };
    inventory.validate()?;

    println!(
        "CryptoShift handoff v{} validates {} requested sources",
        inventory.schema_version,
        inventory
            .scopes
            .iter()
            .map(|scope| scope.requested_sources.len())
            .sum::<usize>()
    );
    Ok(())
}
