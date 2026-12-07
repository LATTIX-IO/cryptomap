//! Version 1 inventory handoff DTOs shared with CryptoShift.
//!
//! These types describe source facts only. They do not score cryptographic risk,
//! recommend replacements, authenticate a producer, or authorize a migration.

use crate::{
    AssetId, CollectionRunId, CollectionScopeId, CollectorId, Confidence, EvidenceId, EvidenceKind,
    ObservationId, RelationshipId, SnapshotId,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Version of the ShiftInventory JSON object shape.
pub const SHIFT_INVENTORY_SCHEMA_VERSION: u32 = 1;
/// Version of the stable identity rules for assets in the handoff.
pub const SHIFT_IDENTITY_VERSION: u32 = 1;
/// Version of the normalized cryptographic profile vocabulary.
pub const SHIFT_NORMALIZATION_VERSION: u32 = 1;

/// Validation failures for the public ShiftInventory contract.
///
/// Errors identify the failing field or collection without copying potentially
/// sensitive source values into diagnostics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShiftContractError {
    /// The wire shape version is not supported by this crate.
    UnsupportedSchemaVersion {
        /// Version found in the input.
        actual: u32,
        /// Only supported version.
        expected: u32,
    },
    /// The asset identity rules are not supported by this crate.
    UnsupportedIdentityVersion {
        /// Version found in the input.
        actual: u32,
        /// Only supported version.
        expected: u32,
    },
    /// The normalized profile vocabulary is not supported by this crate.
    UnsupportedNormalizationVersion {
        /// Version found in the input.
        actual: u32,
        /// Only supported version.
        expected: u32,
    },
    /// An identifier is repeated in a collection.
    DuplicateIdentifier {
        /// Collection with a duplicate stable identifier.
        collection: &'static str,
    },
    /// Records are not in the canonical deterministic order.
    NonCanonicalOrder {
        /// Collection that is not canonically ordered.
        collection: &'static str,
    },
    /// A record references a missing or out-of-scope record.
    InvalidReference {
        /// Stable field path that failed validation.
        field: &'static str,
    },
    /// An observation fact does not match its asset kind.
    FactKindMismatch,
    /// A required completeness reason or evidence record is missing.
    MissingRequiredEvidence {
        /// Stable field path that is missing required evidence.
        field: &'static str,
    },
    /// Evidence classification and inference metadata disagree.
    InvalidEvidenceClassification,
    /// Evidence claims a source that the same run marked unavailable.
    EvidenceContradictsCompleteness,
    /// A field violates a nonempty or length constraint in the v1 schema.
    InvalidFieldValue {
        /// Stable field path that failed validation.
        field: &'static str,
    },
    /// A timestamp is malformed or outside the supported RFC3339 profile.
    InvalidTimestamp,
    /// A digest does not have the required lowercase SHA-256 representation.
    InvalidDigest,
}

impl std::fmt::Display for ShiftContractError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{self:?}")
    }
}

impl std::error::Error for ShiftContractError {}

/// A source field that is known, unknown, unsupported, or not applicable.
///
/// `Unknown` means the source did not provide a usable value. `Unsupported`
/// means the source supplied a value under a vocabulary/version this consumer
/// does not interpret. Neither state is converted to a recognized profile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case", deny_unknown_fields)]
pub enum ShiftValueV1<T> {
    /// A value supported by the declared normalization version.
    Known {
        /// The normalized or source value.
        value: T,
    },
    /// A value is unavailable or could not be determined.
    Unknown {
        /// Stable reason code, when the source provides one.
        reason_code: Option<String>,
    },
    /// A value exists but its source vocabulary is not supported.
    Unsupported {
        /// Version of the source vocabulary that supplied this value.
        source_version: String,
        /// Original nonsecret value, when safe and available.
        source_value: Option<String>,
    },
    /// The field does not apply to this fact.
    NotApplicable,
}

/// Normalized algorithm family and profile without a readiness judgment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShiftAlgorithmProfileV1 {
    /// Known, unknown, or unsupported algorithm family.
    pub family: ShiftValueV1<String>,
    /// Known, unknown, or unsupported exact profile identifier.
    pub profile: ShiftValueV1<String>,
    /// Canonically ordered profile parameters.
    pub parameters: BTreeMap<String, String>,
}

impl ShiftAlgorithmProfileV1 {
    fn validate(&self) -> Result<(), ShiftContractError> {
        validate_string_value(&self.family, "algorithm_profile.family")?;
        validate_string_value(&self.profile, "algorithm_profile.profile")
    }
}

/// Package identity used for dependencies and library capability claims.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShiftPackageV1 {
    /// Package ecosystem, such as `cargo` or `npm`.
    pub ecosystem: String,
    /// Canonical package name reported by the source.
    pub name: String,
    /// Exact version, or an explicit unknown/unsupported state.
    pub version: ShiftValueV1<String>,
    /// Package URL when supplied by the source.
    pub purl: ShiftValueV1<String>,
}

impl ShiftPackageV1 {
    fn validate(&self) -> Result<(), ShiftContractError> {
        validate_nonempty(&self.ecosystem, "package.ecosystem")?;
        validate_nonempty(&self.name, "package.name")?;
        validate_string_value(&self.version, "package.version")?;
        validate_string_value(&self.purl, "package.purl")
    }
}

/// Broad asset class. Detailed claims live in evidence-linked observations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ShiftAssetKindV1 {
    /// An algorithm used at a particular operation or use site.
    AlgorithmUse,
    /// A library that may provide cryptographic capability.
    LibraryCapability,
    /// A protocol or protocol endpoint.
    Protocol,
    /// Nonsecret key metadata only.
    Key,
    /// Certificate metadata without certificate body material.
    Certificate,
    /// A software package dependency.
    Dependency,
    /// A scoped network endpoint.
    Endpoint,
    /// A source asset that has no supported class mapping.
    Unknown,
    /// A source asset declared under an unsupported contract version.
    Unsupported,
}

/// Completeness of one source item for one collection run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ShiftCompletenessV1 {
    /// The requested source item was fully inspected.
    Complete,
    /// Some source content could not be inspected.
    Partial,
    /// The collection attempt failed and produced no reliable result.
    Failed,
    /// The source item was not inspected.
    NotInspected,
    /// The source contract or source type is unsupported.
    Unsupported,
}

/// One requested collection scope and its tenant boundary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShiftScopeV1 {
    /// Stable scope identifier.
    pub id: CollectionScopeId,
    /// Tenant identifier when the source defines one.
    pub tenant_id: Option<String>,
    /// Exact source items requested within this scope, in lexical order.
    pub requested_sources: Vec<String>,
}

/// Outcome for one source item within one run and scope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShiftSourceCompletenessV1 {
    /// Collection invocation that attempted the source item.
    pub run: CollectionRunId,
    /// Scope that contains the requested source.
    pub scope: CollectionScopeId,
    /// Exact source item from the scope's requested source set.
    pub source: String,
    /// Result for this source item; partial or absent evidence is not removal.
    pub state: ShiftCompletenessV1,
    /// Stable non-sensitive diagnostic code for non-complete outcomes.
    pub reason_code: Option<String>,
}

/// Stable public asset reference.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShiftAssetV1 {
    /// Canonical type-aware asset identity.
    pub id: AssetId,
    /// Broad asset class for this identity.
    pub kind: ShiftAssetKindV1,
}

/// One evidence-linked observation about an asset.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShiftObservationV1 {
    /// Stable observation identity.
    pub id: ObservationId,
    /// Asset identity referenced by this observation.
    pub asset: AssetId,
    /// Evidence record supporting this observation.
    pub evidence: EvidenceId,
    /// Typed source fact; configured and negotiated protocol facts are distinct.
    pub fact: ShiftFactV1,
}

/// Typed observations carried by the v1 handoff.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ShiftFactV1 {
    /// Algorithm use at an observed or inferred use site.
    AlgorithmUse {
        /// Normalized profile with explicit unknown/unsupported states.
        profile: ShiftAlgorithmProfileV1,
        /// Operation or explicit unknown state.
        operation: ShiftValueV1<String>,
    },
    /// Library capability, which is not proof of runtime algorithm use.
    LibraryCapability {
        /// Package identity of the library.
        package: ShiftPackageV1,
        /// Profiles the source reports as supported.
        profiles: Vec<ShiftAlgorithmProfileV1>,
    },
    /// Protocol configured in a system or endpoint.
    ConfiguredProtocol {
        /// Configured protocol profile.
        profile: ShiftValueV1<String>,
    },
    /// Protocol observed as negotiated at runtime.
    NegotiatedProtocol {
        /// Negotiated protocol profile.
        profile: ShiftValueV1<String>,
    },
    /// Nonsecret key role, size, and provider metadata.
    Key {
        /// Key role, never key material.
        role: ShiftValueV1<String>,
        /// Key length in bits when reported.
        bits: ShiftValueV1<u32>,
        /// Provider identity when reported.
        provider: ShiftValueV1<String>,
    },
    /// Nonsecret certificate metadata.
    Certificate {
        /// Lowercase SHA-256 fingerprint, when available.
        fingerprint_sha256: ShiftValueV1<String>,
        /// Issuer summary or explicit unknown state.
        issuer: ShiftValueV1<String>,
        /// Subject summary or explicit unknown state.
        subject: ShiftValueV1<String>,
        /// Public-key profile or explicit unknown state.
        public_key_profile: ShiftValueV1<String>,
        /// Signature profile or explicit unknown state.
        signature_profile: ShiftValueV1<String>,
    },
    /// Software package dependency; presence is not proof of algorithm use.
    Dependency {
        /// Exact package identity and version state.
        package: ShiftPackageV1,
    },
    /// Scoped endpoint metadata.
    Endpoint {
        /// Transport such as TCP or UDP.
        transport: ShiftValueV1<String>,
        /// Host identity, which may be omitted or redacted.
        host: ShiftValueV1<String>,
        /// Port when reported.
        port: ShiftValueV1<u16>,
    },
    /// A source fact retained without interpretation.
    Unknown {
        /// Source fact kind identifier.
        source_kind: String,
        /// Stable non-sensitive diagnostic code.
        reason_code: Option<String>,
    },
    /// A source fact whose declared vocabulary is not supported.
    Unsupported {
        /// Source fact kind identifier.
        source_kind: String,
        /// Version declared by the source.
        source_version: String,
    },
}

/// Evidence provenance for an observation, without an authenticity claim.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShiftEvidenceV1 {
    /// Stable evidence identity.
    pub id: EvidenceId,
    /// Producer collector identity.
    pub collector: CollectorId,
    /// Producer collector version.
    pub collector_version: String,
    /// Collection invocation.
    pub run: CollectionRunId,
    /// Collection scope for this evidence.
    pub scope: CollectionScopeId,
    /// Optional source locator; callers must authorize disclosure and may redact it.
    pub source_locator: Option<String>,
    /// RFC3339 observation time from the producer.
    pub observed_at: String,
    /// Direct or inferred source classification.
    pub kind: EvidenceKind,
    /// Source-reported confidence, not a risk score.
    pub confidence: Confidence,
    /// Optional source-content digest; this is not a signature or producer identity.
    pub source_sha256: Option<String>,
    /// Required for inferred facts, absent for direct facts.
    pub inference_rule: Option<String>,
}

/// Supported relationship kinds in the v1 handoff.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ShiftRelationshipKindV1 {
    /// Asset uses the target algorithm.
    UsesAlgorithm,
    /// Asset uses the target key.
    UsesKey,
    /// Asset uses the target certificate.
    UsesCertificate,
    /// Asset depends on the target asset.
    DependsOn,
    /// Asset was observed at the target endpoint.
    ObservedAt,
    /// Asset is provided by the target provider or library.
    ProvidedBy,
    /// Assets may alias one another but identity is not proven.
    PossibleAlias,
    /// Related assets without a stronger supported relation.
    RelatedTo,
    /// Protocol was negotiated at the target endpoint.
    NegotiatedAt,
    /// Protocol was configured for the target asset.
    ConfiguredFor,
    /// Key was stored in the target provider or store.
    StoredIn,
    /// Certificate was issued by the target authority.
    IssuedBy,
    /// Certificate or key was validated by the target entity.
    ValidatedBy,
    /// Source asset contains the target asset.
    Contains,
    /// Implementation provides the target protocol.
    ImplementsProtocol,
}

/// Evidence-backed directed relationship between assets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShiftRelationshipV1 {
    /// Stable relation identity.
    pub id: RelationshipId,
    /// Directed source asset.
    pub from: AssetId,
    /// Directed target asset.
    pub to: AssetId,
    /// Relationship semantics.
    pub kind: ShiftRelationshipKindV1,
    /// Supporting evidence IDs, sorted and unique.
    pub evidence: Vec<EvidenceId>,
}

/// Safe diagnostic associated with the exported records.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShiftDiagnosticV1 {
    /// Stable diagnostic code, not a raw source message.
    pub code: String,
    /// Optional stable subject ID or authorized source reference.
    pub subject: Option<String>,
}

/// Versioned canonical inventory handoff for CryptoShift.
///
/// Every collection is sorted by its stable identity. A snapshot digest binds
/// bytes/content only; it does not authenticate the producer or authorize use.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShiftInventoryV1 {
    /// Wire schema version; must equal [`SHIFT_INVENTORY_SCHEMA_VERSION`].
    pub schema_version: u32,
    /// Stable handoff asset-identity rules; must equal [`SHIFT_IDENTITY_VERSION`].
    pub identity_version: u32,
    /// Normalized algorithm/profile vocabulary; must equal [`SHIFT_NORMALIZATION_VERSION`].
    pub normalization_version: u32,
    /// Canonical source snapshot identity, not an authentication credential.
    pub source_snapshot_id: SnapshotId,
    /// Requested source scopes included in this handoff, sorted by scope ID.
    pub scopes: Vec<ShiftScopeV1>,
    /// Completeness for each requested source item, sorted by run/scope/source.
    pub source_completeness: Vec<ShiftSourceCompletenessV1>,
    /// Stable assets, sorted by asset ID.
    pub assets: Vec<ShiftAssetV1>,
    /// Evidence-linked observations, sorted by observation ID.
    pub observations: Vec<ShiftObservationV1>,
    /// Source evidence, sorted by evidence ID.
    pub evidence: Vec<ShiftEvidenceV1>,
    /// Directed relations, sorted by relationship ID.
    pub relationships: Vec<ShiftRelationshipV1>,
    /// Stable, safe diagnostics, sorted by code and subject.
    pub diagnostics: Vec<ShiftDiagnosticV1>,
}

impl ShiftInventoryV1 {
    /// Validate supported versions, canonical ordering, scopes, and references.
    ///
    /// This validates internal contract consistency only. It does not verify a
    /// producer signature, source authority, freshness outside the declared
    /// timestamps, or permission to disclose source locators.
    pub fn validate(&self) -> Result<(), ShiftContractError> {
        if self.schema_version != SHIFT_INVENTORY_SCHEMA_VERSION {
            return Err(ShiftContractError::UnsupportedSchemaVersion {
                actual: self.schema_version,
                expected: SHIFT_INVENTORY_SCHEMA_VERSION,
            });
        }
        if self.identity_version != SHIFT_IDENTITY_VERSION {
            return Err(ShiftContractError::UnsupportedIdentityVersion {
                actual: self.identity_version,
                expected: SHIFT_IDENTITY_VERSION,
            });
        }
        if self.normalization_version != SHIFT_NORMALIZATION_VERSION {
            return Err(ShiftContractError::UnsupportedNormalizationVersion {
                actual: self.normalization_version,
                expected: SHIFT_NORMALIZATION_VERSION,
            });
        }
        if !is_prefixed_sha256(self.source_snapshot_id.as_str()) {
            return Err(ShiftContractError::InvalidDigest);
        }

        sorted_unique_by(&self.scopes, |left, right| left.id.cmp(&right.id), "scopes")?;
        sorted_unique_by(
            &self.source_completeness,
            |left, right| {
                (&left.run, &left.scope, &left.source).cmp(&(
                    &right.run,
                    &right.scope,
                    &right.source,
                ))
            },
            "source_completeness",
        )?;
        sorted_unique_by(&self.assets, |left, right| left.id.cmp(&right.id), "assets")?;
        sorted_unique_by(
            &self.observations,
            |left, right| left.id.cmp(&right.id),
            "observations",
        )?;
        sorted_unique_by(
            &self.evidence,
            |left, right| left.id.cmp(&right.id),
            "evidence",
        )?;
        sorted_unique_by(
            &self.relationships,
            |left, right| left.id.cmp(&right.id),
            "relationships",
        )?;
        sorted_unique_by(
            &self.diagnostics,
            |left, right| (&left.code, &left.subject).cmp(&(&right.code, &right.subject)),
            "diagnostics",
        )?;

        let scope_map: BTreeMap<_, _> = self
            .scopes
            .iter()
            .map(|scope| (scope.id.clone(), scope))
            .collect();
        let asset_map: BTreeMap<_, _> = self
            .assets
            .iter()
            .map(|asset| (asset.id.clone(), asset))
            .collect();
        let evidence_map: BTreeMap<_, _> = self
            .evidence
            .iter()
            .map(|evidence| (evidence.id.clone(), evidence))
            .collect();
        let scopes_with_runs: BTreeSet<_> = self
            .source_completeness
            .iter()
            .map(|row| (row.run.clone(), row.scope.clone()))
            .collect();
        let covered_scope_sources: BTreeSet<_> = self
            .source_completeness
            .iter()
            .map(|row| (row.scope.clone(), row.source.clone()))
            .collect();
        let completeness_by_run_scope_source: BTreeMap<_, _> = self
            .source_completeness
            .iter()
            .map(|row| {
                (
                    (row.run.clone(), row.scope.clone(), row.source.clone()),
                    row.state,
                )
            })
            .collect();

        for scope in &self.scopes {
            validate_contract_id(scope.id.as_str(), "scope.id")?;
            validate_nullable_string(scope.tenant_id.as_deref(), "scope.tenant_id")?;
            for source in &scope.requested_sources {
                validate_contract_id(source, "scope.requested_sources")?;
            }
            sorted_unique_by(
                &scope.requested_sources,
                |left, right| left.cmp(right),
                "scope.requested_sources",
            )?;
            if scope
                .requested_sources
                .iter()
                .any(|source| !covered_scope_sources.contains(&(scope.id.clone(), source.clone())))
            {
                return Err(ShiftContractError::InvalidReference {
                    field: "source_completeness.missing_source",
                });
            }
        }

        for row in &self.source_completeness {
            let Some(scope) = scope_map.get(&row.scope) else {
                return Err(ShiftContractError::InvalidReference {
                    field: "source_completeness.scope",
                });
            };
            if !scope
                .requested_sources
                .iter()
                .any(|source| source == &row.source)
            {
                return Err(ShiftContractError::InvalidReference {
                    field: "source_completeness.source",
                });
            }
            validate_nullable_string(
                row.reason_code.as_deref(),
                "source_completeness.reason_code",
            )?;
            if row.state != ShiftCompletenessV1::Complete
                && row.reason_code.as_deref().is_none_or(str::is_empty)
            {
                return Err(ShiftContractError::MissingRequiredEvidence {
                    field: "source_completeness.reason_code",
                });
            }
        }

        for evidence in &self.evidence {
            validate_contract_id(&evidence.collector_version, "evidence.collector_version")?;
            validate_nullable_string(
                evidence.source_locator.as_deref(),
                "evidence.source_locator",
            )?;
            validate_nullable_string(
                evidence.inference_rule.as_deref(),
                "evidence.inference_rule",
            )?;
            let Some(scope) = scope_map.get(&evidence.scope) else {
                return Err(ShiftContractError::InvalidReference {
                    field: "evidence.scope",
                });
            };
            if !scopes_with_runs.contains(&(evidence.run.clone(), evidence.scope.clone())) {
                return Err(ShiftContractError::InvalidReference {
                    field: "evidence.run",
                });
            }
            if let Some(locator) = &evidence.source_locator {
                if !scope
                    .requested_sources
                    .iter()
                    .any(|source| source == locator)
                {
                    return Err(ShiftContractError::InvalidReference {
                        field: "evidence.source_locator",
                    });
                }
                let completeness_key = (
                    evidence.run.clone(),
                    evidence.scope.clone(),
                    locator.clone(),
                );
                let Some(state) = completeness_by_run_scope_source.get(&completeness_key) else {
                    return Err(ShiftContractError::InvalidReference {
                        field: "evidence.source_locator",
                    });
                };
                if matches!(
                    state,
                    ShiftCompletenessV1::Failed | ShiftCompletenessV1::NotInspected
                ) {
                    return Err(ShiftContractError::EvidenceContradictsCompleteness);
                }
            }
            if crate::validation::utc_seconds(&evidence.observed_at).is_err() {
                return Err(ShiftContractError::InvalidTimestamp);
            }
            if evidence.kind == EvidenceKind::Inferred
                && evidence.inference_rule.as_deref().is_none_or(str::is_empty)
            {
                return Err(ShiftContractError::MissingRequiredEvidence {
                    field: "evidence.inference_rule",
                });
            }
            if evidence.kind == EvidenceKind::Direct && evidence.inference_rule.is_some() {
                return Err(ShiftContractError::InvalidEvidenceClassification);
            }
            if evidence
                .source_sha256
                .as_deref()
                .is_some_and(|digest| !is_sha256(digest))
            {
                return Err(ShiftContractError::InvalidDigest);
            }
        }

        for observation in &self.observations {
            let Some(asset) = asset_map.get(&observation.asset) else {
                return Err(ShiftContractError::InvalidReference {
                    field: "observation.asset",
                });
            };
            if !evidence_map.contains_key(&observation.evidence) {
                return Err(ShiftContractError::InvalidReference {
                    field: "observation.evidence",
                });
            }
            observation.fact.validate()?;
            if observation.fact.asset_kind() != asset.kind {
                return Err(ShiftContractError::FactKindMismatch);
            }
        }

        for relationship in &self.relationships {
            if !asset_map.contains_key(&relationship.from) {
                return Err(ShiftContractError::InvalidReference {
                    field: "relationship.from",
                });
            }
            if !asset_map.contains_key(&relationship.to) {
                return Err(ShiftContractError::InvalidReference {
                    field: "relationship.to",
                });
            }
            if relationship.evidence.is_empty() {
                return Err(ShiftContractError::MissingRequiredEvidence {
                    field: "relationship.evidence",
                });
            }
            sorted_unique_by(
                &relationship.evidence,
                |left, right| left.cmp(right),
                "relationship.evidence",
            )?;
            if relationship
                .evidence
                .iter()
                .any(|id| !evidence_map.contains_key(id))
            {
                return Err(ShiftContractError::InvalidReference {
                    field: "relationship.evidence",
                });
            }
        }

        for diagnostic in &self.diagnostics {
            validate_contract_id(&diagnostic.code, "diagnostic.code")?;
            validate_nullable_string(diagnostic.subject.as_deref(), "diagnostic.subject")?;
        }

        Ok(())
    }
}

impl ShiftFactV1 {
    fn validate(&self) -> Result<(), ShiftContractError> {
        match self {
            Self::AlgorithmUse { profile, operation } => {
                profile.validate()?;
                validate_string_value(operation, "algorithm_use.operation")
            }
            Self::LibraryCapability { package, profiles } => {
                package.validate()?;
                profiles
                    .iter()
                    .try_for_each(ShiftAlgorithmProfileV1::validate)
            }
            Self::ConfiguredProtocol { profile } => {
                validate_string_value(profile, "configured_protocol.profile")
            }
            Self::NegotiatedProtocol { profile } => {
                validate_string_value(profile, "negotiated_protocol.profile")
            }
            Self::Key {
                role,
                bits,
                provider,
            } => {
                validate_string_value(role, "key.role")?;
                validate_value_metadata(bits, "key.bits")?;
                validate_string_value(provider, "key.provider")
            }
            Self::Certificate {
                fingerprint_sha256,
                issuer,
                subject,
                public_key_profile,
                signature_profile,
            } => {
                validate_string_value(fingerprint_sha256, "certificate.fingerprint_sha256")?;
                if let ShiftValueV1::Known { value } = fingerprint_sha256 {
                    if !is_sha256(value) {
                        return Err(ShiftContractError::InvalidDigest);
                    }
                }
                validate_string_value(issuer, "certificate.issuer")?;
                validate_string_value(subject, "certificate.subject")?;
                validate_string_value(public_key_profile, "certificate.public_key_profile")?;
                validate_string_value(signature_profile, "certificate.signature_profile")
            }
            Self::Dependency { package } => package.validate(),
            Self::Endpoint {
                transport,
                host,
                port,
            } => {
                validate_string_value(transport, "endpoint.transport")?;
                validate_string_value(host, "endpoint.host")?;
                validate_value_metadata(port, "endpoint.port")
            }
            Self::Unknown {
                source_kind,
                reason_code,
            } => {
                validate_contract_id(source_kind, "fact.source_kind")?;
                validate_nullable_string(reason_code.as_deref(), "fact.reason_code")
            }
            Self::Unsupported {
                source_kind,
                source_version,
            } => {
                validate_contract_id(source_kind, "fact.source_kind")?;
                validate_contract_id(source_version, "fact.source_version")
            }
        }
    }

    fn asset_kind(&self) -> ShiftAssetKindV1 {
        match self {
            Self::AlgorithmUse { .. } => ShiftAssetKindV1::AlgorithmUse,
            Self::LibraryCapability { .. } => ShiftAssetKindV1::LibraryCapability,
            Self::ConfiguredProtocol { .. } | Self::NegotiatedProtocol { .. } => {
                ShiftAssetKindV1::Protocol
            }
            Self::Key { .. } => ShiftAssetKindV1::Key,
            Self::Certificate { .. } => ShiftAssetKindV1::Certificate,
            Self::Dependency { .. } => ShiftAssetKindV1::Dependency,
            Self::Endpoint { .. } => ShiftAssetKindV1::Endpoint,
            Self::Unknown { .. } => ShiftAssetKindV1::Unknown,
            Self::Unsupported { .. } => ShiftAssetKindV1::Unsupported,
        }
    }
}

fn validate_nonempty(value: &str, field: &'static str) -> Result<(), ShiftContractError> {
    if value.is_empty() {
        return Err(ShiftContractError::InvalidFieldValue { field });
    }
    Ok(())
}

fn validate_contract_id(value: &str, field: &'static str) -> Result<(), ShiftContractError> {
    if value.is_empty()
        || value.len() > 512
        || value.trim() != value
        || value.chars().any(char::is_control)
    {
        return Err(ShiftContractError::InvalidFieldValue { field });
    }
    Ok(())
}

fn validate_nullable_string(
    value: Option<&str>,
    field: &'static str,
) -> Result<(), ShiftContractError> {
    if value.is_some_and(|value| value.chars().count() > 4096) {
        return Err(ShiftContractError::InvalidFieldValue { field });
    }
    Ok(())
}

fn validate_value_metadata<T>(
    value: &ShiftValueV1<T>,
    field: &'static str,
) -> Result<(), ShiftContractError> {
    match value {
        ShiftValueV1::Known { .. } | ShiftValueV1::NotApplicable => Ok(()),
        ShiftValueV1::Unknown { reason_code } => {
            validate_nullable_string(reason_code.as_deref(), field)
        }
        ShiftValueV1::Unsupported {
            source_version,
            source_value,
        } => {
            validate_nonempty(source_version, field)?;
            validate_nullable_string(source_value.as_deref(), field)
        }
    }
}

fn validate_string_value(
    value: &ShiftValueV1<String>,
    field: &'static str,
) -> Result<(), ShiftContractError> {
    validate_value_metadata(value, field)
}

fn is_sha256(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
}

fn is_prefixed_sha256(value: &str) -> bool {
    value.strip_prefix("sha256:").is_some_and(is_sha256)
}

fn sorted_unique_by<T>(
    items: &[T],
    compare: impl Fn(&T, &T) -> std::cmp::Ordering,
    collection: &'static str,
) -> Result<(), ShiftContractError> {
    for pair in items.windows(2) {
        match compare(&pair[0], &pair[1]) {
            std::cmp::Ordering::Equal => {
                return Err(ShiftContractError::DuplicateIdentifier { collection });
            }
            std::cmp::Ordering::Greater => {
                return Err(ShiftContractError::NonCanonicalOrder { collection });
            }
            std::cmp::Ordering::Less => {}
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{is_prefixed_sha256, is_sha256};

    #[test]
    fn snapshot_and_source_digest_forms_are_distinct_and_lowercase() {
        let digest = "a".repeat(64);
        let uppercase = "A".repeat(64);

        assert!(is_sha256(&digest));
        assert!(!is_sha256(&uppercase));
        assert!(!is_sha256(&digest[..63]));
        assert!(is_prefixed_sha256(&format!("sha256:{digest}")));
        assert!(!is_prefixed_sha256(&digest));
    }
}
