//! FOSS-335 wire types for the Cryptomap-to-Cryptopolicy assessment boundary.

use serde::{Deserialize, Serialize};

/// Envelope schema version. This is independent of both inventory and assessment schemas.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum PolicyContextVersion {
    /// First frozen policy-context envelope.
    #[serde(rename = "1")]
    V1,
}

/// ASCII-safe identifier accepted by both contract v1 and the consumer DTO.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct PolicyContextId(String);

impl PolicyContextId {
    /// Validate a stable identifier with the consumer's 128-byte boundary.
    pub fn parse(value: &str) -> Result<Self, &'static str> {
        let bytes = value.as_bytes();
        if bytes.is_empty()
            || bytes.len() > 128
            || !bytes[0].is_ascii_alphanumeric()
            || !bytes
                .iter()
                .all(|byte| byte.is_ascii_alphanumeric() || b"-._:/".contains(byte))
        {
            return Err("invalid policy-context identifier");
        }
        Ok(Self(value.to_owned()))
    }

    /// Borrow the validated original identifier.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for PolicyContextId {
    type Error = &'static str;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(&value)
    }
}

impl From<PolicyContextId> for String {
    fn from(value: PolicyContextId) -> Self {
        value.0
    }
}

/// Supported source inventory schema version.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(try_from = "u32", into = "u32")]
pub enum InventorySchemaVersion {
    /// Canonical Cryptomap InventorySnapshot schema 2.
    V2,
}

impl TryFrom<u32> for InventorySchemaVersion {
    type Error = &'static str;

    fn try_from(value: u32) -> Result<Self, Self::Error> {
        if value == 2 {
            Ok(Self::V2)
        } else {
            Err("unsupported inventory schema")
        }
    }
}

impl From<InventorySchemaVersion> for u32 {
    fn from(value: InventorySchemaVersion) -> Self {
        match value {
            InventorySchemaVersion::V2 => 2,
        }
    }
}

/// Versioned envelope that carries one assessment and source provenance references.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PolicyContextV1 {
    /// Independent envelope version.
    pub contract_version: PolicyContextVersion,
    /// Canonical source inventory schema; v1 accepts schema 2.
    pub inventory_schema: InventorySchemaVersion,
    /// Semantic version of the exact identifier normalization registry used.
    pub normalization_registry_version: String,
    /// Strict assessment DTO, serialized with Cryptopolicy's v1 snake_case field names.
    pub assessment_context: AssessmentContextV1,
    /// Selected canonical assets referenced by this assessment.
    pub assets: Vec<PolicyAssetReference>,
    /// Selected original evidence records; source locators may be redacted.
    pub evidence: Vec<PolicyEvidenceReference>,
    /// Relevant canonical edges, preserving direction and evidence references.
    pub relationships: Vec<PolicyRelationshipReference>,
    /// Relevant source conflicts; participants remain separate observations.
    pub conflicts: Vec<PolicyConflictReference>,
    /// Per-source coverage states used to derive the assessment summary.
    pub coverage: Vec<PolicyCoverageReference>,
    /// Stable, non-sensitive projection diagnostics.
    pub diagnostics: Vec<PolicyContextDiagnostic>,
}

/// Caller-supplied projection inputs. None of these values are inferred from a policy.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PolicyProjectionOptionsV1 {
    /// Caller-provided assessment correlation ID.
    pub assessment_id: PolicyContextId,
    /// One explicitly selected asset, use-site and activity.
    pub scope: AssessmentScopeV1,
    /// Exact operation to describe.
    pub operation: PolicyOperation,
    /// Explicit evaluation instant.
    pub evaluation_time: PolicyEvaluationTime,
    /// Optional caller-provided environment.
    pub environment: Option<PolicyContextId>,
    /// Explicit handling of potentially sensitive source locators.
    pub source_locators: PolicySourceLocatorMode,
    /// Caller-selected hard result limits; zero is invalid.
    pub limits: PolicyProjectionLimits,
}

/// Source-locator handling is explicit and reports every suppressed field.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PolicySourceLocatorMode {
    /// Include source locators when the caller is authorized to receive them.
    Include,
    /// Suppress source locators and record their field names in the envelope.
    Redact,
}

/// Hard projection limits; exceeding any limit fails without partial output.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PolicyProjectionLimits {
    /// Maximum selected assets.
    pub max_assets: usize,
    /// Maximum assessment observations.
    pub max_observations: usize,
    /// Maximum selected evidence records.
    pub max_evidence: usize,
    /// Maximum selected relationships.
    pub max_relationships: usize,
    /// Maximum selected conflicts.
    pub max_conflicts: usize,
    /// Maximum selected coverage records.
    pub max_coverage: usize,
    /// Maximum emitted diagnostics.
    pub max_diagnostics: usize,
    /// Maximum individual source or metadata field bytes.
    pub max_field_bytes: usize,
    /// Maximum source record nesting depth.
    pub max_nesting_depth: usize,
    /// Maximum serialized envelope bytes.
    pub max_serialized_bytes: usize,
}

/// Typed failure code. Error text must not contain raw source values or secrets.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PolicyContextErrorCode {
    /// Snapshot schema is not supported by the contract.
    UnsupportedInventorySchema,
    /// Snapshot failed digest or structural verification.
    UnverifiedSnapshot,
    /// A required canonical pointer cannot be resolved.
    MissingReference,
    /// A source record falls outside the explicit selected scope.
    OutOfScope,
    /// Source semantics map to more than one supported classification.
    AmbiguousClassification,
    /// A value cannot be represented by contract v1 without guessing.
    UnsupportedValue,
    /// A configured hard resource limit was exceeded.
    ResourceLimitExceeded,
    /// The projection options or generated DTO violate a contract invariant.
    InvalidContract,
}

/// Safe typed error without provider-controlled free-form messages.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PolicyContextError {
    /// Stable failure category.
    pub code: PolicyContextErrorCode,
    /// Original canonical record ID, if safe and available.
    pub subject_id: Option<String>,
    /// Namespaced field name, if available.
    pub field: Option<String>,
}

/// Exact target assessment schema version.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum AssessmentSchemaVersion {
    /// Cryptopolicy AssessmentContext v1.
    #[serde(rename = "1")]
    V1,
}

/// Supported Cryptopolicy operation vocabulary, copied to avoid a crate dependency.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyOperation {
    /// Encrypt data.
    Encrypt,
    /// Decrypt data.
    Decrypt,
    /// Create a signature.
    Sign,
    /// Verify a signature.
    Verify,
    /// Encapsulate key material.
    Encapsulate,
    /// Decapsulate key material.
    Decapsulate,
    /// Hash data.
    Hash,
    /// Agree on a shared key.
    KeyAgreement,
    /// Derive a key.
    DeriveKey,
}

/// One bound asset, use-site and activity. Distinct sessions require distinct contexts.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AssessmentScopeV1 {
    /// Original canonical asset ID.
    pub asset_id: PolicyContextId,
    /// Exact use-site or endpoint ID.
    pub use_site_id: PolicyContextId,
    /// Caller-supplied activity or session ID; never synthesized from time or asset identity.
    pub activity_id: PolicyContextId,
}

/// Explicit UTC evaluation instant; no hidden wall-clock reads are permitted.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyEvaluationTime {
    /// Milliseconds since 1970-01-01T00:00:00Z.
    pub unix_millis: i64,
}

/// Assessment coverage summary, kept separate from evidence confidence.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyAssessmentCoverage {
    /// No requested source was inspected.
    Uninspected,
    /// Some requested sources were partial, failed, unsupported or not inspected.
    Partial,
    /// All requested sources were inspected; this remains a source claim, not attestation.
    Complete,
}

/// Fully scoped assessment input matching Cryptopolicy AssessmentContext v1 JSON.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AssessmentContextV1 {
    /// Exact supported assessment wire schema.
    pub schema_version: AssessmentSchemaVersion,
    /// Caller-provided assessment correlation ID.
    pub assessment_id: PolicyContextId,
    /// Original canonical Cryptomap SnapshotId.
    pub snapshot_id: PolicyContextId,
    /// One explicitly selected target/use-site/activity.
    pub scope: AssessmentScopeV1,
    /// Caller-selected operation; it is never inferred from a policy rule.
    pub operation: PolicyOperation,
    /// Caller-provided evaluation instant.
    pub evaluation_time: PolicyEvaluationTime,
    /// Explicit environment, if supplied.
    pub environment: Option<PolicyContextId>,
    /// Summary of the selected sources' coverage.
    pub coverage: PolicyAssessmentCoverage,
    /// Stable IDs of sources that were not fully inspected.
    pub uninspected_sources: Vec<PolicyContextId>,
    /// Independent source assertions; order carries no priority.
    pub observations: Vec<PolicyAssessmentObservation>,
}

/// Cryptographic fact classification accepted by AssessmentContext v1.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyObservationKind {
    /// Directly observed cryptographic operation.
    DirectOperation,
    /// A protocol suite negotiated on one concrete session.
    NegotiatedProtocol,
    /// Configuration, not proof of execution.
    Configuration,
    /// Installed dependency or available primitive, not proof of use.
    InstalledDependency,
    /// Provider-advertised support, not proof of use.
    ProviderCapability,
    /// Explicitly inferred hypothesis.
    Inferred,
}

/// Exact meaning of a typed algorithm parameter.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyParameterKind {
    /// Cryptographic key length in bits.
    KeyBits,
    /// Fixed-output hash length in bits.
    HashOutputBits,
    /// Exact named algorithm parameter set.
    NamedSet,
}

/// Typed parameter value; numeric sizes and names cannot be confused.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum PolicyParameterValue {
    /// Exact unsigned bit count.
    Bits(u32),
    /// Exact parameter-set identifier.
    Name(PolicyContextId),
}

/// One explicitly typed algorithm parameter.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyObservedParameter {
    /// Parameter interpretation.
    pub kind: PolicyParameterKind,
    /// Exact numeric or named value.
    pub value: PolicyParameterValue,
}

/// Confidence vocabulary accepted by AssessmentContext v1.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyAssessmentConfidence {
    /// Weak or speculative source claim.
    Low,
    /// Intermediate or incomplete source claim.
    Medium,
    /// High-quality source claim; not proof of authenticity.
    High,
}

/// Optional claimed properties of one fact. `source_quality` is always null
/// in a Cryptomap projection; only an independent consumer verifier can set it.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyCryptoProperties {
    /// Claimed security category.
    pub security_category: Option<u8>,
    /// Exact key length, when observed.
    pub key_size_bits: Option<u32>,
    /// Claimed data sensitivity.
    pub data_sensitivity: Option<PolicyDataSensitivity>,
    /// Exact provider ID.
    pub provider_id: Option<PolicyContextId>,
    /// Claimed key protection class.
    pub key_protection: Option<PolicyKeyProtection>,
    /// Claimed key exportability.
    pub key_exportable: Option<bool>,
    /// Always serializes as null; evidence verification is a consumer responsibility.
    pub source_quality: (),
}

/// Data classification vocabulary.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyDataSensitivity {
    /// Public data.
    Public,
    /// Internal data.
    Internal,
    /// Confidential data.
    Confidential,
    /// Restricted data.
    Restricted,
}

/// Claimed key-protection vocabulary.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyKeyProtection {
    /// Software-resident.
    Software,
    /// Hardware-backed.
    HardwareBacked,
    /// Hardware security module protected.
    HardwareSecurityModule,
}

/// One independent original observation projected without joining sibling records.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyAssessmentObservation {
    /// Original Cryptomap ObservationId.
    pub observation_id: PolicyContextId,
    /// Original source/collector ID.
    pub source_id: PolicyContextId,
    /// Original evidence ID, if known.
    pub evidence_ref: Option<PolicyContextId>,
    /// Exact same scope as the enclosing assessment.
    pub scope: AssessmentScopeV1,
    /// Direct, negotiated, configured, capability, dependency or inferred classification.
    pub kind: PolicyObservationKind,
    /// Operation described by this source, when exact.
    pub operation: Option<PolicyOperation>,
    /// Exact algorithm identity, without alias normalization.
    pub algorithm_id: Option<PolicyContextId>,
    /// Exact profile identity, without security judgments.
    pub profile_id: Option<PolicyContextId>,
    /// Exact typed parameter, if present.
    pub parameter: Option<PolicyObservedParameter>,
    /// Claimed crypto attributes; never independently verified here.
    pub properties: Option<PolicyCryptoProperties>,
    /// Source-supplied UTC instant.
    pub observed_at: PolicyEvaluationTime,
    /// Normalized consumer confidence; exact source confidence remains in provenance.
    pub confidence: PolicyAssessmentConfidence,
}

/// Canonical asset identifier and type retained by the envelope.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PolicyAssetReference {
    /// Original canonical AssetId.
    pub asset_id: PolicyContextId,
    /// Stable asset-family tag.
    pub asset_kind: PolicyAssetKind,
}

/// Stable asset-family vocabulary for v1 sidecars.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyAssetKind {
    /// Direct algorithm use.
    AlgorithmUse,
    /// Key metadata.
    Key,
    /// Certificate metadata.
    Certificate,
    /// Configured or negotiated protocol.
    Protocol,
    /// Scoped endpoint.
    Endpoint,
    /// Package or library dependency.
    Library,
    /// Runtime implementation.
    Runtime,
    /// Key store.
    KeyStore,
    /// Source use-site.
    SourceUse,
    /// Trust anchor.
    TrustAnchor,
    /// Namespaced source extension.
    Extension,
    /// Crypto provider.
    Provider,
    /// Crypto implementation.
    CryptoImplementation,
    /// Issuing authority.
    Authority,
    /// Detailed algorithm.
    DetailedAlgorithm,
    /// Detailed key.
    DetailedKey,
    /// Detailed certificate.
    DetailedCertificate,
    /// Detailed protocol.
    DetailedProtocol,
    /// Detailed dependency.
    DetailedDependency,
    /// Detailed implementation.
    DetailedImplementation,
    /// Explicit unknown or unsupported asset family.
    Unknown,
}

/// Original evidence classification, separate from consumer confidence.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyEvidenceKind {
    /// Direct collection.
    Direct,
    /// Inferred evidence.
    Inferred,
}

/// Original Cryptomap confidence vocabulary, including values absent from the target schema.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicySourceConfidence {
    /// Confidence was not supplied.
    Unknown,
    /// Low confidence.
    Low,
    /// Medium confidence.
    Medium,
    /// High confidence.
    High,
    /// Collector marked the source confirmed.
    Confirmed,
}

/// Original evidence object retained for external provenance verification.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PolicyEvidenceReference {
    /// Original canonical EvidenceId.
    pub evidence_id: PolicyContextId,
    /// Collector identity.
    pub collector_id: PolicyContextId,
    /// Collector implementation version.
    pub collector_version: String,
    /// Original collection run.
    pub collection_run_id: PolicyContextId,
    /// Source locator, or null when redacted.
    pub source: Option<String>,
    /// Source-supplied RFC 3339 observation instant.
    pub observed_at: String,
    /// Original direct or inferred classification.
    pub kind: PolicyEvidenceKind,
    /// Original source confidence, before target normalization.
    pub confidence: PolicySourceConfidence,
    /// Optional digest of source content; never source content itself.
    pub source_sha256: Option<String>,
    /// Original inference rule, when applicable.
    pub inference_rule: Option<String>,
    /// Stable names of source fields omitted by redaction.
    pub redacted_fields: Vec<String>,
}

/// Direction-aware relation retained as original IDs.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PolicyRelationshipReference {
    /// Original canonical RelationshipId.
    pub relationship_id: PolicyContextId,
    /// Original source asset ID.
    pub from_asset_id: PolicyContextId,
    /// Original target asset ID.
    pub to_asset_id: PolicyContextId,
    /// Stable source relationship vocabulary.
    pub kind: PolicyRelationshipKind,
    /// Supporting original evidence IDs.
    pub evidence_ids: Vec<PolicyContextId>,
}

/// Relationship vocabulary retained by the policy envelope.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyRelationshipKind {
    /// Uses algorithm.
    UsesAlgorithm,
    /// Uses key.
    UsesKey,
    /// Uses certificate.
    UsesCertificate,
    /// Depends on.
    DependsOn,
    /// Observed at.
    ObservedAt,
    /// Provided by.
    ProvidedBy,
    /// Possible alias.
    PossibleAlias,
    /// Related to.
    RelatedTo,
    /// Negotiated at.
    NegotiatedAt,
    /// Configured for.
    ConfiguredFor,
    /// Stored in.
    StoredIn,
    /// Issued by.
    IssuedBy,
    /// Validated by.
    ValidatedBy,
    /// Contains.
    Contains,
    /// Implements protocol.
    ImplementsProtocol,
}

/// Original conflict reference; source values may be omitted by redaction.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PolicyConflictReference {
    /// Original canonical ConflictId.
    pub conflict_id: PolicyContextId,
    /// Original affected asset ID.
    pub asset_id: PolicyContextId,
    /// Namespaced conflicting property.
    pub property: String,
    /// Shared source context, if known.
    pub context: Option<String>,
    /// Original UTC-hour bucket.
    pub utc_hour: i64,
    /// Distinct values and the original observations supporting each value.
    pub values: Vec<PolicyConflictValue>,
}

/// One conflict value and its original observation references.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PolicyConflictValue {
    /// Source value, or null when redacted.
    pub value: Option<String>,
    /// Original observations supporting this value.
    pub observation_ids: Vec<PolicyContextId>,
}

/// Per-source collection state retained without flattening failures into absence.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PolicyCoverageReference {
    /// Exact canonical scope item.
    pub scope_item: String,
    /// Original Cryptomap coverage state.
    pub state: PolicyCoverageState,
}

/// Original Cryptomap coverage vocabulary.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyCoverageState {
    /// Inspected and at least one observation was found.
    InspectedObserved,
    /// Inspected and no observation was found.
    InspectedNoObservation,
    /// Not inspected.
    NotInspected,
    /// Unsupported by the collector or projection.
    Unsupported,
    /// Collection failed.
    Failed,
    /// Collection was partial.
    Partial,
}

/// Stable diagnostic code; messages never include raw source values.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyDiagnosticCode {
    /// Inventory schema is unsupported.
    UnsupportedInventorySchema,
    /// Snapshot did not pass canonical digest/integrity verification.
    UnverifiedSnapshot,
    /// A required source reference is missing.
    MissingReference,
    /// A source reference points outside the selected scope.
    OutOfScope,
    /// Source semantics cannot be classified unambiguously.
    AmbiguousClassification,
    /// A value has no representation in contract v1.
    UnsupportedValue,
    /// A source field was omitted by explicit redaction.
    RedactedField,
    /// A configured projection resource limit was exceeded.
    ResourceLimitExceeded,
    /// Source confidence was normalized to the narrower AssessmentContext vocabulary.
    ConfidenceNormalized,
    /// Sub-millisecond precision was removed from the AssessmentContext timestamp.
    TimestampPrecisionNormalized,
}

/// Non-sensitive diagnostic reference.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PolicyContextDiagnostic {
    /// Stable diagnostic code.
    pub code: PolicyDiagnosticCode,
    /// Diagnostic severity; error diagnostics never appear in a successful context.
    pub severity: PolicyDiagnosticSeverity,
    /// Original canonical record ID, if known.
    pub subject_id: Option<PolicyContextId>,
    /// Namespaced field name, if known.
    pub field: Option<String>,
}

/// Severity of a contract diagnostic.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyDiagnosticSeverity {
    /// Informational redaction or normalization notice.
    Info,
    /// Non-fatal unmapped record retained as a diagnostic.
    Warning,
}
