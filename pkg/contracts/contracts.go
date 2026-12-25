// Package contracts defines the shared types used across all TASS packages.
// These types are the single source of truth for capability representation,
// scan output, and verification decisions.
package contracts

import "time"

// CapCategory represents the kind of capability detected.
type CapCategory string

const (
	CatExternalDep   CapCategory = "external_dependency"
	CatExternalAPI   CapCategory = "external_api"
	CatDatabaseOp    CapCategory = "database_operation"
	CatNetworkAccess CapCategory = "network_access"
	CatFileSystem    CapCategory = "filesystem_operation"
	CatPrivilege     CapCategory = "privilege_pattern"
	// CatLLMExecution flags HTTP calls or SDK usage that directly targets a
	// known large-language-model provider API (OpenAI, Anthropic, Gemini, etc.).
	// These receive stricter review and block the PR if fuzz tests are absent.
	CatLLMExecution  CapCategory = "llm_execution"
)

// DetectionLayer identifies which scanner layer produced a capability.
type DetectionLayer string

const (
	LayerDependency DetectionLayer = "layer0_dependency"
	LayerAST        DetectionLayer = "layer1_ast"
)

// CodeLocation records where in the source a capability was detected.
type CodeLocation struct {
	File   string `json:"file" yaml:"file"`
	Line   int    `json:"line,omitempty" yaml:"line,omitempty"`
	Column int    `json:"column,omitempty" yaml:"column,omitempty"`
}

// Capability is a single detected capability. IDs must be deterministic:
// derived from (category + source_identifier + canonical_name), never
// from line numbers or file offsets.
type Capability struct {
	ID          string         `json:"id" yaml:"id"`
	Name        string         `json:"name" yaml:"name"`
	Category    CapCategory    `json:"category" yaml:"category"`
	Source      DetectionLayer `json:"source" yaml:"source"`
	Location    CodeLocation   `json:"location" yaml:"location"`
	// Locations accumulates all call-site locations when the same capability ID
	// is detected in multiple files. The primary Location above holds the first
	// occurrence; additional occurrences are appended here (BP-3 fix).
	Locations   []CodeLocation `json:"locations,omitempty" yaml:"locations,omitempty"`
	Confidence  float64        `json:"confidence" yaml:"confidence"`
	RawEvidence string         `json:"raw_evidence" yaml:"raw_evidence"`

	// Set when a tass.contract.yaml rule blocks this capability.
	// Contract violations are hard blocks — they cannot be confirmed or reverted
	// via slash commands; only by updating tass.contract.yaml itself.
	ContractViolated        bool   `json:"contract_violated,omitempty" yaml:"contract_violated,omitempty"`
	ContractViolationReason string `json:"contract_violation_reason,omitempty" yaml:"contract_violation_reason,omitempty"`

	// Endpoints holds specific network endpoints (hostnames, URLs) associated with this
	// capability. Populated by Layer 1 AST rules for network_access and external_api caps
	// starting with T-9. Empty for pre-T-9 caps — scraper fallback applies (AP-5 / LL-4).
	Endpoints []string `json:"endpoints,omitempty" yaml:"endpoints,omitempty"`
}

// GapKind classifies why a CoverageGap exists. The two kinds have opposite
// reliability implications: not_scanned is a real hole; not_compared is
// conservative over-inclusion (D-24, J-2).
type GapKind string

const (
	// GapNotScanned means the HEAD file fetch failed — the file was genuinely
	// unexamined. Every capability it might contain is invisible to this scan.
	// These gaps count toward the operational-failure threshold (D-25).
	GapNotScanned GapKind = "not_scanned"

	// GapNotCompared means the file WAS scanned at HEAD; all its capabilities
	// surface as novel because the base version was unavailable or incomparable
	// (new file, renamed file with extension change). Over-inclusive, safe direction.
	// These gaps do NOT count toward the operational-failure threshold.
	GapNotCompared GapKind = "not_compared"

	// GapStaleSHA means a file that GitHub marked as modified/renamed was absent
	// at the base SHA — a contradiction indicating a stale or invalid base SHA.
	// The file WAS scanned at HEAD so all caps appear novel (same as not_compared).
	// These gaps count toward the stale-SHA operational-failure threshold (K-1).
	GapStaleSHA GapKind = "stale_sha"

	// GapTransitiveUnanalyzed indicates that transitive/indirect dependencies for an
	// ecosystem are present but were not individually analyzed because no lockfile
	// (poetry.lock, package-lock.json) was available at scan time.
	//
	// Path holds an ecosystem token ("python", "javascript") — NOT a file path,
	// despite the field name. One gap per ecosystem per scan.
	GapTransitiveUnanalyzed GapKind = "transitive_unanalyzed"
)

// CoverageGap records a file that TASS was unable to scan or compare at the
// expected ref. Gaps are disclosed in PR comments and check run summaries; they
// do not abort the scan. "TASS never reports coverage it does not have." (D-20)
type CoverageGap struct {
	Path   string  `json:"path"`
	Ref    string  `json:"ref"`
	Reason string  `json:"reason"`
	Kind   GapKind `json:"kind"`
}

// CapabilitySet is the complete output of a scan run.
type CapabilitySet struct {
	RepoRoot     string       `json:"repo_root"`
	ScanTime     time.Time    `json:"scan_time"`
	CommitSHA    string       `json:"commit_sha,omitempty"`
	Capabilities []Capability `json:"capabilities"`
	// AllHeadCapabilities holds every capability detected at the PR head BEFORE
	// base-subtraction (AP-1) and manifest diffing. Used by the CRS pipeline (T-4b)
	// to record what is present in the head — not just what is novel.
	// json:"-" ensures this field is NEVER serialized into capabilities_json storage.
	AllHeadCapabilities []Capability `json:"-"`
}

// VerificationDecision is a developer's confirm/revert choice.
type VerificationDecision string

const (
	DecisionConfirm VerificationDecision = "confirm"
	DecisionRevert  VerificationDecision = "revert"
)

// VerificationReceipt records a developer's decision about a capability.
type VerificationReceipt struct {
	CapabilityID  string               `json:"capability_id"`
	Decision      VerificationDecision `json:"decision"`
	Justification string               `json:"justification,omitempty"`
	DecidedBy     string               `json:"decided_by"`
	DecidedAt     time.Time            `json:"decided_at"`
}
