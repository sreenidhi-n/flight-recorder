package runtime

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"log/slog"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/tass-security/tass/internal/runtime/parsers"
	"github.com/tass-security/tass/internal/storage"
	"github.com/tass-security/tass/pkg/manifest"
)

// ReconcileConfig carries parameters for ReconcileWithStore.
type ReconcileConfig struct {
	LogFile  string
	Since    time.Duration
	RunBy    string
	Resolver Resolver
}

// ReconcileResult is the complete output of a reconciliation run.
type ReconcileResult struct {
	Run      storage.ReconciliationRun
	Findings []storage.ReconciliationFinding
}

// ReconcileWithStore reads observed records, resolves DNS, classifies each endpoint
// against the authorization state in SQLite, persists the run + findings + endpoint
// state, and returns the result.
//
// Finding types (D-56):
//   - authorized_reach:   matched a cap that is confirmed+merged (knownCapIDs)
//   - unreviewed_reach:   matched a cap that is merged-but-unreviewed (unreviewedMergedIDs)
//   - unauthorized_reach: matched a cap that is in the manifest but NOT in either set
//   - unanalyzed_reach:   no cap match in any TASS knowledge base (most severe)
func ReconcileWithStore(
	ctx context.Context,
	records []parsers.Record,
	m *manifest.Manifest,
	store storage.Store,
	repoID int64,
	cfg ReconcileConfig,
) (*ReconcileResult, error) {
	// T-14b: guard against reconciliation during an in-progress baseline scan.
	// The known set is incomplete until baseline is finalized.
	baselineStatus, err := store.GetBaselineStatus(ctx, repoID)
	if err != nil {
		slog.Warn("reconcile: get baseline status", "error", err)
	}
	if baselineStatus == "pending" || baselineStatus == "in_progress" {
		return nil, fmt.Errorf("reconcile: baseline scan in progress for repo %d; retry after baseline completes", repoID)
	}

	// Compute observation_sha from the raw log file.
	// Honest claim: "reproducible given the same input file, verifiable by hash."
	// The file is NOT persisted — only the hash (LL-2).
	obsSHA := ""
	if cfg.LogFile != "" {
		if raw, err := os.ReadFile(cfg.LogFile); err == nil {
			h := sha256.Sum256(raw)
			obsSHA = hex.EncodeToString(h[:])
		}
	}

	// Time filter.
	var since time.Time
	if cfg.Since > 0 {
		since = time.Now().UTC().Add(-cfg.Since)
	}

	// Deduplicate records into ObservedEndpoints keyed by IP:port.
	type epKey struct {
		ip   string
		port int
	}
	obs := make(map[epKey]*ObservedEndpoint)
	parsed := 0
	for _, rec := range records {
		if !since.IsZero() && rec.Start.Before(since) {
			continue
		}
		parsed++
		k := epKey{rec.DstAddr, rec.DstPort}
		if _, ok := obs[k]; !ok {
			obs[k] = &ObservedEndpoint{IP: rec.DstAddr, Port: rec.DstPort}
		}
		obs[k].HitCount++
	}

	// Resolve hostnames with bounded worker pool (AP-2).
	resolver := cfg.Resolver
	if resolver == nil {
		resolver = NewDNSResolver(2 * time.Second)
	}
	const dnsWorkers = 50
	type resolved struct {
		k        epKey
		hostname string
	}
	ch := make(chan resolved, len(obs))
	sem := make(chan struct{}, dnsWorkers)
	for k, ep := range obs {
		go func(k epKey, ep *ObservedEndpoint) {
			sem <- struct{}{}
			hostname := resolver.Lookup(ep.IP)
			<-sem
			ch <- resolved{k: k, hostname: hostname}
		}(k, ep)
	}
	for range obs {
		r := <-ch
		obs[r.k].Hostname = r.hostname
	}

	// Extract manifest endpoints (two-pass: explicit first, scraped fallback — LL-4).
	// llm_execution caps with declared Endpoints[] are included in Pass 1 (ZZ-1 / D-70).
	manifestEndpoints := ExtractNetworkEndpoints(m)

	// Whether any LLM wrapper cap in the manifest has no declared gateway endpoint.
	// When true, unmatched egress downgrades to wrapper_gateway_undeclared rather than
	// unanalyzed_reach — the wrapper cap accounts for the egress (incompletely); it is
	// not absent, so highest-severity unanalyzed_reach would be a false alarm (ZZ-1 / D-70).
	hasUndeclaredWrappers := HasUndeclaredWrapperCaps(m)

	// Fetch authorization state from SQLite (D-56).
	knownCapIDs, err := store.GetKnownCapIDs(ctx, repoID)
	if err != nil {
		return nil, fmt.Errorf("reconcile: get known cap IDs: %w", err)
	}
	unreviewedMergedIDs, err := store.GetUnreviewedMergedCapIDs(ctx, repoID)
	if err != nil {
		return nil, fmt.Errorf("reconcile: get unreviewed merged cap IDs: %w", err)
	}
	unreviewedSet := make(map[string]struct{}, len(unreviewedMergedIDs))
	for _, id := range unreviewedMergedIDs {
		unreviewedSet[id] = struct{}{}
	}

	// Compute current known_set_sha for disposition expiry checks (MM-1 / NN-1).
	knownSetSHA := ComputeKnownSetSHA(knownCapIDs)

	now := time.Now().UTC()
	runID := fmt.Sprintf("rec-%d-%d", repoID, now.UnixNano())

	var findings []storage.ReconciliationFinding

	// Classify each observed endpoint.
	for _, ep := range obs {
		dnsF := ep.Hostname == ""
		clusterKey := ""
		if dnsF {
			clusterKey = fmt.Sprintf("unresolved:%d", ep.Port)
		}

		matched := MatchesManifest(ep.Effective(), manifestEndpoints)
		findingID := fmt.Sprintf("rf-%s-%s-%d", runID, ep.IP, ep.Port)

		if matched != nil {
			findingType := classifyMatchedCap(matched.CapID, knownCapIDs, unreviewedSet)
			findings = append(findings, storage.ReconciliationFinding{
				ID:              findingID,
				RunID:           runID,
				RepoID:          repoID,
				FindingType:     findingType,
				IP:              ep.IP,
				Hostname:        ep.Hostname,
				Port:            ep.Port,
				HitCount:        ep.HitCount,
				DNSFailed:       dnsF,
				ClusterKey:      clusterKey,
				MatchedCapID:    matched.CapID,
				MatchedPattern:  matched.Pattern,
				MatchConfidence: matched.MatchSource,
			})
		} else {
			// Unmatched egress: classify based on whether an undeclared wrapper exists.
			// unanalyzed_reach  — no cap in any TASS knowledge base (highest severity).
			// wrapper_gateway_undeclared — an LLM wrapper cap is present but its gateway
			//   host was not declared in tass.contract.yaml; the cap accounts for the
			//   egress incompletely (ZZ-1 / D-70). Operator action: add gateway field.
			findingType := "unanalyzed_reach"
			if hasUndeclaredWrappers {
				findingType = "wrapper_gateway_undeclared"
			}
			findings = append(findings, storage.ReconciliationFinding{
				ID:          findingID,
				RunID:       runID,
				RepoID:      repoID,
				FindingType: findingType,
				IP:          ep.IP,
				Hostname:    ep.Hostname,
				Port:        ep.Port,
				HitCount:    ep.HitCount,
				DNSFailed:   dnsF,
				ClusterKey:  clusterKey,
			})
		}
	}

	sortFindings(findings)

	// Upsert unanalyzed_endpoint_state for unanalyzed_reach findings.
	for i := range findings {
		f := &findings[i]
		if f.FindingType != "unanalyzed_reach" {
			continue
		}
		existing, err := store.GetUnanalyzedEndpointState(ctx, repoID, f.IP, f.Port)
		if err != nil {
			return nil, fmt.Errorf("reconcile: get endpoint state %s:%d: %w", f.IP, f.Port, err)
		}
		stateID := fmt.Sprintf("ues-%d-%s-%d", repoID, f.IP, f.Port)
		if existing == nil {
			if err := store.UpsertUnanalyzedEndpointState(ctx, storage.UnanalyzedEndpointState{
				ID:          stateID,
				RepoID:      repoID,
				IP:          f.IP,
				Port:        f.Port,
				ClusterKey:  f.ClusterKey,
				FirstSeenAt: now,
				LastSeenAt:  now,
				LastSeenRun: runID,
			}); err != nil {
				return nil, fmt.Errorf("reconcile: upsert endpoint state: %w", err)
			}
		} else {
			stateID = existing.ID
			existing.LastSeenAt = now
			existing.LastSeenRun = runID
			if err := store.UpsertUnanalyzedEndpointState(ctx, *existing); err != nil {
				return nil, fmt.Errorf("reconcile: update endpoint state: %w", err)
			}
		}
		_ = stateID // used by disposition lookup callers; reconcile itself doesn't read it back
		_ = knownSetSHA
	}

	// Persist run header.
	run := storage.ReconciliationRun{
		ID:             runID,
		RepoID:         repoID,
		RunAt:          now,
		LogFile:        cfg.LogFile,
		ObservationSHA: obsSHA,
		ParsedRecords:  parsed,
		UniqueIPs:      len(obs),
		RunBy:          cfg.RunBy,
	}
	if err := store.SaveReconciliationRun(ctx, run); err != nil {
		return nil, fmt.Errorf("reconcile: save run: %w", err)
	}
	if err := store.SaveReconciliationFindings(ctx, findings); err != nil {
		return nil, fmt.Errorf("reconcile: save findings: %w", err)
	}

	return &ReconcileResult{Run: run, Findings: findings}, nil
}

// classifyMatchedCap returns the finding type for a cap that matched the manifest.
func classifyMatchedCap(capID string, known map[string]struct{}, unreviewed map[string]struct{}) string {
	if _, ok := known[capID]; ok {
		return "authorized_reach"
	}
	if _, ok := unreviewed[capID]; ok {
		return "unreviewed_reach"
	}
	return "unauthorized_reach"
}

// DispositionExpired reports whether d no longer suppresses the signal for an endpoint.
//
// Expiry rules (MM-1 / NN-1 / NN-2):
//   - nil disposition → never suppressed → always "expired" (fires)
//   - volume spike: currentHitCount ≥ 10 × d.HitCountAtTime → expires all dispositions
//   - code change: knownSetSHA changed → expires benign + ticketed (NOT false_positive)
func DispositionExpired(d *storage.UnanalyzedDisposition, currentKnownSetSHA string, currentHitCount int) bool {
	if d == nil {
		return true
	}
	// Volume spike axis (NN-1): fires for all disposition types.
	if d.HitCountAtTime > 0 && currentHitCount >= 10*d.HitCountAtTime {
		return true
	}
	// Code change axis: skipped for false_positive (NN-2).
	if d.Disposition != "false_positive" && d.KnownSetSHA != "" && d.KnownSetSHA != currentKnownSetSHA {
		return true
	}
	return false
}

// ComputeKnownSetSHA returns a stable SHA-256 of the sorted set of known cap IDs.
// Used as the code-change anchor for disposition expiry (MM-1 / NN-1).
func ComputeKnownSetSHA(ids map[string]struct{}) string {
	sorted := make([]string, 0, len(ids))
	for id := range ids {
		sorted = append(sorted, id)
	}
	sort.Strings(sorted)
	h := sha256.Sum256([]byte(strings.Join(sorted, ",")))
	return hex.EncodeToString(h[:])
}

// sortFindings sorts findings deterministically for output and storage.
func sortFindings(findings []storage.ReconciliationFinding) {
	sort.Slice(findings, func(i, j int) bool {
		a, b := findings[i], findings[j]
		if a.FindingType != b.FindingType {
			return a.FindingType < b.FindingType
		}
		ea := a.Hostname
		if ea == "" {
			ea = a.IP
		}
		eb := b.Hostname
		if eb == "" {
			eb = b.IP
		}
		if ea != eb {
			return ea < eb
		}
		return a.Port < b.Port
	})
}
