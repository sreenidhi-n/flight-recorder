package runtime_test

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/tass-security/tass/internal/runtime"
	"github.com/tass-security/tass/internal/runtime/parsers"
	"github.com/tass-security/tass/internal/storage"
	"github.com/tass-security/tass/pkg/contracts"
	"github.com/tass-security/tass/pkg/manifest"
)

// --- Test 1: unanalyzed_reach fires for endpoint with no cap in any TASS knowledge base ---

func TestReconcile_UnanalyzedReach_FiresWhenNoCapMatch(t *testing.T) {
	m := &manifest.Manifest{
		Version: "1",
		Capabilities: []manifest.ManifestEntry{
			{
				ID:       "ast:go:stripe.com:Client",
				Name:     "stripe.com API",
				Category: contracts.CatNetworkAccess,
				Note:     "stripe.com",
			},
		},
	}

	// Observed endpoint has NO match in the manifest.
	records := []parsers.Record{
		{DstAddr: "198.51.100.42", DstPort: 443, Start: time.Now()},
	}

	store := newReconcileMemStore()
	// Known caps: only stripe cap is authorized.
	store.knownCapIDs = map[string]struct{}{"ast:go:stripe.com:Client": {}}

	resolver := runtime.NewMapResolver(map[string]string{"198.51.100.42": "unknown.example.internal"})
	result, err := runtime.ReconcileWithStore(context.Background(), records, m, store, 1, runtime.ReconcileConfig{
		Resolver: resolver,
	})
	if err != nil {
		t.Fatalf("ReconcileWithStore: %v", err)
	}

	if len(result.Findings) != 1 {
		t.Fatalf("want 1 finding, got %d", len(result.Findings))
	}
	f := result.Findings[0]
	if f.FindingType != "unanalyzed_reach" {
		t.Errorf("want finding_type=unanalyzed_reach, got %q", f.FindingType)
	}
	if f.MatchedCapID != "" {
		t.Errorf("unanalyzed_reach should have no matched cap, got %q", f.MatchedCapID)
	}
}

// --- Test 2: benign disposition suppresses re-fire; expires on known_set change (NN-1/NN-2) ---

func TestDispositionExpired_BenignSuppressesUntilKnownSetChanges(t *testing.T) {
	sha1 := "aaaaaa"
	sha2 := "bbbbbb" // different SHA = code change

	d := &storage.UnanalyzedDisposition{
		ID:             "disp-1",
		Disposition:    "benign",
		KnownSetSHA:    sha1,
		HitCountAtTime: 10,
	}

	// Active disposition: same SHA, hit count below 10x threshold.
	if runtime.DispositionExpired(d, sha1, 15) {
		t.Error("benign disposition should NOT be expired: same SHA, hits 15 < 10*10=100")
	}

	// Expires on code change (known_set_sha changed).
	if !runtime.DispositionExpired(d, sha2, 15) {
		t.Error("benign disposition SHOULD be expired: SHA changed")
	}

	// Expires on volume spike (10x frozen anchor: 10 * 10 = 100).
	if !runtime.DispositionExpired(d, sha1, 100) {
		t.Error("benign disposition SHOULD be expired: 100 >= 10*10")
	}
}

func TestDispositionExpired_FalsePositiveSkipsCodeChangeAxis(t *testing.T) {
	sha1 := "aaaaaa"
	sha2 := "bbbbbb"

	d := &storage.UnanalyzedDisposition{
		ID:             "disp-fp",
		Disposition:    "false_positive",
		KnownSetSHA:    sha1,
		HitCountAtTime: 10,
	}

	// false_positive is NOT expired by code change (NN-2).
	if runtime.DispositionExpired(d, sha2, 15) {
		t.Error("false_positive should NOT expire on code change (NN-2)")
	}

	// false_positive IS expired by volume spike.
	if !runtime.DispositionExpired(d, sha1, 100) {
		t.Error("false_positive SHOULD expire on volume spike (100 >= 10*10)")
	}
}

func TestDispositionExpired_NilDispositionAlwaysFires(t *testing.T) {
	if !runtime.DispositionExpired(nil, "anySHA", 0) {
		t.Error("nil disposition should always be 'expired' (fires)")
	}
}

// --- Test 3: match_confidence explicit vs scraped (LL-4 / AP-5) ---

func TestReconcile_MatchConfidence_ExplicitBeatsScraped(t *testing.T) {
	// Pre-T-9 cap: no Endpoints[], only Name/Note for scraping.
	preT9Entry := manifest.ManifestEntry{
		ID:       "ast:go:old-api:Client",
		Name:     "old-api.example.com",
		Category: contracts.CatNetworkAccess,
		// No Endpoints field → scraper fallback.
	}
	// Post-T-9 cap: explicit Endpoints[] field.
	postT9Entry := manifest.ManifestEntry{
		ID:        "ast:go:new-api:Client",
		Name:      "new-api.example.com",
		Category:  contracts.CatNetworkAccess,
		Endpoints: []string{"https://new-api.example.com"},
	}

	m := &manifest.Manifest{Version: "1", Capabilities: []manifest.ManifestEntry{preT9Entry, postT9Entry}}
	endpoints := runtime.ExtractNetworkEndpoints(m)

	// Find each entry.
	foundOld, foundNew := "", ""
	for _, ep := range endpoints {
		switch ep.CapID {
		case preT9Entry.ID:
			foundOld = ep.MatchSource
		case postT9Entry.ID:
			foundNew = ep.MatchSource
		}
	}
	if foundOld != "scraped" {
		t.Errorf("pre-T-9 cap: want MatchSource=scraped, got %q", foundOld)
	}
	if foundNew != "explicit" {
		t.Errorf("post-T-9 cap: want MatchSource=explicit, got %q", foundNew)
	}

	// Now reconcile: "new-api.example.com" should have match_confidence=explicit.
	records := []parsers.Record{
		{DstAddr: "198.51.100.10", DstPort: 443, Start: time.Now()},
	}
	store := newReconcileMemStore()
	store.knownCapIDs = map[string]struct{}{postT9Entry.ID: {}}

	result, err := runtime.ReconcileWithStore(context.Background(), records, m, store, 1, runtime.ReconcileConfig{
		Resolver: runtime.NewMapResolver(map[string]string{"198.51.100.10": "new-api.example.com"}),
	})
	if err != nil {
		t.Fatalf("ReconcileWithStore: %v", err)
	}
	if len(result.Findings) != 1 {
		t.Fatalf("want 1 finding, got %d", len(result.Findings))
	}
	f := result.Findings[0]
	if f.MatchConfidence != "explicit" {
		t.Errorf("want match_confidence=explicit, got %q", f.MatchConfidence)
	}
	if f.FindingType != "authorized_reach" {
		t.Errorf("want authorized_reach, got %q", f.FindingType)
	}
}

// --- Test 4: DNS-failed clustering — N IPs on :443 → one cluster_key, not N separate findings ---

func TestReconcile_DNSFailed_ClusterKey(t *testing.T) {
	m := &manifest.Manifest{Version: "1"}

	// Three different IPs, all DNS-failed, all on :443.
	records := []parsers.Record{
		{DstAddr: "10.0.0.1", DstPort: 443, Start: time.Now()},
		{DstAddr: "10.0.0.2", DstPort: 443, Start: time.Now()},
		{DstAddr: "10.0.0.3", DstPort: 443, Start: time.Now()},
	}

	store := newReconcileMemStore()
	// Resolver fails for all IPs.
	result, err := runtime.ReconcileWithStore(context.Background(), records, m, store, 1, runtime.ReconcileConfig{
		Resolver: runtime.NewMapResolver(map[string]string{}), // empty → all DNS failures
	})
	if err != nil {
		t.Fatalf("ReconcileWithStore: %v", err)
	}

	// All three should be unanalyzed_reach with cluster_key = "unresolved:443".
	if len(result.Findings) != 3 {
		t.Fatalf("want 3 findings, got %d", len(result.Findings))
	}
	for _, f := range result.Findings {
		if f.FindingType != "unanalyzed_reach" {
			t.Errorf("IP %s: want unanalyzed_reach, got %q", f.IP, f.FindingType)
		}
		if f.ClusterKey != "unresolved:443" {
			t.Errorf("IP %s: want cluster_key=unresolved:443, got %q", f.IP, f.ClusterKey)
		}
		if !f.DNSFailed {
			t.Errorf("IP %s: want DNSFailed=true", f.IP)
		}
	}
}

// --- Test 2b: pre-T-9 scraped fallback does NOT produce false unanalyzed_reach (day-one install) ---

// TestReconcile_PreT9Cap_ScrapedFallback_NoFalseFlood is the false-alarm-storm test.
// A fresh install has a manifest full of pre-T-9 caps (no Endpoints[] populated).
// Observed traffic to those caps must classify via the scraper path as authorized_reach
// or unreviewed_reach — NOT as unanalyzed_reach, which would flood the operator with
// alerts for all existing traffic on the day they install T-9.
func TestReconcile_PreT9Cap_ScrapedFallback_NoFalseFlood(t *testing.T) {
	// Pre-T-9 manifest: hostname is in the Name field, no Endpoints[].
	preT9 := manifest.ManifestEntry{
		ID:       "ast:go:stripe:Client",
		Name:     "api.stripe.com",
		Category: contracts.CatNetworkAccess,
		// No Endpoints field — exactly as produced by tass init before T-9.
	}
	m := &manifest.Manifest{Version: "1", Capabilities: []manifest.ManifestEntry{preT9}}

	records := []parsers.Record{
		{DstAddr: "54.100.1.1", DstPort: 443, Start: time.Now()},
	}

	store := newReconcileMemStore()
	store.knownCapIDs = map[string]struct{}{preT9.ID: {}} // authorized (confirmed+merged)

	result, err := runtime.ReconcileWithStore(context.Background(), records, m, store, 1, runtime.ReconcileConfig{
		Resolver: runtime.NewMapResolver(map[string]string{"54.100.1.1": "api.stripe.com"}),
	})
	if err != nil {
		t.Fatalf("ReconcileWithStore: %v", err)
	}
	if len(result.Findings) != 1 {
		t.Fatalf("want 1 finding, got %d", len(result.Findings))
	}
	f := result.Findings[0]
	// Must classify as authorized_reach, not unanalyzed_reach.
	// An unanalyzed_reach here means the scraper fallback is broken and every
	// pre-T-9 cap floods the operator with false alarms on day-one install.
	if f.FindingType != "authorized_reach" {
		t.Errorf("pre-T-9 scraped cap: want authorized_reach, got %q (false-alarm storm on day-one install)", f.FindingType)
	}
	if f.MatchConfidence != "scraped" {
		t.Errorf("pre-T-9 cap: want match_confidence=scraped, got %q", f.MatchConfidence)
	}
}

// --- Test 3b: slow-ramp expiry — intermediate values don't fire, exact boundary does (NN-1) ---

// TestDispositionExpired_SlowRamp proves that DispositionExpired uses the FROZEN
// disposed_hit_count as the anchor (not the previous run's count). With anchor=9,
// threshold=90: values 3→8→25→89 should not fire; 90 must fire.
func TestDispositionExpired_SlowRamp(t *testing.T) {
	d := &storage.UnanalyzedDisposition{
		ID:             "disp-ramp",
		Disposition:    "benign",
		KnownSetSHA:    "stable-sha",
		HitCountAtTime: 9, // frozen anchor: threshold = 10*9 = 90
	}
	stableSHA := "stable-sha"

	// Ramp: all below the 90-hit threshold should not fire.
	belowThreshold := []int{3, 8, 25, 89}
	for _, hits := range belowThreshold {
		if runtime.DispositionExpired(d, stableSHA, hits) {
			t.Errorf("benign should NOT expire at %d hits (anchor=9, threshold=90)", hits)
		}
	}
	// Exact boundary: 90 >= 10*9 = 90 → fires.
	if !runtime.DispositionExpired(d, stableSHA, 90) {
		t.Error("benign SHOULD expire at 90 hits (90 >= 10*9=90, NN-1)")
	}
	// Well above threshold also fires.
	if !runtime.DispositionExpired(d, stableSHA, 10000) {
		t.Error("benign SHOULD expire at 10000 hits (>> threshold)")
	}
}

// --- Test 6: ComputeKnownSetSHA determinism (sort is load-bearing for expiry model) ---

// TestReconcile_BaselineGuard_BlocksWhenPending verifies that ReconcileWithStore
// returns an error (not phantom findings) when the baseline scan is in-progress
// (UU-3: during-window guard test for the reconcile reader, T-14b critical path).
// A partial baseline means GetKnownCapIDs returns an incomplete set; allowing
// reconcile to proceed would generate false unanalyzed_reach findings for every
// capability not yet written by the baseline goroutine.
func TestReconcile_BaselineGuard_BlocksWhenPending(t *testing.T) {
	for _, status := range []string{"pending", "in_progress"} {
		t.Run(status, func(t *testing.T) {
			store := newReconcileMemStore()
			store.baselineStatus = status // override from default "complete"

			records := []parsers.Record{
				{DstAddr: "1.2.3.4", DstPort: 443, Start: time.Now()},
			}
			m := &manifest.Manifest{}
			_, err := runtime.ReconcileWithStore(context.Background(), records, m, store, 1, runtime.ReconcileConfig{
				Resolver: runtime.NewMapResolver(nil),
			})
			if err == nil {
				t.Errorf("status=%q: ReconcileWithStore must return error during baseline window, got nil", status)
			}
		})
	}
}

// TestComputeKnownSetSHA_Deterministic proves that map iteration order does not affect
// the SHA. Without sort.Strings, the same cap set would produce a different hash on each
// run, causing every disposition to expire spuriously on the code-change axis every run.
func TestComputeKnownSetSHA_Deterministic(t *testing.T) {
	// Same three caps, two maps with different insertion order (Go maps are unordered).
	set1 := map[string]struct{}{"cap-b": {}, "cap-a": {}, "cap-c": {}}
	set2 := map[string]struct{}{"cap-c": {}, "cap-b": {}, "cap-a": {}}

	sha1 := runtime.ComputeKnownSetSHA(set1)
	sha2 := runtime.ComputeKnownSetSHA(set2)
	if sha1 != sha2 {
		t.Errorf("same cap set, different map order: SHA changed (%q vs %q) — expiry fires spuriously every run", sha1, sha2)
	}

	// Adding a new cap must change the SHA (otherwise code-change axis never fires).
	set3 := map[string]struct{}{"cap-a": {}, "cap-b": {}, "cap-c": {}, "cap-d": {}}
	sha3 := runtime.ComputeKnownSetSHA(set3)
	if sha3 == sha1 {
		t.Error("adding a cap must change the SHA (expiry on code change would never fire)")
	}

	// Stable across repeated calls (not time-based or random).
	if runtime.ComputeKnownSetSHA(set1) != sha1 {
		t.Error("ComputeKnownSetSHA is not stable across calls")
	}
}

// --- ZZ-1: wrapper cap gateway classification ---

// TestReconcile_WrapperGatewayDeclared_MatchesExplicit verifies that when an
// llm_execution cap declares a Gateway host in its Endpoints[], egress to that host
// resolves to authorized_reach — not unanalyzed_reach (ZZ-1 / D-70).
// Confirms that ExtractNetworkEndpoints now includes llm_execution caps in Pass 1.
func TestReconcile_WrapperGatewayDeclared_MatchesExplicit(t *testing.T) {
	wrapperCap := manifest.ManifestEntry{
		ID:        "dep:go:corp/ai/llmclient",
		Name:      "corp/ai/llmclient",
		Category:  contracts.CatLLMExecution,
		Endpoints: []string{"llm-gateway.internal.corp"},
	}
	m := &manifest.Manifest{Version: "1", Capabilities: []manifest.ManifestEntry{wrapperCap}}

	records := []parsers.Record{
		{DstAddr: "10.1.2.3", DstPort: 443, Start: time.Now()},
	}
	store := newReconcileMemStore()
	store.knownCapIDs = map[string]struct{}{wrapperCap.ID: {}}

	result, err := runtime.ReconcileWithStore(context.Background(), records, m, store, 1, runtime.ReconcileConfig{
		Resolver: runtime.NewMapResolver(map[string]string{"10.1.2.3": "llm-gateway.internal.corp"}),
	})
	if err != nil {
		t.Fatalf("ReconcileWithStore: %v", err)
	}
	if len(result.Findings) != 1 {
		t.Fatalf("want 1 finding, got %d", len(result.Findings))
	}
	f := result.Findings[0]
	if f.FindingType != "authorized_reach" {
		t.Errorf("wrapper cap with declared gateway: want authorized_reach, got %q (unanalyzed_reach = category filter bug)", f.FindingType)
	}
	if f.MatchConfidence != "explicit" {
		t.Errorf("want match_confidence=explicit, got %q", f.MatchConfidence)
	}
}

// TestReconcile_WrapperGatewayUndeclared_Downgrades verifies that when an
// llm_execution cap has no declared gateway (Endpoints[] empty), unmatched egress
// produces wrapper_gateway_undeclared — not unanalyzed_reach (ZZ-1 / D-70).
// The wrapper cap IS an account for the egress (incomplete, not absent).
func TestReconcile_WrapperGatewayUndeclared_Downgrades(t *testing.T) {
	wrapperCap := manifest.ManifestEntry{
		ID:       "dep:go:corp/ai/llmclient",
		Name:     "corp/ai/llmclient",
		Category: contracts.CatLLMExecution,
		// No Endpoints — gateway not declared in tass.contract.yaml.
	}
	m := &manifest.Manifest{Version: "1", Capabilities: []manifest.ManifestEntry{wrapperCap}}

	records := []parsers.Record{
		{DstAddr: "10.1.2.3", DstPort: 443, Start: time.Now()},
	}
	store := newReconcileMemStore()
	store.knownCapIDs = map[string]struct{}{wrapperCap.ID: {}}

	result, err := runtime.ReconcileWithStore(context.Background(), records, m, store, 1, runtime.ReconcileConfig{
		Resolver: runtime.NewMapResolver(map[string]string{"10.1.2.3": "llm-gateway.internal.corp"}),
	})
	if err != nil {
		t.Fatalf("ReconcileWithStore: %v", err)
	}
	if len(result.Findings) != 1 {
		t.Fatalf("want 1 finding, got %d", len(result.Findings))
	}
	f := result.Findings[0]
	if f.FindingType != "wrapper_gateway_undeclared" {
		t.Errorf("undeclared wrapper: want wrapper_gateway_undeclared, got %q (unanalyzed_reach would be a false high-severity flood)", f.FindingType)
	}
}

// TestReconcile_NoWrapper_StillUnanalyzed verifies that unmatched egress remains
// unanalyzed_reach when the manifest contains no undeclared LLM wrapper caps.
// The downgrade must not apply to genuine unknown traffic.
func TestReconcile_NoWrapper_StillUnanalyzed(t *testing.T) {
	// Only a network_access cap — no LLM wrapper.
	stripeCap := manifest.ManifestEntry{
		ID:       "ast:go:stripe.com:Client",
		Name:     "api.stripe.com",
		Category: contracts.CatNetworkAccess,
		Note:     "api.stripe.com",
	}
	m := &manifest.Manifest{Version: "1", Capabilities: []manifest.ManifestEntry{stripeCap}}

	records := []parsers.Record{
		{DstAddr: "198.51.100.99", DstPort: 443, Start: time.Now()},
	}
	store := newReconcileMemStore()

	result, err := runtime.ReconcileWithStore(context.Background(), records, m, store, 1, runtime.ReconcileConfig{
		Resolver: runtime.NewMapResolver(map[string]string{"198.51.100.99": "unknown.example.internal"}),
	})
	if err != nil {
		t.Fatalf("ReconcileWithStore: %v", err)
	}
	if len(result.Findings) != 1 {
		t.Fatalf("want 1 finding, got %d", len(result.Findings))
	}
	f := result.Findings[0]
	if f.FindingType != "unanalyzed_reach" {
		t.Errorf("no wrapper caps: want unanalyzed_reach, got %q (downgrade must not apply to genuine unknowns)", f.FindingType)
	}
}

// TestReconcile_WrapperUndeclared_DoesNotUpsertEndpointState verifies that
// wrapper_gateway_undeclared findings do not trigger unanalyzed_endpoint_state writes.
// The endpoint is not genuinely unanalyzed (a wrapper cap accounts for it); persisting
// state as if it were unknown would pollute the endpoint state table (ZZ-1 / D-70).
func TestReconcile_WrapperUndeclared_DoesNotUpsertEndpointState(t *testing.T) {
	wrapperCap := manifest.ManifestEntry{
		ID:       "dep:go:corp/ai/llmclient",
		Name:     "corp/ai/llmclient",
		Category: contracts.CatLLMExecution,
	}
	m := &manifest.Manifest{Version: "1", Capabilities: []manifest.ManifestEntry{wrapperCap}}

	records := []parsers.Record{
		{DstAddr: "10.1.2.3", DstPort: 443, Start: time.Now()},
	}
	store := newReconcileMemStore()

	_, err := runtime.ReconcileWithStore(context.Background(), records, m, store, 1, runtime.ReconcileConfig{
		Resolver: runtime.NewMapResolver(map[string]string{"10.1.2.3": "llm-gateway.internal.corp"}),
	})
	if err != nil {
		t.Fatalf("ReconcileWithStore: %v", err)
	}
	if len(store.endpointStates) != 0 {
		t.Errorf("wrapper_gateway_undeclared must not write to unanalyzed_endpoint_state; got %d entries", len(store.endpointStates))
	}
}

// --- helpers ---

// reconcileMemStore is a minimal in-memory Store for reconcile tests.
type reconcileMemStore struct {
	storage.Store // embed interface for unimplemented methods (will panic if called)
	knownCapIDs    map[string]struct{}
	unreviewedMerged []string
	endpointStates  map[string]*storage.UnanalyzedEndpointState
	runs            []storage.ReconciliationRun
	findings        []storage.ReconciliationFinding
	baselineStatus  string // defaults to "complete" in newReconcileMemStore
}

func newReconcileMemStore() *reconcileMemStore {
	return &reconcileMemStore{
		knownCapIDs:    make(map[string]struct{}),
		endpointStates: make(map[string]*storage.UnanalyzedEndpointState),
		baselineStatus: "complete",
	}
}

func (m *reconcileMemStore) GetBaselineStatus(_ context.Context, _ int64) (string, error) {
	return m.baselineStatus, nil
}

func (m *reconcileMemStore) GetKnownCapIDs(_ context.Context, _ int64) (map[string]struct{}, error) {
	return m.knownCapIDs, nil
}
func (m *reconcileMemStore) GetUnreviewedMergedCapIDs(_ context.Context, _ int64) ([]string, error) {
	return m.unreviewedMerged, nil
}
func (m *reconcileMemStore) GetUnanalyzedEndpointState(_ context.Context, _ int64, ip string, port int) (*storage.UnanalyzedEndpointState, error) {
	key := ip + ":" + itoa(port)
	return m.endpointStates[key], nil
}
func (m *reconcileMemStore) UpsertUnanalyzedEndpointState(_ context.Context, state storage.UnanalyzedEndpointState) error {
	key := state.IP + ":" + itoa(state.Port)
	cp := state
	m.endpointStates[key] = &cp
	return nil
}
func (m *reconcileMemStore) SaveReconciliationRun(_ context.Context, run storage.ReconciliationRun) error {
	m.runs = append(m.runs, run)
	return nil
}
func (m *reconcileMemStore) SaveReconciliationFindings(_ context.Context, f []storage.ReconciliationFinding) error {
	m.findings = append(m.findings, f...)
	return nil
}

func itoa(n int) string {
	return fmt.Sprintf("%d", n)
}
