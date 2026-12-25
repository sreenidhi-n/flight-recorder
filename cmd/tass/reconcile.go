package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/tass-security/tass/internal/runtime"
	"github.com/tass-security/tass/internal/runtime/parsers"
	"github.com/tass-security/tass/internal/storage"
	"github.com/tass-security/tass/pkg/manifest"
)

// runReconcile implements `tass reconcile`.
// Returns (exitCode, error):
//   - (0, nil) → no actionable findings
//   - (1, nil) → actionable findings detected
//   - (1, err) → operational failure
func runReconcile(args []string) (int, error) {
	fs := flag.NewFlagSet("reconcile", flag.ContinueOnError)
	dbPath := fs.String("db", "tass.db", "path to tass.db")
	repoName := fs.String("repo", "", "repository full name (owner/repo) (required)")
	logsPath := fs.String("logs", "", "path to log file (required)")
	logFormat := fs.String("log-format", "vpc-flow", "log format: vpc-flow")
	manifestPath := fs.String("manifest", "tass.manifest.yaml", "path to tass.manifest.yaml")
	sinceStr := fs.String("since", "", "only consider records from the last N (e.g. 7d, 24h, 30m)")
	format := fs.String("format", "text", "output format: text or json")
	runBy := fs.String("run-by", "", "operator identity (GitHub login)")
	dnsTimeout := fs.Duration("dns-timeout", 2*time.Second, "timeout per DNS reverse lookup")

	fs.Usage = func() {
		fmt.Fprintln(os.Stderr, `Usage: tass reconcile [flags]

Compare observed network egress against the TASS authorization state in SQLite.
Classifies each destination into one of four buckets:
  authorized_reach   — confirmed+merged capability
  unreviewed_reach   — merged but unreviewed capability
  unauthorized_reach — manifest cap, not yet authorized
  unanalyzed_reach   — no match in any TASS knowledge base (most severe)

Exits 0 if no actionable findings; 1 otherwise.

Flags:`)
		fs.PrintDefaults()
	}

	if err := fs.Parse(args); err != nil {
		return 1, fmt.Errorf("reconcile: %w", err)
	}
	if *logsPath == "" {
		fs.Usage()
		return 1, fmt.Errorf("--logs is required")
	}
	if *repoName == "" {
		fs.Usage()
		return 1, fmt.Errorf("--repo is required")
	}
	if *logFormat != "vpc-flow" {
		return 1, fmt.Errorf("unsupported log format %q (only vpc-flow supported in v1)", *logFormat)
	}

	// Parse --since duration.
	var sinceDur time.Duration
	if *sinceStr != "" {
		var err error
		sinceDur, err = parseSince(*sinceStr)
		if err != nil {
			return 1, fmt.Errorf("--since: %w", err)
		}
	}

	// Open DB.
	store, err := storage.Open(*dbPath)
	if err != nil {
		return 1, fmt.Errorf("reconcile: open db %q: %w", *dbPath, err)
	}
	defer store.Close() //nolint:errcheck

	ctx := context.Background()

	// Look up repo.
	repo, err := store.FindRepoByName(ctx, *repoName)
	if err != nil {
		return 1, fmt.Errorf("reconcile: find repo %q: %w", *repoName, err)
	}
	if repo == nil {
		return 1, fmt.Errorf("reconcile: repo %q not found in DB (run tass serve first to register it)", *repoName)
	}

	// Load manifest.
	m, err := manifest.Load(*manifestPath)
	if err != nil {
		return 1, fmt.Errorf("reconcile: load manifest: %w", err)
	}

	// Parse log file.
	logFile, err := os.Open(*logsPath)
	if err != nil {
		return 1, fmt.Errorf("reconcile: open logs: %w", err)
	}
	defer logFile.Close() //nolint:errcheck

	var records []parsers.Record
	switch *logFormat {
	case "vpc-flow":
		records, err = parsers.ParseVPCFlow(logFile)
	}
	if err != nil {
		return 1, fmt.Errorf("reconcile: parse %s logs: %w", *logFormat, err)
	}

	resolver := runtime.NewDNSResolver(*dnsTimeout)
	result, err := runtime.ReconcileWithStore(ctx, records, m, store, repo.ID, runtime.ReconcileConfig{
		LogFile:  *logsPath,
		Since:    sinceDur,
		RunBy:    *runBy,
		Resolver: resolver,
	})
	if err != nil {
		return 1, fmt.Errorf("reconcile: %w", err)
	}

	// Count actionable (non-authorized) findings.
	var actionable []storage.ReconciliationFinding
	for _, f := range result.Findings {
		if f.FindingType != "authorized_reach" {
			actionable = append(actionable, f)
		}
	}

	// Output.
	switch *format {
	case "json":
		out := map[string]any{
			"run_id":          result.Run.ID,
			"observation_sha": result.Run.ObservationSHA,
			"parsed_records":  result.Run.ParsedRecords,
			"unique_ips":      result.Run.UniqueIPs,
			"findings":        result.Findings,
		}
		b, _ := json.MarshalIndent(out, "", "  ")
		fmt.Println(string(b))
	default:
		printReconcileText(result)
	}

	if len(actionable) > 0 {
		return 1, nil
	}
	return 0, nil
}

func printReconcileText(result *runtime.ReconcileResult) {
	run := result.Run
	fmt.Printf("Reconciliation run %s\n", run.ID)
	fmt.Printf("  Log:             %s\n", run.LogFile)
	fmt.Printf("  Observation SHA: %s\n", run.ObservationSHA)
	fmt.Printf("  Parsed records:  %d  Unique IPs: %d\n\n", run.ParsedRecords, run.UniqueIPs)

	counts := map[string]int{}
	for _, f := range result.Findings {
		counts[f.FindingType]++
	}
	fmt.Printf("  authorized_reach:   %d\n", counts["authorized_reach"])
	fmt.Printf("  unreviewed_reach:   %d\n", counts["unreviewed_reach"])
	fmt.Printf("  unauthorized_reach: %d\n", counts["unauthorized_reach"])
	fmt.Printf("  unanalyzed_reach:   %d\n\n", counts["unanalyzed_reach"])

	for _, f := range result.Findings {
		if f.FindingType == "authorized_reach" {
			continue
		}
		host := f.Hostname
		if host == "" {
			host = f.IP
		}
		line := fmt.Sprintf("  [%s] %s:%d (hits=%d", f.FindingType, host, f.Port, f.HitCount)
		if f.MatchedCapID != "" {
			line += fmt.Sprintf(", cap=%s, confidence=%s", f.MatchedCapID, f.MatchConfidence)
		}
		if f.ClusterKey != "" {
			line += fmt.Sprintf(", cluster=%s", f.ClusterKey)
		}
		fmt.Println(line + ")")
	}

	noActionable := true
	for _, k := range []string{"unreviewed_reach", "unauthorized_reach", "unanalyzed_reach"} {
		if counts[k] > 0 {
			noActionable = false
		}
	}
	if noActionable {
		fmt.Println("  No actionable findings.")
	}
}
