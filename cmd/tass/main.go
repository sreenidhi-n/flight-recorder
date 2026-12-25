package main

import (
	"fmt"
	"os"
)

// Populated at build time via -ldflags.
var (
	version   = "dev"
	commit    = "none"
	buildDate = "unknown"
)

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(1)
	}

	switch os.Args[1] {
	case "--version", "-v", "version":
		fmt.Printf("tass %s (commit %s, built %s)\n", version, commit, buildDate)
	case "init":
		if err := runInit(os.Args[2:]); err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			os.Exit(1)
		}
	case "scan":
		code, err := runScan(os.Args[2:])
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
		}
		os.Exit(code)
	case "serve":
		if err := runServe(os.Args[2:]); err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			os.Exit(1)
		}
	case "seed":
		if err := runSeed(os.Args[2:]); err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			os.Exit(1)
		}
	case "policy":
		if err := runPolicy(os.Args[2:]); err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			os.Exit(1)
		}
	case "compliance":
		code, err := runCompliance(os.Args[2:])
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
		}
		os.Exit(code)
	case "verify-runtime":
		code, err := runVerifyRuntime(os.Args[2:])
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
		}
		os.Exit(code)
	case "spec":
		if err := runSpec(os.Args[2:]); err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			os.Exit(1)
		}
	case "validate-manifest":
		if err := runValidateManifest(os.Args[2:]); err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			os.Exit(1)
		}
	case "fuzz-stub":
		if err := runFuzzStub(os.Args[2:]); err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			os.Exit(1)
		}
	case "mitigate":
		if err := runMitigate(os.Args[2:]); err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			os.Exit(1)
		}
	case "export-cbom":
		if err := runExportCBOM(os.Args[2:]); err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			os.Exit(1)
		}
	case "reconcile":
		code, err := runReconcile(os.Args[2:])
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
		}
		os.Exit(code)
	case "ingest":
		code, err := runIngest(os.Args[2:])
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
		}
		os.Exit(code)
	default:
		fmt.Fprintf(os.Stderr, "tass: unknown command %q\n", os.Args[1])
		printUsage()
		os.Exit(1)
	}
}

func printUsage() {
	fmt.Fprintf(os.Stderr, `Usage: tass <command> [flags]

Commands:
  init        Generate tass.manifest.yaml from the current repository
  scan        Scan for new capabilities against a base branch
  policy      Generate security policies (K8s NetworkPolicy, AWS IAM) from the manifest
  compliance  Generate SOC 2 / ISO 27001 / NIST 800-53 compliance report
  serve       Start the TASS web server (production)
  seed        Insert realistic demo data into the SQLite database
  verify-runtime  Diff a log file against the manifest to detect runtime drift
  fuzz-stub   Generate a Go fuzz harness for a capability by ID
  mitigate    Generate IaC/IAM mitigation guidance for a capability by ID
  export-cbom Export the Capability Bill of Materials for a repository to stdout
  reconcile   Compare observed network egress against the TASS authorization state
  ingest      Ingest external security scanner findings (claude-security)
  spec        Print the implemented Capability Manifest Spec version
  validate-manifest  Validate a tass.manifest.yaml or tass.contract.yaml against the schema
  version     Print version and exit

Run 'tass <command> --help' for more information.
`)
}
