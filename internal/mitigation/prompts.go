package mitigation

import (
	"fmt"
	"strings"

	"github.com/tass-security/tass/pkg/contracts"
)

// GenerateRevertPrompt produces a copy-to-clipboard AI remediation prompt
// that a developer can paste into their AI coding assistant to remove the
// blocked capability. The prompt is direct and actionable: it names the
// exact file, line, and call site that TASS flagged.
//
// Example output:
//
//	"TASS blocked this PR due to an unauthorized CatLLMExecution.
//	 Rewrite internal/agent/handler.go at line 42 to remove the
//	 direct call to Agent() (capability: ast:go:strands:agent:Agent)."
func GenerateRevertPrompt(cap contracts.Capability) string {
	category := humanCategory(cap.Category)
	file := cap.Location.File
	line := cap.Location.Line

	var sb strings.Builder
	fmt.Fprintf(&sb, "TASS blocked this PR due to an unauthorized %s.\n", category)

	if file != "" && line > 0 {
		fmt.Fprintf(&sb, "Rewrite %s at line %d to remove the direct call to %s",
			file, line, evidenceCallSite(cap))
	} else if file != "" {
		fmt.Fprintf(&sb, "Rewrite %s to remove the direct call to %s",
			file, evidenceCallSite(cap))
	} else {
		fmt.Fprintf(&sb, "Remove the %s capability", cap.Name)
	}

	fmt.Fprintf(&sb, " (capability ID: %s).\n", cap.ID)

	if len(cap.Locations) > 0 {
		fmt.Fprintf(&sb, "\nAdditional call sites to remove:\n")
		for _, loc := range cap.Locations {
			if loc.Line > 0 {
				fmt.Fprintf(&sb, "  - %s line %d\n", loc.File, loc.Line)
			} else {
				fmt.Fprintf(&sb, "  - %s\n", loc.File)
			}
		}
	}

	fmt.Fprintf(&sb,
		"\nEnsure the rewrite does not reintroduce an equivalent call via an "+
			"indirect import or wrapper function.")

	return sb.String()
}

// humanCategory converts a CapCategory to a readable title for the prompt.
func humanCategory(cat contracts.CapCategory) string {
	switch cat {
	case contracts.CatLLMExecution:
		return "LLM Execution"
	case contracts.CatNetworkAccess:
		return "Network Access"
	case contracts.CatDatabaseOp:
		return "Database Operation"
	case contracts.CatFileSystem:
		return "Filesystem Operation"
	case contracts.CatPrivilege:
		return "Privilege Pattern"
	case contracts.CatExternalAPI:
		return "External API Call"
	case contracts.CatExternalDep:
		return "External Dependency"
	default:
		return string(cat)
	}
}

// evidenceCallSite extracts the most useful call-site description from a
// capability — preferring RawEvidence over Name, falling back to the ID.
func evidenceCallSite(cap contracts.Capability) string {
	if cap.RawEvidence != "" {
		// RawEvidence may be "Post in func AuthHandler" — strip the "in func" part
		// so the prompt focuses on the call itself.
		if idx := strings.Index(cap.RawEvidence, " in func "); idx != -1 {
			return cap.RawEvidence[:idx]
		}
		return cap.RawEvidence
	}
	if cap.Name != "" {
		return cap.Name
	}
	return cap.ID
}
