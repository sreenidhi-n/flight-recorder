package github_test

import (
	"strings"
	"testing"

	gh "github.com/tass-security/tass/internal/github"
	"github.com/tass-security/tass/pkg/contracts"
)

func TestCheckSummary_NoCapabilities(t *testing.T) {
	title, summary := gh.CheckSummary(0, "scan-001", "http://localhost:8080", false, nil)
	if title != "No new capabilities detected" {
		t.Errorf("title: got %q", title)
	}
	if !strings.Contains(summary, "All clear") {
		t.Errorf("summary should mention 'All clear', got: %q", summary)
	}
}

func TestCheckSummary_OneCapability_NotBlocking(t *testing.T) {
	title, summary := gh.CheckSummary(1, "scan-002", "http://localhost:8080", false, nil)
	if !strings.Contains(title, "1 new capability") {
		t.Errorf("title should say '1 new capability', got: %q", title)
	}
	if strings.Contains(title, "capabilities") {
		t.Errorf("title should be singular, got: %q", title)
	}
	if !strings.Contains(title, "recorded") {
		t.Errorf("non-blocking title should say 'recorded', got: %q", title)
	}
	if !strings.Contains(summary, "scan-002") {
		t.Errorf("summary should contain scan ID, got: %q", summary)
	}
	if !strings.Contains(summary, "http://localhost:8080") {
		t.Errorf("summary should contain base URL, got: %q", summary)
	}
}

func TestCheckSummary_OneCapability_Blocking(t *testing.T) {
	title, _ := gh.CheckSummary(1, "scan-002", "http://localhost:8080", true, nil)
	if !strings.Contains(title, "need verification") {
		t.Errorf("blocking title should say 'need verification', got: %q", title)
	}
	if strings.Contains(title, "recorded") {
		t.Errorf("blocking title must not say 'recorded', got: %q", title)
	}
}

func TestCheckSummary_ManyCapabilities(t *testing.T) {
	title, _ := gh.CheckSummary(3, "scan-003", "https://app.tass.dev", false, nil)
	if !strings.Contains(title, "3 new capabilities") {
		t.Errorf("title: got %q", title)
	}
}

func TestCheckSummary_WithGaps(t *testing.T) {
	gaps := []contracts.CoverageGap{
		{Path: "broken.go", Ref: "abc123", Reason: "source file not found at head SHA"},
	}
	_, summary := gh.CheckSummary(0, "scan-gap", "http://localhost:8080", false, gaps)
	if !strings.Contains(summary, "could not be scanned") {
		t.Errorf("summary should mention gap: %q", summary)
	}
}

func TestPolicyFailureTitle(t *testing.T) {
	if title := gh.PolicyFailureTitle(1); !strings.Contains(title, "1 contract violation") {
		t.Errorf("singular: got %q", title)
	}
	if title := gh.PolicyFailureTitle(3); !strings.Contains(title, "3 contract violations") {
		t.Errorf("plural: got %q", title)
	}
	if title := gh.PolicyFailureTitle(1); !strings.Contains(title, "tass.contract.yaml") {
		t.Errorf("policy title should mention contract file: %q", title)
	}
}

func TestOperationalFailureTitle(t *testing.T) {
	if title := gh.OperationalFailureTitle("stale_sha"); !strings.Contains(title, "stale") {
		t.Errorf("stale_sha title: got %q", title)
	}
	if title := gh.OperationalFailureTitle("coverage"); !strings.Contains(title, "coverage") {
		t.Errorf("coverage title: got %q", title)
	}
	for _, title := range []string{
		gh.OperationalFailureTitle("stale_sha"),
		gh.OperationalFailureTitle("coverage"),
	} {
		if !strings.Contains(title, "re-run") {
			t.Errorf("operational title must mention re-run: %q", title)
		}
	}
}
