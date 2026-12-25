package github

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"github.com/tass-security/tass/internal/contract"
	"github.com/tass-security/tass/pkg/contracts"
)

// tassMarkerPrefix is an HTML comment embedded in every TASS PR comment.
// Used to find and update existing comments instead of creating duplicates.
const tassMarkerPrefix = "<!-- tass-scan-id:"

// CreateOrUpdateComment posts a PR comment, or updates the existing TASS comment
// on the same PR if one already exists (identified by the hidden marker).
// Returns the comment ID.
func (a *App) CreateOrUpdateComment(ctx context.Context, token, owner, repo string, prNumber int, body string) (int64, error) {
	// Search for an existing TASS comment on this PR
	existingID, err := a.findTASSComment(ctx, token, owner, repo, prNumber)
	if err != nil {
		return 0, fmt.Errorf("find existing comment: %w", err)
	}

	if existingID != 0 {
		// Update existing comment
		url := fmt.Sprintf("%s/repos/%s/%s/issues/comments/%d",
			a.base(), owner, repo, existingID)
		if _, err := a.apiPatch(ctx, token, url, map[string]any{"body": body}); err != nil {
			return 0, fmt.Errorf("update comment %d: %w", existingID, err)
		}
		return existingID, nil
	}

	// Create new comment
	url := fmt.Sprintf("%s/repos/%s/%s/issues/%d/comments",
		a.base(), owner, repo, prNumber)
	respBody, err := a.apiPost(ctx, token, url, map[string]any{"body": body})
	if err != nil {
		return 0, fmt.Errorf("create comment: %w", err)
	}

	var result struct {
		ID int64 `json:"id"`
	}
	if err := json.Unmarshal(respBody, &result); err != nil {
		return 0, fmt.Errorf("parse comment response: %w", err)
	}
	return result.ID, nil
}

// findTASSComment searches the first page of PR comments for one containing
// the TASS marker prefix. Returns 0 if not found.
func (a *App) findTASSComment(ctx context.Context, token, owner, repo string, prNumber int) (int64, error) {
	url := fmt.Sprintf("%s/repos/%s/%s/issues/%d/comments?per_page=100",
		a.base(), owner, repo, prNumber)

	var comments []struct {
		ID   int64  `json:"id"`
		Body string `json:"body"`
	}
	if err := a.apiGet(ctx, token, url, &comments); err != nil {
		return 0, fmt.Errorf("list comments: %w", err)
	}

	for _, c := range comments {
		if strings.Contains(c.Body, tassMarkerPrefix) {
			return c.ID, nil
		}
	}
	return 0, nil
}

// RenderComment builds the Markdown body for a PR comment.
// violations are contract hard-blocks rendered above the regular capability table.
// gaps lists files TASS could not scan at the head SHA; they are disclosed as a
// coverage section so reviewers know what was excluded.
// capAges maps cap_id → days unreviewed (0 = Group A, new; >0 = Group B, re-surfacing).
// revertedPresent lists caps reverted but still detected at head (Group C).
// Both capAges and revertedPresent are nil-safe.
func RenderComment(scanID string, novelCaps []contracts.Capability, violations []contract.Violation, gaps []contracts.CoverageGap, baseURL string, capAges map[string]int, revertedPresent []contracts.Capability) string {
	var b strings.Builder

	// --- Contract violations section (hard blocks) ---
	if len(violations) > 0 {
		fmt.Fprintf(&b, "## 🚫 TASS — Contract Violations\n\n")
		fmt.Fprintf(&b, "> **These capabilities are hard-blocked by `tass.contract.yaml`.**\n")
		fmt.Fprintf(&b, "> They cannot be resolved via `/tass confirm`. Edit `tass.contract.yaml` to allow them, or remove the offending code.\n\n")

		fmt.Fprintf(&b, "| Rule | Capability | Reason |\n")
		fmt.Fprintf(&b, "|------|------------|--------|\n")
		for _, v := range violations {
			capName := v.Reason
			if v.Capability.Name != "" {
				capName = v.Capability.Name
			}
			fmt.Fprintf(&b, "| `%s` | %s %s | %s |\n",
				v.Rule,
				categoryEmoji(v.Capability.Category),
				capName,
				v.Reason,
			)
		}
		fmt.Fprintf(&b, "\n")
	}

	// --- Regular capabilities section ---
	// Partition non-violated novel caps into Group A (new) and Group B (re-surfacing).
	var groupA, groupB []contracts.Capability
	for _, cap := range novelCaps {
		if cap.ContractViolated {
			continue
		}
		if days := capAges[cap.ID]; days > 0 {
			groupB = append(groupB, cap)
		} else {
			groupA = append(groupA, cap)
		}
	}
	reviewableCaps := append(groupA, groupB...) //nolint:gocritic

	if len(novelCaps) == 0 && len(violations) == 0 && len(gaps) == 0 {
		fmt.Fprintf(&b, "## TASS — No New Capabilities Detected\n\n")
		fmt.Fprintf(&b, "TASS scanned this PR and found no new capabilities. All clear!\n\n")
		fmt.Fprintf(&b, "%s%s -->\n", tassMarkerPrefix, scanID)
		return b.String()
	}

	// Group A: new capabilities
	if len(groupA) > 0 {
		noun := "Capability Needs"
		if len(groupA) != 1 {
			noun = "Capabilities Need"
		}
		fmt.Fprintf(&b, "## 🔍 TASS — %d New %s Review\n\n", len(groupA), noun)
		fmt.Fprintf(&b, "> ⛔ **This PR is blocked.** All capabilities must be reviewed on TASS before this branch can merge.\n\n")
		fmt.Fprintf(&b, "| # | Capability | Category | Detected In | Layer |\n")
		fmt.Fprintf(&b, "|---|------------|----------|-------------|-------|\n")

		for i, cap := range groupA {
			location := cap.Location.File
			if cap.Location.Line > 0 {
				location = fmt.Sprintf("%s:%d", cap.Location.File, cap.Location.Line)
			}
			if location == "" {
				location = "—"
			}
			fmt.Fprintf(&b, "| %d | %s | %s %s | `%s` | %s |\n",
				i+1,
				cap.Name,
				categoryEmoji(cap.Category),
				formatCategory(cap.Category),
				location,
				formatLayer(cap.Source),
			)
		}
		fmt.Fprintf(&b, "\n")
	}

	// Group B: re-surfacing unreviewed capabilities
	if len(groupB) > 0 {
		noun := "Re-Surfacing (Unreviewed Across Pushes)"
		fmt.Fprintf(&b, "## 🔁 TASS — %d %s\n\n", len(groupB), noun)
		fmt.Fprintf(&b, "| # | Capability | Category | Unreviewed | Detected In | Layer |\n")
		fmt.Fprintf(&b, "|---|------------|----------|------------|-------------|-------|\n")

		for i, cap := range groupB {
			location := cap.Location.File
			if cap.Location.Line > 0 {
				location = fmt.Sprintf("%s:%d", cap.Location.File, cap.Location.Line)
			}
			if location == "" {
				location = "—"
			}
			days := capAges[cap.ID]
			fmt.Fprintf(&b, "| %d | %s | %s %s | %d days | `%s` | %s |\n",
				i+1,
				cap.Name,
				categoryEmoji(cap.Category),
				formatCategory(cap.Category),
				days,
				location,
				formatLayer(cap.Source),
			)
		}
		fmt.Fprintf(&b, "\nReview now — after merge this cap is tracked on the dashboard, not in PR comments.\n\n")
	}

	if len(reviewableCaps) > 0 {
		fmt.Fprintf(&b, "**[Review & Verify on TASS](%s/verify/%s)**\n\n", baseURL, scanID)

		fmt.Fprintf(&b, "<details>\n")
		fmt.Fprintf(&b, "<summary>What is this?</summary>\n\n")
		fmt.Fprintf(&b, "TASS scans PRs for newly introduced capabilities — things your code\n")
		fmt.Fprintf(&b, "can now DO that it couldn't before. Confirm what you intended,\n")
		fmt.Fprintf(&b, "revert what you didn't.\n")
		fmt.Fprintf(&b, "</details>\n\n")
	} else if len(violations) > 0 {
		// Only violations, no reviewable caps
		fmt.Fprintf(&b, "Resolve the contract violations above to unblock this PR.\n\n")
	}

	// Group C: reverted-but-still-present capabilities (informational only)
	if len(revertedPresent) > 0 {
		fmt.Fprintf(&b, "## ⚠️ Reverted Capabilities Still Present\n\n")
		fmt.Fprintf(&b, "| Capability | Category | Detected In | Reverted |\n")
		fmt.Fprintf(&b, "|------------|----------|-------------|----------|\n")
		for _, cap := range revertedPresent {
			location := cap.Location.File
			if location == "" {
				location = "—"
			}
			fmt.Fprintf(&b, "| %s | %s %s | `%s` | yes |\n",
				cap.Name,
				categoryEmoji(cap.Category),
				formatCategory(cap.Category),
				location,
			)
		}
		fmt.Fprintf(&b, "\nThese capabilities were marked reverted but are still detected. Non-observation in most PRs is expected — dashboard and SIEM track removal.\n\n")
	}

	// --- Coverage gaps section ---
	// Disclose any files TASS could not scan. "TASS never reports coverage it does not have." (D-20)
	if len(gaps) > 0 {
		fmt.Fprintf(&b, "## ⚠️ TASS — Coverage Gaps\n\n")
		fmt.Fprintf(&b, "> TASS could not scan %d file(s). These files are excluded from capability detection for this PR.\n\n", len(gaps))
		fmt.Fprintf(&b, "| File | Ref | Reason |\n")
		fmt.Fprintf(&b, "|------|-----|--------|\n")
		for _, g := range gaps {
			ref := g.Ref
			if len(ref) > 8 {
				ref = ref[:8]
			}
			fmt.Fprintf(&b, "| `%s` | `%s` | %s |\n", g.Path, ref, g.Reason)
		}
		fmt.Fprintf(&b, "\n")
	}

	fmt.Fprintf(&b, "%s%s -->\n", tassMarkerPrefix, scanID)
	return b.String()
}

func categoryEmoji(cat contracts.CapCategory) string {
	switch cat {
	case contracts.CatExternalDep:
		return "📦"
	case contracts.CatExternalAPI:
		return "🌐"
	case contracts.CatDatabaseOp:
		return "🗄️"
	case contracts.CatNetworkAccess:
		return "🌐"
	case contracts.CatFileSystem:
		return "📁"
	case contracts.CatPrivilege:
		return "🔐"
	case contracts.CatLLMExecution:
		return "🤖"
	default:
		return "⚡"
	}
}

func formatCategory(cat contracts.CapCategory) string {
	switch cat {
	case contracts.CatExternalDep:
		return "Dependency"
	case contracts.CatExternalAPI:
		return "External API"
	case contracts.CatDatabaseOp:
		return "Database"
	case contracts.CatNetworkAccess:
		return "Network"
	case contracts.CatFileSystem:
		return "Filesystem"
	case contracts.CatPrivilege:
		return "Privilege"
	case contracts.CatLLMExecution:
		return "LLM Execution"
	default:
		return string(cat)
	}
}

func formatLayer(layer contracts.DetectionLayer) string {
	switch layer {
	case contracts.LayerDependency:
		return "Dep Diff"
	case contracts.LayerAST:
		return "AST"
	default:
		return string(layer)
	}
}

// PostComment posts a plain (non-TASS-marker) comment on a PR or issue.
// Used by slash command responses and permission denial notices.
func PostComment(ctx context.Context, token, owner, repo string, issueNum int, body, apiBase string) error {
	if apiBase == "" {
		apiBase = "https://api.github.com"
	}
	endpoint := fmt.Sprintf("%s/repos/%s/%s/issues/%d/comments", apiBase, owner, repo, issueNum)

	payload, err := json.Marshal(map[string]string{"body": body})
	if err != nil {
		return fmt.Errorf("marshal comment: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(string(payload)))
	if err != nil {
		return fmt.Errorf("build post-comment request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return fmt.Errorf("post comment: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("post comment: status %d", resp.StatusCode)
	}
	return nil
}
