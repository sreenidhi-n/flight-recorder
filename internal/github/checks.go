package github

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/tass-security/tass/pkg/contracts"
)

const checkName = "TASS: Capability Review"

// CheckConclusion is the final conclusion of a check run.
type CheckConclusion string

const (
	ConclusionSuccess        CheckConclusion = "success"
	ConclusionActionRequired CheckConclusion = "action_required"
	ConclusionFailure        CheckConclusion = "failure"
)

// CreateCheckRun creates a new check run in "in_progress" state.
// Returns the check run ID needed to update it later.
func (a *App) CreateCheckRun(ctx context.Context, token, owner, repo, headSHA string) (int64, error) {
	payload := map[string]any{
		"name":       checkName,
		"head_sha":   headSHA,
		"status":     "in_progress",
		"started_at": time.Now().UTC().Format(time.RFC3339),
		"output": map[string]any{
			"title":   "Scanning for new capabilities...",
			"summary": "TASS is analyzing your changes. Results will appear shortly.",
		},
	}

	body, err := a.apiPost(ctx, token,
		fmt.Sprintf("%s/repos/%s/%s/check-runs", a.base(), owner, repo),
		payload)
	if err != nil {
		return 0, fmt.Errorf("create check run: %w", err)
	}

	var result struct {
		ID int64 `json:"id"`
	}
	if err := json.Unmarshal(body, &result); err != nil {
		return 0, fmt.Errorf("parse check run response: %w", err)
	}
	return result.ID, nil
}

// UpdateCheckRun marks the check run as completed with the given conclusion.
// detailsURL, if non-empty, is set as the check run's "Details" link on GitHub —
// use this to point directly at the TASS verify page for the scan.
func (a *App) UpdateCheckRun(ctx context.Context, token, owner, repo string, checkRunID int64, conclusion CheckConclusion, title, summary, detailsURL string) error {
	payload := map[string]any{
		"status":       "completed",
		"conclusion":   string(conclusion),
		"completed_at": time.Now().UTC().Format(time.RFC3339),
		"output": map[string]any{
			"title":   title,
			"summary": summary,
		},
	}
	if detailsURL != "" {
		payload["details_url"] = detailsURL
	}

	url := fmt.Sprintf("%s/repos/%s/%s/check-runs/%d", a.base(), owner, repo, checkRunID)
	if _, err := a.apiPatch(ctx, token, url, payload); err != nil {
		return fmt.Errorf("update check run %d: %w", checkRunID, err)
	}
	return nil
}

// CheckSummary builds the title and summary for successful or action_required
// check run conclusions (no policy/operational failure). gaps, if non-empty,
// are appended to the summary as a disclosure notice.
//
// blocking should be true only when block_on: [novel_capability] is set AND
// novel caps are present; the title then reads "need verification" (blocking)
// rather than "recorded — review on TASS" (non-blocking, D-6 / I-7).
func CheckSummary(novelCount int, scanID, baseURL string, blocking bool, gaps []contracts.CoverageGap) (title, summary string) {
	if novelCount == 0 {
		title = "No new capabilities detected"
		summary = "TASS scanned this PR and found no new capabilities. All clear!"
		if len(gaps) > 0 {
			summary += fmt.Sprintf("\n\n⚠️ %d file(s) could not be scanned — see PR comment for details.", len(gaps))
		}
		return
	}

	plural := "capability"
	if novelCount != 1 {
		plural = "capabilities"
	}
	if blocking {
		title = fmt.Sprintf("%d new %s need verification", novelCount, plural)
	} else {
		title = fmt.Sprintf("%d new %s recorded — review on TASS", novelCount, plural)
	}
	summary = fmt.Sprintf(
		"%d new %s detected in this PR.\n\n**[Review & Verify on TASS](%s/verify/%s)**",
		novelCount, plural, baseURL, scanID,
	)
	if len(gaps) > 0 {
		summary += fmt.Sprintf("\n\n⚠️ %d file(s) could not be scanned — see PR comment for details.", len(gaps))
	}
	return
}

// PolicyFailureTitle returns the check run title for a contract violation conclusion.
// Makes the failure category unambiguous at a glance: someone seeing red must
// know immediately whether to edit code or re-run (I-7 / L-2).
func PolicyFailureTitle(violationCount int) string {
	plural := "violation"
	if violationCount != 1 {
		plural = "violations"
	}
	return fmt.Sprintf("Policy block: %d contract %s — edit tass.contract.yaml to resolve", violationCount, plural)
}

// OperationalFailureTitle returns the check run title for an operational failure.
// kind must be "stale_sha" or "coverage"; any other value uses a generic message.
func OperationalFailureTitle(kind string) string {
	switch kind {
	case "stale_sha":
		return "Scan incomplete — stale base SHA detected (push to re-run)"
	case "coverage":
		return "Scan incomplete — insufficient file coverage (push to re-run)"
	default:
		return "Scan incomplete — operational error (push to re-run)"
	}
}

// --- HTTP helpers ---

func (a *App) apiPost(ctx context.Context, token, url string, payload any) ([]byte, error) {
	return a.apiWrite(ctx, token, http.MethodPost, url, payload)
}

func (a *App) apiPatch(ctx context.Context, token, url string, payload any) ([]byte, error) {
	return a.apiWrite(ctx, token, http.MethodPatch, url, payload)
}

func (a *App) apiPut(ctx context.Context, token, url string, payload any) ([]byte, error) {
	return a.apiWrite(ctx, token, http.MethodPut, url, payload)
}

func (a *App) apiWrite(ctx context.Context, token, method, url string, payload any) ([]byte, error) {
	data, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("marshal payload: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, method, url, bytes.NewReader(data))
	if err != nil {
		return nil, fmt.Errorf("build request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%s %s: %w", method, url, err)
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("%s %s: status %d: %s", method, url, resp.StatusCode, string(body))
	}
	return body, nil
}
