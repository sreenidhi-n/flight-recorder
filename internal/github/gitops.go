package github

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/tass-security/tass/pkg/contracts"
)

// MitigationPRRequest carries the parameters for creating a GitOps mitigation PR.
type MitigationPRRequest struct {
	// Owner and Repo identify the target repository.
	Owner string
	Repo  string
	// BaseBranch is the PR branch to fork from (e.g., the feature branch).
	BaseBranch string
	// MitigationBranch is the new branch TASS creates (e.g., "tass/mitigations/scan-abc").
	MitigationBranch string
	// ScanID is used in commit messages and PR titles.
	ScanID string
	// Files maps relative paths (under infra/tass-mitigations/) to file content.
	// e.g. "network-policy.yaml" → YAML bytes.
	Files map[string][]byte
	// Capabilities are the capabilities being mitigated (for the PR body).
	Capabilities []contracts.Capability
}

// MitigationPRResult holds the created PR's details.
type MitigationPRResult struct {
	PRURL  string
	PRNumber int
	Branch string
}

// CreateMitigationPR branches off BaseBranch, commits all mitigation files
// into infra/tass-mitigations/, and opens a pull request.
//
// Flow:
//  1. Resolve BaseBranch HEAD SHA
//  2. Create MitigationBranch from that SHA
//  3. For each file, PUT contents to infra/tass-mitigations/<filename>
//  4. Open a PR from MitigationBranch → BaseBranch
func (a *App) CreateMitigationPR(ctx context.Context, token string, req MitigationPRRequest) (*MitigationPRResult, error) {
	if len(req.Files) == 0 {
		return nil, fmt.Errorf("gitops: no mitigation files provided")
	}

	// 1. Resolve base branch HEAD SHA.
	headSHA, err := a.resolveBranchSHA(ctx, token, req.Owner, req.Repo, req.BaseBranch)
	if err != nil {
		return nil, fmt.Errorf("gitops: resolve base branch %q: %w", req.BaseBranch, err)
	}

	// 2. Create the mitigation branch (reuse the existing CreateBranch helper).
	if err := a.CreateBranch(ctx, token, req.Owner, req.Repo, req.MitigationBranch, headSHA); err != nil {
		return nil, fmt.Errorf("gitops: create branch %q: %w", req.MitigationBranch, err)
	}

	// 3. Commit each mitigation file.
	dir := "infra/tass-mitigations"
	for filename, content := range req.Files {
		path := dir + "/" + filename
		encoded := base64.StdEncoding.EncodeToString(content)
		payload := map[string]any{
			"message": fmt.Sprintf("chore(tass): add mitigation %s [scan %s]", filename, req.ScanID),
			"content": encoded,
			"branch":  req.MitigationBranch,
		}
		url := fmt.Sprintf("%s/repos/%s/%s/contents/%s",
			a.base(), req.Owner, req.Repo, path)
		if _, err := a.apiPut(ctx, token, url, payload); err != nil {
			return nil, fmt.Errorf("gitops: commit %s: %w", path, err)
		}
	}

	// 4. Open the PR.
	prBody := buildMitigationPRBody(req)
	prTitle := fmt.Sprintf("TASS: mitigation files for scan %s", req.ScanID)
	prNumber, prURL, err := a.createPR(ctx, token, req.Owner, req.Repo, prTitle, prBody,
		req.MitigationBranch, req.BaseBranch)
	if err != nil {
		return nil, fmt.Errorf("gitops: create PR: %w", err)
	}

	return &MitigationPRResult{
		PRURL:    prURL,
		PRNumber: prNumber,
		Branch:   req.MitigationBranch,
	}, nil
}

// resolveBranchSHA returns the HEAD commit SHA for a branch.
func (a *App) resolveBranchSHA(ctx context.Context, token, owner, repo, branch string) (string, error) {
	url := fmt.Sprintf("%s/repos/%s/%s/git/ref/heads/%s", a.base(), owner, repo, branch)
	var ref struct {
		Object struct {
			SHA string `json:"sha"`
		} `json:"object"`
	}
	if err := a.apiGet(ctx, token, url, &ref); err != nil {
		return "", err
	}
	if ref.Object.SHA == "" {
		return "", fmt.Errorf("empty SHA for branch %q", branch)
	}
	return ref.Object.SHA, nil
}

// createPR opens a pull request and returns (number, html_url, error).
func (a *App) createPR(ctx context.Context, token, owner, repo, title, body, head, base string) (int, string, error) {
	apiURL := fmt.Sprintf("%s/repos/%s/%s/pulls", a.base(), owner, repo)
	payload := map[string]any{
		"title": title,
		"body":  body,
		"head":  head,
		"base":  base,
	}
	resp, err := a.apiPost(ctx, token, apiURL, payload)
	if err != nil {
		return 0, "", err
	}
	var pr struct {
		Number  int    `json:"number"`
		HTMLURL string `json:"html_url"`
	}
	if err := json.Unmarshal(resp, &pr); err != nil {
		return 0, "", fmt.Errorf("parse PR response: %w", err)
	}
	return pr.Number, pr.HTMLURL, nil
}

func buildMitigationPRBody(req MitigationPRRequest) string {
	var sb strings.Builder
	sb.WriteString("## TASS — Auto-Generated Mitigation\n\n")
	fmt.Fprintf(&sb, "This PR was created automatically by TASS for scan `%s`.\n\n", req.ScanID)
	sb.WriteString("### Mitigated Capabilities\n\n")
	for _, cap := range req.Capabilities {
		fmt.Fprintf(&sb, "- **%s** (`%s`) — %s\n", cap.Name, cap.ID, cap.Category)
	}
	sb.WriteString("\n### Files Added\n\n")
	for filename := range req.Files {
		fmt.Fprintf(&sb, "- `infra/tass-mitigations/%s`\n", filename)
	}
	sb.WriteString("\n> Review and apply these mitigations, then merge to satisfy the TASS check.\n")
	return sb.String()
}
