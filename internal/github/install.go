package github

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
)

// collaborator is the minimal projection of the GitHub collaborator list entry.
type collaborator struct {
	Login string `json:"login"`
}

// detectSoloInstallation returns true when the repo has exactly one push-access
// collaborator — indicating a solo developer installation.
//
// The provided client must carry a valid installation token (Authorization header
// already set by the caller). On any API error the function returns false, err;
// the caller should treat this as a non-fatal condition and proceed without
// blocking the install event.
func detectSoloInstallation(ctx context.Context, client *http.Client, apiBase, owner, repo string) (bool, error) {
	url := fmt.Sprintf("%s/repos/%s/%s/collaborators?permission=push&per_page=2", apiBase, owner, repo)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return false, fmt.Errorf("detectSoloInstallation: build request: %w", err)
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")

	resp, err := client.Do(req)
	if err != nil {
		return false, fmt.Errorf("detectSoloInstallation: http: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return false, fmt.Errorf("detectSoloInstallation: read body: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return false, fmt.Errorf("detectSoloInstallation: GitHub API %d: %s", resp.StatusCode, body)
	}

	var collabs []collaborator
	if err := json.Unmarshal(body, &collabs); err != nil {
		return false, fmt.Errorf("detectSoloInstallation: parse response: %w", err)
	}

	return len(collabs) == 1, nil
}
