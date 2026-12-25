package github

// Event types and payload structs for GitHub webhook events.
// Only the fields TASS needs — no giant auto-generated SDK types.

// PullRequestEvent is sent when a PR is opened, synchronized, closed, etc.
type PullRequestEvent struct {
	Action      string      `json:"action"`
	Number      int         `json:"number"`
	PullRequest PullRequest `json:"pull_request"`
	Repository  Repository  `json:"repository"`
	Installation *InstallationRef `json:"installation"`
}

type PullRequest struct {
	Number int    `json:"number"`
	Head   Ref    `json:"head"`
	Base   Ref    `json:"base"`
	State  string `json:"state"`
	Merged bool   `json:"merged"`
}

type Ref struct {
	SHA  string `json:"sha"`
	Ref  string `json:"ref"` // branch name
	Repo RepoRef `json:"repo"`
}

type RepoRef struct {
	ID       int64  `json:"id"`
	FullName string `json:"full_name"`
	Private  bool   `json:"private"`
	DefaultBranch string `json:"default_branch"`
}

// Repository is the repo field in most webhook payloads.
type Repository struct {
	ID            int64  `json:"id"`
	FullName      string `json:"full_name"`
	Private       bool   `json:"private"`
	DefaultBranch string `json:"default_branch"`
}

// InstallationEvent is sent when the app is installed or uninstalled.
// The Repositories field lists repos selected by the user on install.
type InstallationEvent struct {
	Action       string               `json:"action"`
	Installation InstallationPayload  `json:"installation"`
	Repositories []InstallationRepo   `json:"repositories"`
}

// InstallationRepo is a repo entry in the installation.created event.
type InstallationRepo struct {
	ID       int64  `json:"id"`
	FullName string `json:"full_name"`
	Private  bool   `json:"private"`
}

type InstallationPayload struct {
	ID      int64   `json:"id"`
	Account Account `json:"account"`
}

type Account struct {
	Login string `json:"login"`
	Type  string `json:"type"` // "Organization" or "User"
}

// InstallationRef appears inside other events to identify the installation.
type InstallationRef struct {
	ID int64 `json:"id"`
}

// IssueCommentEvent is sent when a comment is created, edited, or deleted on
// an issue or pull request. TASS uses this for slash command processing.
type IssueCommentEvent struct {
	Action       string          `json:"action"` // "created", "edited", "deleted"
	Issue        IssueRef        `json:"issue"`
	Comment      IssueComment    `json:"comment"`
	Repository   Repository      `json:"repository"`
	Installation *InstallationRef `json:"installation"`
}

type IssueRef struct {
	Number      int    `json:"number"`
	PullRequest *struct{} `json:"pull_request"` // non-nil if the issue IS a PR
}

type IssueComment struct {
	ID   int64       `json:"id"`
	Body string      `json:"body"`
	User CommentUser `json:"user"`
}

type CommentUser struct {
	Login string `json:"login"`
	ID    int64  `json:"id"`
}

// CheckRunEvent is sent when a check run is created, completed, or re-requested.
// TASS listens for action="rerequested" to re-run the full scan pipeline.
type CheckRunEvent struct {
	Action       string          `json:"action"`
	CheckRun     CheckRunPayload `json:"check_run"`
	Repository   Repository      `json:"repository"`
	Installation *InstallationRef `json:"installation"`
}

// CheckRunPayload contains the fields TASS needs from the check_run object.
type CheckRunPayload struct {
	ID         int64              `json:"id"`
	Name       string             `json:"name"`
	HeadSHA    string             `json:"head_sha"`
	PullRequests []CheckRunPR    `json:"pull_requests"`
}

// CheckRunPR links the check run back to a specific pull request.
type CheckRunPR struct {
	Number int    `json:"number"`
	Head   Ref    `json:"head"`
	Base   Ref    `json:"base"`
}

// CheckSuiteEvent is sent when a check suite is requested or completed.
// TASS listens for action="requested" to trigger a fresh scan pipeline.
type CheckSuiteEvent struct {
	Action       string             `json:"action"`
	CheckSuite   CheckSuitePayload  `json:"check_suite"`
	Repository   Repository         `json:"repository"`
	Installation *InstallationRef   `json:"installation"`
}

// CheckSuitePayload contains the fields TASS needs from the check_suite object.
type CheckSuitePayload struct {
	ID           int64          `json:"id"`
	HeadBranch   string         `json:"head_branch"`
	HeadSHA      string         `json:"head_sha"`
	PullRequests []CheckRunPR   `json:"pull_requests"`
}
