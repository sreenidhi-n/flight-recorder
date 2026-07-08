// Package notifications provides fire-and-forget email notifications.
package notifications

import (
	"fmt"
	"net/smtp"
	"os"
)

// SMTPConfig holds the credentials needed to send email via SMTP.
type SMTPConfig struct {
	Host     string
	Port     string
	From     string
	Username string
	Password string
}

// SMTPConfigFromEnv reads SMTP settings from environment variables.
func SMTPConfigFromEnv() SMTPConfig {
	return SMTPConfig{
		Host:     os.Getenv("TASS_SMTP_HOST"),
		Port:     os.Getenv("TASS_SMTP_PORT"),
		From:     os.Getenv("TASS_SMTP_FROM"),
		Username: os.Getenv("TASS_SMTP_USER"),
		Password: os.Getenv("TASS_SMTP_PASS"),
	}
}

// Configured returns true when the minimum SMTP fields are set.
func (c SMTPConfig) Configured() bool {
	return c.Host != "" && c.From != ""
}

// SendColdStartNudge sends a one-time nudge email encouraging the user to open their
// first PR so TASS can run its initial scan. It is a no-op when email is empty.
func SendColdStartNudge(cfg SMTPConfig, login, email, dashboardURL string) error {
	if email == "" {
		return nil
	}
	port := cfg.Port
	if port == "" {
		port = "587"
	}
	addr := cfg.Host + ":" + port
	subject := "Your TASS install is ready — open a PR to see it in action"
	body := fmt.Sprintf(`Hi %s,

Your TASS Behavioral SBOM scanner is installed and waiting.

Open a pull request in any connected repository to see TASS in action — it will automatically detect new capabilities and surface them for human review.

Review your capability dashboard: %s

—
TASS — Trusted AI Security Scanner
`, login, dashboardURL)

	msg := "From: " + cfg.From + "\r\n" +
		"To: " + email + "\r\n" +
		"Subject: " + subject + "\r\n" +
		"MIME-Version: 1.0\r\n" +
		"Content-Type: text/plain; charset=utf-8\r\n" +
		"\r\n" + body

	var auth smtp.Auth
	if cfg.Username != "" {
		auth = smtp.PlainAuth("", cfg.Username, cfg.Password, cfg.Host)
	}
	return smtp.SendMail(addr, auth, cfg.From, []string{email}, []byte(msg))
}
