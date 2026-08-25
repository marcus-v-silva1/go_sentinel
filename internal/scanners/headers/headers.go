package headers

import (
	"context"

	"github.com/marcus/gosentinel/internal/models"
	"github.com/marcus/gosentinel/pkg/httpclient"
)

type Scanner struct {
	client *httpclient.Client
}

func NewScanner(c *httpclient.Client) *Scanner {
	return &Scanner{client: c}
}

func (s *Scanner) Name() string {
	return "security-headers-scanner"
}

func (s *Scanner) IsActive() bool {
	return false
}

func (s *Scanner) Scan(ctx context.Context, target models.Target) ([]models.Finding, error) {
	var findings []models.Finding

	resp, err := s.client.Get(ctx, target.URL)
	if err != nil {
		return findings, err
	}
	defer resp.Body.Close()

	headersToCheck := map[string]string{
		"Strict-Transport-Security": "Missing HSTS Header. The application might be vulnerable to downgrade attacks.",
		"Content-Security-Policy":   "Missing CSP. The application might be vulnerable to cross-site scripting.",
		"X-Frame-Options":           "Missing X-Frame-Options. The application might be vulnerable to Clickjacking.",
		"X-Content-Type-Options":    "Missing X-Content-Type-Options. The application might be vulnerable to MIME-sniffing.",
	}

	for header, warning := range headersToCheck {
		if resp.Header.Get(header) == "" {
			findings = append(findings, models.Finding{
				Scanner:        s.Name(),
				Severity:       "MEDIUM",
				URL:            target.URL,
				Finding:        "Missing Security Header: " + header,
				Evidence:       "Header not found in HTTP response",
				Recommendation: warning,
			})
		}
	}

	return findings, nil
}
