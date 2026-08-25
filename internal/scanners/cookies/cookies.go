package cookies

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
	return "cookies-security-scanner"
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

	cookies := resp.Cookies()
	for _, cookie := range cookies {
		if !cookie.Secure {
			findings = append(findings, models.Finding{
				Scanner:        s.Name(),
				Severity:       "LOW",
				URL:            target.URL,
				Finding:        "Cookie missing Secure attribute: " + cookie.Name,
				Evidence:       "Set-Cookie: " + cookie.String(),
				Recommendation: "Add the Secure flag to ensure the cookie is only transmitted over HTTPS.",
			})
		}
		if !cookie.HttpOnly {
			findings = append(findings, models.Finding{
				Scanner:        s.Name(),
				Severity:       "LOW",
				URL:            target.URL,
				Finding:        "Cookie missing HttpOnly attribute: " + cookie.Name,
				Evidence:       "Set-Cookie: " + cookie.String(),
				Recommendation: "Add the HttpOnly flag to prevent client-side scripts from accessing the cookie.",
			})
		}
	}

	return findings, nil
}
