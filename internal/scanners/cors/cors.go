package cors

import (
	"context"
	"net/http"
	"net/url"
	"strings"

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
	return "cors-misconfiguration-scanner"
}

func (s *Scanner) IsActive() bool {
	return true
}

func (s *Scanner) Scan(ctx context.Context, target models.Target) ([]models.Finding, error) {
	var findings []models.Finding

	parsedURL, err := url.Parse(target.URL)
	if err != nil {
		return findings, err
	}

	testOrigins := []struct {
		origin string
		desc   string
	}{
		{"https://evil.com", "arbitrary external domain"},
		{"null", "null origin"},
		{"https://" + parsedURL.Host + ".evil.com", "subdomain spoofing (" + parsedURL.Host + ".evil.com)"},
	}

	for _, test := range testOrigins {
		select {
		case <-ctx.Done():
			return findings, ctx.Err()
		default:
		}

		req, err := http.NewRequestWithContext(ctx, "GET", target.URL, nil)
		if err != nil {
			continue
		}

		req.Header.Set("Origin", test.origin)

		resp, err := s.client.Do(req)
		if err != nil {
			continue
		}
		resp.Body.Close()

		acao := resp.Header.Get("Access-Control-Allow-Origin")
		acac := resp.Header.Get("Access-Control-Allow-Credentials")

		if acao == "" {
			continue
		}

		reflected := false
		if strings.EqualFold(acao, test.origin) {
			reflected = true
		}
		if acao == "*" {
			reflected = true
		}

		if reflected {
			severity := "MEDIUM"
			evidence := "Origin '" + test.origin + "' reflected in Access-Control-Allow-Origin: " + acao

			if strings.EqualFold(acac, "true") {
				severity = "HIGH"
				evidence += " WITH Access-Control-Allow-Credentials: true"
			}

			findings = append(findings, models.Finding{
				Scanner:        s.Name(),
				Severity:       severity,
				URL:            target.URL,
				Finding:        "CORS Misconfiguration: reflects " + test.desc,
				Evidence:       evidence,
				Recommendation: "Configure CORS to only allow specific, trusted origins. Avoid reflecting the Origin header or using wildcard (*) with credentials.",
			})

			break
		}
	}

	return findings, nil
}
