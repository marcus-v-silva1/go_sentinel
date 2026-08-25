package secrets

import (
	"context"
	"io"
	"regexp"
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
	return "secrets-exposure-scanner"
}

func (s *Scanner) IsActive() bool {
	return false
}

var secretPatterns = map[string]*regexp.Regexp{
	"AWS_ACCESS_KEY":       regexp.MustCompile(`(?i)(?:A3T[A-Z0-9]|AKIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ASIA)[A-Z0-9]{16}`),
	"GOOGLE_API_KEY":       regexp.MustCompile(`AIza[0-9A-Za-z\\-_]{35}`),
	"AZURE_CLIENT_SECRET":  regexp.MustCompile(`(?i)(?:client.?secret|azure.?secret)\s*[:=]\s*["']?[A-Za-z0-9~._-]{34,}["']?`),
	"GITHUB_TOKEN":         regexp.MustCompile(`(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{36}`),
	"SLACK_TOKEN":          regexp.MustCompile(`xox[baprs]-[0-9]{10,13}-[0-9]{10,13}[a-zA-Z0-9-]*`),
	"PRIVATE_KEY":          regexp.MustCompile(`-----BEGIN (RSA |EC |DSA )?PRIVATE KEY-----`),
	"Potential_JWT":        regexp.MustCompile(`eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}`),
	"Generic_Bearer_Token": regexp.MustCompile(`(?i)bearer\s+[A-Za-z0-9\-\._~\+\/]+=*`),
}

func (s *Scanner) Scan(ctx context.Context, target models.Target) ([]models.Finding, error) {
	var findings []models.Finding

	resp, err := s.client.Get(ctx, target.URL)
	if err != nil {
		return findings, err
	}
	defer resp.Body.Close()

	contentType := resp.Header.Get("Content-Type")
	if contentType == "" ||
		(!strings.HasPrefix(contentType, "text") && !strings.HasPrefix(contentType, "application")) {
		return findings, nil
	}

	bodyBytes, err := io.ReadAll(io.LimitReader(resp.Body, 5*1024*1024))
	if err != nil {
		return findings, err
	}

	for secretName, regex := range secretPatterns {
		matches := regex.FindAll(bodyBytes, -1)
		for _, match := range matches {
			evidence := string(match)
			if len(evidence) > 12 {
				evidence = evidence[:6] + "****" + evidence[len(evidence)-4:]
			}

			findings = append(findings, models.Finding{
				Scanner:        s.Name(),
				Severity:       "HIGH",
				URL:            target.URL,
				Finding:        "Potential Secret Exposed: " + secretName,
				Evidence:       "Found string matching pattern: " + evidence,
				Recommendation: "Ensure API keys and tokens are not hardcoded in front-end code.",
			})
		}
	}

	return findings, nil
}
