package openredirect

import (
	"context"
	"errors"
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
	return "open-redirect-scanner"
}

func (s *Scanner) IsActive() bool {
	return true
}

var redirectParams = []string{
	"url", "redirect", "next", "return", "returnUrl", "return_url",
	"goto", "target", "dest", "destination", "redir", "redirect_uri",
	"continue", "forward", "out", "view", "login_url", "callback",
}

const evilDomain = "https://evil.gosentinel-test.com"

var errRedirectBlocked = errors.New("redirect blocked for inspection")

func (s *Scanner) Scan(ctx context.Context, target models.Target) ([]models.Finding, error) {
	var findings []models.Finding

	parsedURL, err := url.Parse(target.URL)
	if err != nil {
		return findings, err
	}

	paramsToTest := make(map[string]bool)
	for p := range target.Params {
		paramsToTest[p] = true
	}
	for _, p := range redirectParams {
		paramsToTest[p] = true
	}

	noRedirectClient := &http.Client{
		Timeout: s.client.GetTimeout(),
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse // Don't follow redirects
		},
	}

	for paramName := range paramsToTest {
		select {
		case <-ctx.Done():
			return findings, ctx.Err()
		default:
		}

		u := *parsedURL
		q := u.Query()
		q.Set(paramName, evilDomain)
		u.RawQuery = q.Encode()
		testURL := u.String()

		req, err := http.NewRequestWithContext(ctx, "GET", testURL, nil)
		if err != nil {
			continue
		}

		resp, err := noRedirectClient.Do(req)
		if err != nil {
			continue
		}
		resp.Body.Close()

		if resp.StatusCode >= 300 && resp.StatusCode < 400 {
			location := resp.Header.Get("Location")
			if strings.Contains(strings.ToLower(location), "evil.gosentinel-test.com") {
				findings = append(findings, models.Finding{
					Scanner:        s.Name(),
					Severity:       "MEDIUM",
					URL:            target.URL,
					Finding:        "Open Redirect via parameter: " + paramName,
					Evidence:       "Redirect Location: " + location,
					Recommendation: "Validate redirect URLs against a whitelist of allowed domains. Never redirect to user-supplied URLs without validation.",
				})
			}
		}
	}

	return findings, nil
}
