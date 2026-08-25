package xss

import (
	"context"
	"io"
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
	return "xss-active-scanner"
}

func (s *Scanner) IsActive() bool {
	return true
}

var xssPayloads = []struct {
	payload string
	marker  string
}{
	{"<script>alert('GSXSS1')</script>", "<script>alert('GSXSS1')</script>"},
	{"\"><img src=x onerror=alert('GSXSS2')>", "onerror=alert('GSXSS2')"},
	{"<svg/onload=alert('GSXSS3')>", "<svg/onload=alert('GSXSS3')>"},
	{"javascript:alert('GSXSS4')", "javascript:alert('GSXSS4')"},
	{"'-alert('GSXSS5')-'", "'-alert('GSXSS5')-'"},
}

func (s *Scanner) Scan(ctx context.Context, target models.Target) ([]models.Finding, error) {
	var findings []models.Finding

	if len(target.Params) == 0 {
		return findings, nil
	}

	parsedURL, err := url.Parse(target.URL)
	if err != nil {
		return findings, err
	}

	// Test each parameter
	for paramName := range target.Params {
		for _, xss := range xssPayloads {
			select {
			case <-ctx.Done():
				return findings, ctx.Err()
			default:
			}

			testURL := buildURL(parsedURL, target.Params, paramName, xss.payload)

			body, err := s.getBody(ctx, testURL)
			if err != nil {
				continue
			}

			if strings.Contains(body, xss.marker) {
				findings = append(findings, models.Finding{
					Scanner:        s.Name(),
					Severity:       "HIGH",
					URL:            target.URL,
					Finding:        "Reflected XSS in parameter: " + paramName,
					Evidence:       "Payload reflected without encoding: " + xss.payload,
					Recommendation: "Implement proper output encoding/escaping. Use Content-Security-Policy headers. Validate and sanitize all user inputs on the server side.",
				})
				break
			}
		}
	}

	return findings, nil
}

func (s *Scanner) getBody(ctx context.Context, targetURL string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", targetURL, nil)
	if err != nil {
		return "", err
	}

	resp, err := s.client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()

	bodyBytes, err := io.ReadAll(io.LimitReader(resp.Body, 1*1024*1024))
	if err != nil {
		return "", err
	}

	return string(bodyBytes), nil
}

func buildURL(base *url.URL, params map[string]string, targetParam, injectedValue string) string {
	u := *base
	q := u.Query()

	for key := range q {
		q.Del(key)
	}

	for key, value := range params {
		if key == targetParam {
			q.Set(key, injectedValue)
		} else {
			q.Set(key, value)
		}
	}

	u.RawQuery = q.Encode()
	return u.String()
}
