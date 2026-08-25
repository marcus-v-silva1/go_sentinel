package sqli

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"regexp"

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
	return "sqli-active-scanner"
}

func (s *Scanner) IsActive() bool {
	return true
}

var sqliPayloads = []string{
	"'",
	`"`,
	"' OR '1'='1",
	"1' ORDER BY 1--",
	"' UNION SELECT NULL--",
	"1; SELECT 1--",
	"') OR ('1'='1",
}

var dbErrorPatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?i)you have an error in your sql syntax`),
	regexp.MustCompile(`(?i)warning.*mysql`),
	regexp.MustCompile(`(?i)unclosed quotation mark`),
	regexp.MustCompile(`(?i)mysql_fetch`),
	regexp.MustCompile(`(?i)pg_query\(\)`),
	regexp.MustCompile(`(?i)pg_exec\(\)`),
	regexp.MustCompile(`(?i)unterminated quoted string`),
	regexp.MustCompile(`(?i)syntax error at or near`),
	regexp.MustCompile(`(?i)microsoft sql native client error`),
	regexp.MustCompile(`(?i)mssql_query\(\)`),
	regexp.MustCompile(`(?i)unclosed quotation mark after the character string`),
	regexp.MustCompile(`(?i)sqlite3\.OperationalError`),
	regexp.MustCompile(`(?i)unrecognized token`),
	regexp.MustCompile(`(?i)ORA-[0-9]{4,5}`),
	regexp.MustCompile(`(?i)oracle.*driver`),
	regexp.MustCompile(`(?i)sql syntax.*error`),
	regexp.MustCompile(`(?i)invalid query`),
	regexp.MustCompile(`(?i)database error`),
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

	baselineBody, err := s.getBody(ctx, target.URL)
	if err != nil {
		return findings, nil
	}

	for paramName, originalValue := range target.Params {
		for _, payload := range sqliPayloads {
			select {
			case <-ctx.Done():
				return findings, ctx.Err()
			default:
			}

			testURL := buildInjectedURL(parsedURL, target.Params, paramName, originalValue+payload)

			body, err := s.getBody(ctx, testURL)
			if err != nil {
				continue
			}

			for _, pattern := range dbErrorPatterns {
				if pattern.MatchString(body) && !pattern.MatchString(baselineBody) {
					findings = append(findings, models.Finding{
						Scanner:        s.Name(),
						Severity:       "CRITICAL",
						URL:            target.URL,
						Finding:        "Potential SQL Injection in parameter: " + paramName,
						Evidence:       "Payload: " + payload + " triggered database error",
						Recommendation: "Use parameterized queries (prepared statements) instead of string concatenation.",
					})
					goto nextParam
				}
			}
		}
	nextParam:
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

func buildInjectedURL(base *url.URL, params map[string]string, targetParam, injectedValue string) string {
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
