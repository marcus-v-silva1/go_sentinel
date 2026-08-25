package headers

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/marcus/gosentinel/internal/models"
	"github.com/marcus/gosentinel/pkg/httpclient"
	"golang.org/x/time/rate"
)

func newTestClient() *httpclient.Client {
	return httpclient.NewClient(httpclient.Config{
		Timeout:             5 * time.Second,
		RateLimit:           rate.Limit(100),
		Burst:               100,
		AllowLocalAddresses: true,
	})
}

func TestHeadersScanner_MissingAllHeaders(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer ts.Close()

	scanner := NewScanner(newTestClient())
	findings, err := scanner.Scan(context.Background(), models.Target{URL: ts.URL})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if len(findings) != 4 {
		t.Errorf("expected 4 findings for missing headers, got %d", len(findings))
		for _, f := range findings {
			t.Logf("  Finding: %s", f.Finding)
		}
	}

	for _, f := range findings {
		if f.Severity != "MEDIUM" {
			t.Errorf("expected severity MEDIUM, got %s", f.Severity)
		}
	}
}

func TestHeadersScanner_AllHeadersPresent(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Strict-Transport-Security", "max-age=31536000")
		w.Header().Set("Content-Security-Policy", "default-src 'self'")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.WriteHeader(http.StatusOK)
	}))
	defer ts.Close()

	scanner := NewScanner(newTestClient())
	findings, err := scanner.Scan(context.Background(), models.Target{URL: ts.URL})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if len(findings) != 0 {
		t.Errorf("expected 0 findings when all headers present, got %d", len(findings))
	}
}

func TestHeadersScanner_Name(t *testing.T) {
	scanner := NewScanner(newTestClient())
	if scanner.Name() != "security-headers-scanner" {
		t.Errorf("unexpected scanner name: %s", scanner.Name())
	}
}
