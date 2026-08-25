package sqli

import (
	"context"
	"fmt"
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

func TestSQLiScanner_VulnerableEndpoint(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("id")
		if q != "" && q != "1" {
			fmt.Fprintf(w, "Error: you have an error in your sql syntax near '%s'", q)
		} else {
			fmt.Fprint(w, "Normal page content")
		}
	}))
	defer ts.Close()

	scanner := NewScanner(newTestClient())
	target := models.Target{
		URL:    ts.URL + "?id=1",
		Params: map[string]string{"id": "1"},
	}

	findings, err := scanner.Scan(context.Background(), target)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if len(findings) == 0 {
		t.Error("expected at least 1 SQL injection finding")
	}

	if len(findings) > 0 && findings[0].Severity != "CRITICAL" {
		t.Errorf("expected severity CRITICAL, got %s", findings[0].Severity)
	}
}

func TestSQLiScanner_SafeEndpoint(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "Normal page content - no SQL errors here")
	}))
	defer ts.Close()

	scanner := NewScanner(newTestClient())
	target := models.Target{
		URL:    ts.URL + "?id=1",
		Params: map[string]string{"id": "1"},
	}

	findings, err := scanner.Scan(context.Background(), target)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if len(findings) != 0 {
		t.Errorf("expected 0 findings for safe endpoint, got %d", len(findings))
	}
}

func TestSQLiScanner_NoParams(t *testing.T) {
	scanner := NewScanner(newTestClient())
	target := models.Target{
		URL:    "http://example.com",
		Params: map[string]string{},
	}

	findings, err := scanner.Scan(context.Background(), target)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if len(findings) != 0 {
		t.Errorf("expected 0 findings when no params, got %d", len(findings))
	}
}

func TestSQLiScanner_IsActive(t *testing.T) {
	scanner := NewScanner(newTestClient())
	if !scanner.IsActive() {
		t.Error("SQLi scanner should be active")
	}
}
