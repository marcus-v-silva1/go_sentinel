package xss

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

func TestXSSScanner_ReflectedXSS(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("search")
		fmt.Fprintf(w, "<html><body>Search results for: %s</body></html>", q)
	}))
	defer ts.Close()

	scanner := NewScanner(newTestClient())
	target := models.Target{
		URL:    ts.URL + "?search=test",
		Params: map[string]string{"search": "test"},
	}

	findings, err := scanner.Scan(context.Background(), target)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if len(findings) == 0 {
		t.Error("expected at least 1 XSS finding for vulnerable endpoint")
	}

	if len(findings) > 0 && findings[0].Severity != "HIGH" {
		t.Errorf("expected severity HIGH, got %s", findings[0].Severity)
	}
}

func TestXSSScanner_SafeEndpoint(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "<html><body>Static content only</body></html>")
	}))
	defer ts.Close()

	scanner := NewScanner(newTestClient())
	target := models.Target{
		URL:    ts.URL + "?search=test",
		Params: map[string]string{"search": "test"},
	}

	findings, err := scanner.Scan(context.Background(), target)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if len(findings) != 0 {
		t.Errorf("expected 0 findings for safe endpoint, got %d", len(findings))
	}
}

func TestXSSScanner_IsActive(t *testing.T) {
	scanner := NewScanner(newTestClient())
	if !scanner.IsActive() {
		t.Error("XSS scanner should be active")
	}
}
