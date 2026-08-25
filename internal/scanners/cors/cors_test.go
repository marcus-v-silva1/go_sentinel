package cors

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

func TestCORS_ReflectsOrigin(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := r.Header.Get("Origin")
		if origin != "" {
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Access-Control-Allow-Credentials", "true")
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer ts.Close()

	scanner := NewScanner(newTestClient())
	target := models.Target{
		URL:    ts.URL,
		Params: map[string]string{},
	}

	findings, err := scanner.Scan(context.Background(), target)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if len(findings) == 0 {
		t.Error("expected CORS misconfiguration finding")
	}

	if len(findings) > 0 && findings[0].Severity != "HIGH" {
		t.Errorf("expected HIGH severity (with credentials), got %s", findings[0].Severity)
	}
}

func TestCORS_ProperConfig(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "https://trusted.example.com")
		w.WriteHeader(http.StatusOK)
	}))
	defer ts.Close()

	scanner := NewScanner(newTestClient())
	target := models.Target{
		URL:    ts.URL,
		Params: map[string]string{},
	}

	findings, err := scanner.Scan(context.Background(), target)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if len(findings) != 0 {
		t.Errorf("expected 0 findings for proper CORS config, got %d", len(findings))
	}
}

func TestCORS_IsActive(t *testing.T) {
	scanner := NewScanner(newTestClient())
	if !scanner.IsActive() {
		t.Error("CORS scanner should be active")
	}
}
