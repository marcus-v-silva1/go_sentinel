package cookies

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

func TestCookiesScanner_InsecureCookies(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.SetCookie(w, &http.Cookie{
			Name:  "session_id",
			Value: "abc123",
		})
		w.WriteHeader(http.StatusOK)
	}))
	defer ts.Close()

	scanner := NewScanner(newTestClient())
	findings, err := scanner.Scan(context.Background(), models.Target{URL: ts.URL})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if len(findings) != 2 {
		t.Errorf("expected 2 findings for insecure cookie, got %d", len(findings))
		for _, f := range findings {
			t.Logf("  Finding: %s", f.Finding)
		}
	}
}

func TestCookiesScanner_NoCookies(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer ts.Close()

	scanner := NewScanner(newTestClient())
	findings, err := scanner.Scan(context.Background(), models.Target{URL: ts.URL})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if len(findings) != 0 {
		t.Errorf("expected 0 findings when no cookies, got %d", len(findings))
	}
}

func TestCookiesScanner_Name(t *testing.T) {
	scanner := NewScanner(newTestClient())
	if scanner.Name() != "cookies-security-scanner" {
		t.Errorf("unexpected scanner name: %s", scanner.Name())
	}
}
