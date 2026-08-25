package openredirect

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

func TestOpenRedirect_Vulnerable(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		redirectTo := r.URL.Query().Get("redirect")
		if redirectTo != "" {
			http.Redirect(w, r, redirectTo, http.StatusFound)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer ts.Close()

	scanner := NewScanner(newTestClient())
	target := models.Target{
		URL:    ts.URL,
		Params: map[string]string{"redirect": "/home"},
	}

	findings, err := scanner.Scan(context.Background(), target)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if len(findings) == 0 {
		t.Error("expected at least 1 open redirect finding")
	}
}

func TestOpenRedirect_Safe(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
		t.Errorf("expected 0 findings, got %d", len(findings))
	}
}

func TestOpenRedirect_IsActive(t *testing.T) {
	scanner := NewScanner(newTestClient())
	if !scanner.IsActive() {
		t.Error("Open Redirect scanner should be active")
	}
}
