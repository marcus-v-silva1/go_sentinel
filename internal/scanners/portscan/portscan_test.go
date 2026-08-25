package portscan

import (
	"context"
	"net"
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

func TestPortScanner_DetectsOpenPort(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to start listener: %v", err)
	}
	defer ln.Close()

	port := ln.Addr().(*net.TCPAddr).Port

	scanner := NewScanner(newTestClient())

	origPorts := topPorts
	topPorts = []int{port}
	defer func() { topPorts = origPorts }()

	target := models.Target{
		URL:    "http://127.0.0.1",
		Params: map[string]string{},
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	findings, err := scanner.Scan(ctx, target)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if len(findings) == 0 {
		t.Error("expected at least 1 finding for open port")
	}
}

func TestPortScanner_IsActive(t *testing.T) {
	scanner := NewScanner(newTestClient())
	if !scanner.IsActive() {
		t.Error("Port scanner should be active")
	}
}

func TestPortScanner_Name(t *testing.T) {
	scanner := NewScanner(newTestClient())
	if scanner.Name() != "port-scanner" {
		t.Errorf("unexpected scanner name: %s", scanner.Name())
	}
}
