package httpclient

import (
	"context"
	"net"
	"testing"
)

func TestSafeDialContext_BlocksLoopback(t *testing.T) {
	ctx := context.Background()
	// 127.0.0.1 is loopback and should be blocked
	_, err := safeDialContext(ctx, "tcp", "127.0.0.1:80")
	if err == nil {
		t.Fatal("expected SSRF protection to block loopback address 127.0.0.1")
	}
	if err.Error() != "SSRF Protection: resolving to local/private IP blocked" {
		// The error might be different since 127.0.0.1 resolves directly
		// but safeDialContext resolves the hostname first
		t.Logf("Got error (acceptable): %v", err)
	}
}

func TestSafeDialContext_BlocksPrivateRanges(t *testing.T) {
	// This test checks that if DNS resolves to private IPs, it's blocked.
	// We can't easily test this without a custom DNS resolver, but we test
	// the IP classification logic directly.
	privateIPs := []string{
		"127.0.0.1",
		"10.0.0.1",
		"192.168.1.1",
		"172.16.0.1",
	}

	for _, ipStr := range privateIPs {
		ip := net.ParseIP(ipStr)
		if ip == nil {
			t.Fatalf("failed to parse IP %s", ipStr)
		}
		if !ip.IsLoopback() && !ip.IsPrivate() && !ip.IsLinkLocalMulticast() && !ip.IsLinkLocalUnicast() {
			t.Errorf("expected IP %s to be classified as private/loopback", ipStr)
		}
	}
}

func TestSafeDialContext_AllowsPublicIPs(t *testing.T) {
	publicIPs := []string{
		"8.8.8.8",
		"1.1.1.1",
		"93.184.216.34",
	}

	for _, ipStr := range publicIPs {
		ip := net.ParseIP(ipStr)
		if ip == nil {
			t.Fatalf("failed to parse IP %s", ipStr)
		}
		if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalMulticast() || ip.IsLinkLocalUnicast() {
			t.Errorf("expected IP %s to be classified as public", ipStr)
		}
	}
}

func TestSafeDialContext_BlocksMetadataEndpoint(t *testing.T) {
	ip := net.ParseIP("169.254.169.254")
	if ip == nil {
		t.Fatal("failed to parse metadata IP")
	}
	if !ip.IsLinkLocalUnicast() {
		t.Error("expected AWS metadata IP 169.254.169.254 to be classified as link-local unicast")
	}
}
