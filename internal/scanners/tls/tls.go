package tls

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/url"
	"time"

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
	return "tls-security-scanner"
}

func (s *Scanner) IsActive() bool {
	return false
}

func (s *Scanner) Scan(ctx context.Context, target models.Target) ([]models.Finding, error) {
	var findings []models.Finding

	parsedURL, err := url.Parse(target.URL)
	if err != nil {
		return findings, fmt.Errorf("invalid URL: %w", err)
	}

	host := parsedURL.Hostname()
	port := parsedURL.Port()

	if parsedURL.Scheme == "http" {
		resp, err := s.client.Get(ctx, target.URL)
		if err == nil {
			defer resp.Body.Close()
			finalURL := resp.Request.URL
			if finalURL.Scheme != "https" {
				findings = append(findings, models.Finding{
					Scanner:        s.Name(),
					Severity:       "HIGH",
					URL:            target.URL,
					Finding:        "No HTTP to HTTPS redirect detected",
					Evidence:       fmt.Sprintf("Request to %s did not redirect to HTTPS (final URL: %s)", target.URL, finalURL.String()),
					Recommendation: "Configure the server to redirect all HTTP traffic to HTTPS.",
				})
			}
		}
		if port == "" {
			return findings, nil
		}
	}

	if port == "" {
		port = "443"
	}
	addr := net.JoinHostPort(host, port)

	dialer := &net.Dialer{Timeout: 10 * time.Second}
	conn, err := tls.DialWithDialer(dialer, "tcp", addr, &tls.Config{
		InsecureSkipVerify: true,
	})
	if err != nil {
		findings = append(findings, models.Finding{
			Scanner:        s.Name(),
			Severity:       "HIGH",
			URL:            target.URL,
			Finding:        "TLS connection failed",
			Evidence:       fmt.Sprintf("Could not establish TLS connection to %s: %v", addr, err),
			Recommendation: "Ensure TLS is properly configured on the server.",
		})
		return findings, nil
	}
	defer conn.Close()

	state := conn.ConnectionState()

	if state.Version < tls.VersionTLS12 {
		versionName := "Unknown"
		switch state.Version {
		case tls.VersionTLS10:
			versionName = "TLS 1.0"
		case tls.VersionTLS11:
			versionName = "TLS 1.1"
		case tls.VersionSSL30:
			versionName = "SSL 3.0"
		}
		findings = append(findings, models.Finding{
			Scanner:        s.Name(),
			Severity:       "HIGH",
			URL:            target.URL,
			Finding:        "Outdated TLS version in use",
			Evidence:       fmt.Sprintf("Server negotiated %s, which is considered insecure", versionName),
			Recommendation: "Configure the server to support TLS 1.2 or higher and disable older versions.",
		})
	}

	if len(state.PeerCertificates) > 0 {
		cert := state.PeerCertificates[0]
		now := time.Now()

		if now.After(cert.NotAfter) {
			findings = append(findings, models.Finding{
				Scanner:        s.Name(),
				Severity:       "CRITICAL",
				URL:            target.URL,
				Finding:        "SSL/TLS certificate has expired",
				Evidence:       fmt.Sprintf("Certificate expired on %s", cert.NotAfter.Format(time.RFC3339)),
				Recommendation: "Renew the SSL/TLS certificate immediately.",
			})
		}

		if now.Before(cert.NotAfter) && cert.NotAfter.Sub(now) < 30*24*time.Hour {
			findings = append(findings, models.Finding{
				Scanner:        s.Name(),
				Severity:       "MEDIUM",
				URL:            target.URL,
				Finding:        "SSL/TLS certificate expiring soon",
				Evidence:       fmt.Sprintf("Certificate expires on %s (less than 30 days)", cert.NotAfter.Format(time.RFC3339)),
				Recommendation: "Plan to renew the certificate before it expires.",
			})
		}

		if now.Before(cert.NotBefore) {
			findings = append(findings, models.Finding{
				Scanner:        s.Name(),
				Severity:       "HIGH",
				URL:            target.URL,
				Finding:        "SSL/TLS certificate is not yet valid",
				Evidence:       fmt.Sprintf("Certificate valid from %s", cert.NotBefore.Format(time.RFC3339)),
				Recommendation: "Ensure the certificate's validity period is correct.",
			})
		}

		if err := cert.VerifyHostname(host); err != nil {
			findings = append(findings, models.Finding{
				Scanner:        s.Name(),
				Severity:       "HIGH",
				URL:            target.URL,
				Finding:        "Certificate hostname mismatch",
				Evidence:       fmt.Sprintf("Certificate does not match hostname '%s': %v", host, err),
				Recommendation: "Use a certificate that matches the server's hostname.",
			})
		}

		if cert.Issuer.String() == cert.Subject.String() {
			findings = append(findings, models.Finding{
				Scanner:        s.Name(),
				Severity:       "MEDIUM",
				URL:            target.URL,
				Finding:        "Self-signed certificate detected",
				Evidence:       fmt.Sprintf("Issuer and Subject are identical: %s", cert.Issuer.String()),
				Recommendation: "Use a certificate signed by a trusted Certificate Authority (CA).",
			})
		}
	}

	return findings, nil
}
