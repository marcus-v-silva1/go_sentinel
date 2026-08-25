package httpclient

import (
	"context"
	"errors"
	"net"
	"net/http"
	"time"

	"golang.org/x/time/rate"
)

// Config holds the HTTP client configuration
type Config struct {
	Timeout             time.Duration
	RateLimit           rate.Limit
	Burst               int
	AllowLocalAddresses bool // For testing only: disables SSRF protection
}

// Client wraps the standard http.Client with rate limiting and SSRF protection
type Client struct {
	client  *http.Client
	limiter *rate.Limiter
}

// Ensure SSRF protection by blocking resolving to local/internal IP spaces.
func safeDialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}

	ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, err
	}

	for _, ip := range ips {
		if ip.IP.IsLoopback() || ip.IP.IsPrivate() || ip.IP.IsLinkLocalMulticast() || ip.IP.IsLinkLocalUnicast() {
			return nil, errors.New("SSRF Protection: resolving to local/private IP blocked")
		}
	}

	dialer := &net.Dialer{
		Timeout:   30 * time.Second,
		KeepAlive: 30 * time.Second,
	}
	return dialer.DialContext(ctx, network, net.JoinHostPort(ips[0].IP.String(), port))
}

func NewClient(cfg Config) *Client {
	transport := &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          100,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	}

	if !cfg.AllowLocalAddresses {
		transport.DialContext = safeDialContext
	}

	httpClient := &http.Client{
		Timeout:   cfg.Timeout,
		Transport: transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 10 {
				return errors.New("stopped after 10 redirects")
			}
			return nil
		},
	}

	return &Client{
		client:  httpClient,
		limiter: rate.NewLimiter(cfg.RateLimit, cfg.Burst),
	}
}

func (c *Client) Do(req *http.Request) (*http.Response, error) {
	err := c.limiter.Wait(req.Context())
	if err != nil {
		return nil, err
	}
	return c.client.Do(req)
}

func (c *Client) Get(ctx context.Context, url string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return nil, err
	}
	return c.Do(req)
}

func (c *Client) GetTimeout() time.Duration {
	return c.client.Timeout
}
