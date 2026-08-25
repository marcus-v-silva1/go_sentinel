package portscan

import (
	"context"
	"fmt"
	"net"
	"net/url"
	"sort"
	"strings"
	"sync"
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
	return "port-scanner"
}

func (s *Scanner) IsActive() bool {
	return true
}

var topPorts = []int{
	21, 22, 23, 25, 53, 80, 110, 111, 135, 139,
	143, 443, 445, 993, 995, 1723, 3306, 3389, 5432, 5900,
	8080, 8443, 8888, 27017, 6379, 11211, 9200, 9300, 2049,
	1433, 1521, 5000, 5001, 8000, 8081, 8082, 8443, 9090,
	6443, 2379, 2380, 10250, 4443, 6660, 6661, 6662, 6663,
	6664, 6665, 6666,
}

var serviceNames = map[int]string{
	21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP",
	53: "DNS", 80: "HTTP", 110: "POP3", 111: "RPCBind",
	135: "MSRPC", 139: "NetBIOS", 143: "IMAP", 443: "HTTPS",
	445: "SMB", 993: "IMAPS", 995: "POP3S", 1433: "MSSQL",
	1521: "Oracle", 1723: "PPTP", 2049: "NFS", 2379: "etcd",
	2380: "etcd", 3306: "MySQL", 3389: "RDP", 5000: "Docker Registry",
	5432: "PostgreSQL", 5900: "VNC", 6379: "Redis",
	6443: "Kubernetes API", 6660: "IRC", 6661: "IRC",
	6662: "IRC", 6663: "IRC", 6664: "IRC", 6665: "IRC", 6666: "IRC",
	8000: "HTTP-Alt", 8080: "HTTP-Proxy", 8081: "HTTP-Alt",
	8082: "HTTP-Alt", 8443: "HTTPS-Alt", 8888: "HTTP-Alt",
	9090: "HTTP-Alt", 9200: "Elasticsearch", 9300: "Elasticsearch",
	10250: "Kubelet", 11211: "Memcached", 27017: "MongoDB",
}

var riskyPorts = map[int]struct{}{
	21: {}, 23: {}, 135: {}, 139: {}, 445: {},
	3306: {}, 5432: {}, 1433: {}, 1521: {}, 27017: {},
	6379: {}, 11211: {},
	2379: {}, 2380: {}, 10250: {}, 6443: {},
	5900: {},
	9200: {}, 9300: {},
}

type PortResult struct {
	Port    int
	Open    bool
	Service string
}

func (s *Scanner) Scan(ctx context.Context, target models.Target) ([]models.Finding, error) {
	var findings []models.Finding

	parsedURL, err := url.Parse(target.URL)
	if err != nil {
		return findings, err
	}

	host := parsedURL.Hostname()
	if host == "" {
		return findings, nil
	}

	fmt.Printf("[*] Port Scanner: scanning %s (%d ports)...\n", host, len(topPorts))

	openPorts := s.scanPorts(ctx, host)

	if len(openPorts) == 0 {
		return findings, nil
	}

	sort.Slice(openPorts, func(i, j int) bool {
		return openPorts[i].Port < openPorts[j].Port
	})

	var portList []string
	for _, p := range openPorts {
		portList = append(portList, fmt.Sprintf("%d/%s", p.Port, p.Service))
	}

	findings = append(findings, models.Finding{
		Scanner:        s.Name(),
		Severity:       "INFO",
		URL:            target.URL,
		Finding:        fmt.Sprintf("Port Scan: %d open ports detected", len(openPorts)),
		Evidence:       "Open ports: " + strings.Join(portList, ", "),
		Recommendation: "Review all open ports and close any that are not required for the application to function.",
	})

	for _, p := range openPorts {
		if _, risky := riskyPorts[p.Port]; risky {
			severity := "HIGH"
			recommendation := fmt.Sprintf("Port %d (%s) should not be exposed to the internet. Use firewalls or security groups to restrict access.", p.Port, p.Service)
			switch p.Port {
			case 3306, 5432, 1433, 1521, 27017, 6379, 11211, 9200:
				severity = "CRITICAL"
				recommendation = fmt.Sprintf("Database/cache port %d (%s) is exposed to the internet. This is a critical security risk. Restrict access immediately using firewall rules.", p.Port, p.Service)
			}

			findings = append(findings, models.Finding{
				Scanner:        s.Name(),
				Severity:       severity,
				URL:            target.URL,
				Finding:        fmt.Sprintf("Risky port exposed: %d (%s)", p.Port, p.Service),
				Evidence:       fmt.Sprintf("TCP port %d is open and responding on host %s", p.Port, host),
				Recommendation: recommendation,
			})
		}
	}

	return findings, nil
}

func (s *Scanner) scanPorts(ctx context.Context, host string) []PortResult {
	var results []PortResult
	var mu sync.Mutex
	var wg sync.WaitGroup

	sem := make(chan struct{}, 50)

	for _, port := range topPorts {
		select {
		case <-ctx.Done():
			return results
		default:
		}

		wg.Add(1)
		sem <- struct{}{}

		go func(p int) {
			defer wg.Done()
			defer func() { <-sem }()

			addr := fmt.Sprintf("%s:%d", host, p)
			conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
			if err != nil {
				return
			}
			conn.Close()

			service := "unknown"
			if name, ok := serviceNames[p]; ok {
				service = name
			}

			mu.Lock()
			results = append(results, PortResult{
				Port:    p,
				Open:    true,
				Service: service,
			})
			mu.Unlock()
		}(port)
	}

	wg.Wait()
	return results
}
