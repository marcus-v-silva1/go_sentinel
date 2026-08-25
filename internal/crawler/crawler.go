package crawler

import (
	"context"
	"fmt"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/gocolly/colly/v2"
	"github.com/marcus/gosentinel/internal/models"
)

// Crawler wraps Colly for web spidering
type Crawler struct {
	Collector  *colly.Collector
	mu         sync.Mutex
	Visited    map[string]bool
	URLs       []string
	Targets    []models.Target // Targets with extracted params
	TargetHost string
}

// NewCrawler sets up a new web crawler targeting a specific base URL
func NewCrawler(baseURL string, clientClient *colly.Collector) (*Crawler, error) {
	parsedURL, err := url.Parse(baseURL)
	if err != nil {
		return nil, fmt.Errorf("invalid base URL: %v", err)
	}

	c := colly.NewCollector(
		colly.AllowedDomains(parsedURL.Host), // Strict in-scope checking
		colly.MaxDepth(3),                    // Limit crawl depth
		colly.Async(true),
	)

	// Custom Rate Limiting
	c.Limit(&colly.LimitRule{
		DomainGlob:  "*",
		Parallelism: 5,
		Delay:       500 * time.Millisecond,
	})

	crawler := &Crawler{
		Collector:  c,
		Visited:    make(map[string]bool),
		URLs:       make([]string, 0),
		Targets:    make([]models.Target, 0),
		TargetHost: parsedURL.Host,
	}

	// OnHTML captures links to map the surface
	c.OnHTML("a[href]", func(e *colly.HTMLElement) {
		link := e.Attr("href")
		absoluteURL := e.Request.AbsoluteURL(link)

		if absoluteURL == "" {
			return
		}

		// In-scope validation
		parsedLink, err := url.Parse(absoluteURL)
		if err == nil && strings.HasSuffix(parsedLink.Host, crawler.TargetHost) {
			crawler.mu.Lock()
			if !crawler.Visited[absoluteURL] {
				crawler.Visited[absoluteURL] = true
				crawler.URLs = append(crawler.URLs, absoluteURL)

				// Extract query parameters for active scanning
				params := extractParams(parsedLink)
				crawler.Targets = append(crawler.Targets, models.Target{
					URL:    absoluteURL,
					Params: params,
				})

				e.Request.Visit(absoluteURL)
			}
			crawler.mu.Unlock()
		}
	})

	// OnHTML captures form actions and inputs for active scanning
	c.OnHTML("form[action]", func(e *colly.HTMLElement) {
		action := e.Attr("action")
		absoluteURL := e.Request.AbsoluteURL(action)

		if absoluteURL == "" {
			absoluteURL = e.Request.URL.String()
		}

		parsedLink, err := url.Parse(absoluteURL)
		if err != nil || !strings.HasSuffix(parsedLink.Host, crawler.TargetHost) {
			return
		}

		// Extract form input names as potential parameters
		params := make(map[string]string)
		e.ForEach("input[name]", func(_ int, el *colly.HTMLElement) {
			name := el.Attr("name")
			value := el.Attr("value")
			if name != "" {
				params[name] = value
			}
		})
		e.ForEach("textarea[name]", func(_ int, el *colly.HTMLElement) {
			name := el.Attr("name")
			if name != "" {
				params[name] = ""
			}
		})
		e.ForEach("select[name]", func(_ int, el *colly.HTMLElement) {
			name := el.Attr("name")
			if name != "" {
				params[name] = ""
			}
		})

		if len(params) > 0 {
			crawler.mu.Lock()
			formKey := absoluteURL + "?form"
			if !crawler.Visited[formKey] {
				crawler.Visited[formKey] = true
				crawler.Targets = append(crawler.Targets, models.Target{
					URL:    absoluteURL,
					Params: params,
				})
			}
			crawler.mu.Unlock()
		}
	})

	c.OnError(func(r *colly.Response, err error) {
		fmt.Printf("Crawler Error - Request URL: %v failed with response: %v\nError: %v\n", r.Request.URL, r, err)
	})

	return crawler, nil
}

// extractParams pulls query parameters from a parsed URL
func extractParams(u *url.URL) map[string]string {
	params := make(map[string]string)
	for key, values := range u.Query() {
		if len(values) > 0 {
			params[key] = values[0]
		}
	}
	return params
}

// Start initiates the spidering process and returns the discovered endpoints
func (c *Crawler) Start(ctx context.Context, startURL string) ([]models.Target, error) {
	err := c.Collector.Visit(startURL)
	if err != nil {
		return nil, err
	}

	c.Collector.Wait()

	// Use Targets (with params) if available
	if len(c.Targets) > 0 {
		return c.Targets, nil
	}

	// Fallback: return at least the start URL
	return []models.Target{{URL: startURL, Params: make(map[string]string)}}, nil
}
