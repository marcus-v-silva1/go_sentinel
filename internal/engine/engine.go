package engine

import (
	"context"
	"fmt"
	"sync"

	"github.com/marcus/gosentinel/internal/models"
	"github.com/marcus/gosentinel/internal/scanners"
)

type Engine struct {
	scanners    []scanners.Scanner
	concurrency int
}

func NewEngine(workers int) *Engine {
	return &Engine{
		scanners:    make([]scanners.Scanner, 0),
		concurrency: workers,
	}
}

func (e *Engine) RegisterScanner(s scanners.Scanner) {
	e.scanners = append(e.scanners, s)
}
func (e *Engine) Run(ctx context.Context, targets []models.Target) []models.Finding {
	fmt.Printf("[*] Engine Starting... Scanners loaded: %d | Targets: %d\n", len(e.scanners), len(targets))

	var allFindings []models.Finding
	var mu sync.Mutex
	var wg sync.WaitGroup

	targetChan := make(chan models.Target, len(targets))
	for _, t := range targets {
		targetChan <- t
	}
	close(targetChan)

	for i := 0; i < e.concurrency; i++ {
		wg.Add(1)
		go func(workerID int) {
			defer wg.Done()
			for tgt := range targetChan {
				for _, scanner := range e.scanners {
					select {
					case <-ctx.Done():
						return
					default:
					}

					findings, err := scanner.Scan(ctx, tgt)
					if err != nil {
						fmt.Printf("[!] Scanner %s failed on %s: %v\n", scanner.Name(), tgt.URL, err)
						continue
					}

					if len(findings) > 0 {
						mu.Lock()
						allFindings = append(allFindings, findings...)
						mu.Unlock()
					}
				}
			}
		}(i)
	}

	wg.Wait()
	return allFindings
}
