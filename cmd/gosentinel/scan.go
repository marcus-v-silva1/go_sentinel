package gosentinel

import (
	"context"
	"fmt"
	"os"
	"time"

	"github.com/marcus/gosentinel/internal/crawler"
	"github.com/marcus/gosentinel/internal/engine"
	"github.com/marcus/gosentinel/internal/report"
	"github.com/marcus/gosentinel/internal/risk"
	"github.com/marcus/gosentinel/internal/scanners/cookies"
	"github.com/marcus/gosentinel/internal/scanners/cors"
	"github.com/marcus/gosentinel/internal/scanners/headers"
	"github.com/marcus/gosentinel/internal/scanners/openredirect"
	"github.com/marcus/gosentinel/internal/scanners/portscan"
	"github.com/marcus/gosentinel/internal/scanners/secrets"
	"github.com/marcus/gosentinel/internal/scanners/sqli"
	tlsscanner "github.com/marcus/gosentinel/internal/scanners/tls"
	"github.com/marcus/gosentinel/internal/scanners/xss"
	"github.com/marcus/gosentinel/pkg/httpclient"
	"github.com/spf13/cobra"
	"golang.org/x/time/rate"
)

var targetURL string
var rateLimit int
var workers int
var outputJSON string
var outputHTML string
var activeMode bool

var scanCmd = &cobra.Command{
	Use:   "scan",
	Short: "Start scanning a target URL",
	Run: func(cmd *cobra.Command, args []string) {
		if targetURL == "" {
			fmt.Println("Error: --target flag is required")
			os.Exit(1)
		}

		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
		defer cancel()

		scanMode := "passive"
		if activeMode {
			scanMode = "full"
			fmt.Println()
			fmt.Println("  ============================================================")
			fmt.Println("  WARNING: Active scanning mode enabled!")
			fmt.Println("  Active scanners send modified requests (payloads) to the target.")
			fmt.Println("  Only use against applications you are authorized to test.")
			fmt.Println("  ============================================================")
			fmt.Println()
		}

		clientConfig := httpclient.Config{
			Timeout:   10 * time.Second,
			RateLimit: rate.Limit(rateLimit),
			Burst:     rateLimit,
		}
		secureClient := httpclient.NewClient(clientConfig)

		fmt.Printf("[*] Starting Crawler on %s ...\n", targetURL)
		c, err := crawler.NewCrawler(targetURL, nil)
		if err != nil {
			fmt.Printf("Error initializing crawler: %v\n", err)
			os.Exit(1)
		}

		endpoints, err := c.Start(ctx, targetURL)
		if err != nil {
			fmt.Printf("Crawler failed: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("[+] Crawler discovered %d in-scope endpoints.\n", len(endpoints))

		scanEngine := engine.NewEngine(workers)

		scanEngine.RegisterScanner(headers.NewScanner(secureClient))
		scanEngine.RegisterScanner(cookies.NewScanner(secureClient))
		scanEngine.RegisterScanner(secrets.NewScanner(secureClient))
		scanEngine.RegisterScanner(tlsscanner.NewScanner(secureClient))

		if activeMode {
			fmt.Println("[*] Registering active scanners...")
			scanEngine.RegisterScanner(sqli.NewScanner(secureClient))
			scanEngine.RegisterScanner(xss.NewScanner(secureClient))
			scanEngine.RegisterScanner(openredirect.NewScanner(secureClient))
			scanEngine.RegisterScanner(cors.NewScanner(secureClient))
			scanEngine.RegisterScanner(portscan.NewScanner(secureClient))
		}

		findings := scanEngine.Run(ctx, endpoints)

		scanReport := risk.BuildReport(targetURL, len(endpoints), scanMode, findings)
		report.GenerateConsoleReport(scanReport)

		if outputJSON != "" {
			err := report.GenerateJSONReport(scanReport, outputJSON)
			if err != nil {
				fmt.Printf("Failed to write JSON report: %v\n", err)
			} else {
				fmt.Printf("JSON report saved to %s\n", outputJSON)
			}
		}

		if outputHTML != "" {
			err := report.GenerateHTMLReport(scanReport, outputHTML)
			if err != nil {
				fmt.Printf("Failed to write HTML report: %v\n", err)
			} else {
				fmt.Printf("HTML report saved to %s\n", outputHTML)
			}
		}
	},
}

func init() {
	scanCmd.Flags().StringVarP(&targetURL, "target", "t", "", "Target URL to scan (e.g., https://example.com)")
	scanCmd.Flags().IntVarP(&rateLimit, "rate", "r", 10, "Rate limit (requests per second)")
	scanCmd.Flags().IntVarP(&workers, "workers", "w", 5, "Number of concurrent workers for scanning")
	scanCmd.Flags().StringVarP(&outputJSON, "json", "j", "", "Output results to a JSON file")
	scanCmd.Flags().StringVarP(&outputHTML, "html", "o", "", "Output results to an HTML report file")
	scanCmd.Flags().BoolVarP(&activeMode, "active", "a", false, "Enable active scanning (sends modified requests to target)")
	rootCmd.AddCommand(scanCmd)
}
