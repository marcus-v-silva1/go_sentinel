package report

import (
	"encoding/json"
	"fmt"
	"html/template"
	"os"
	"strings"
	"time"

	"github.com/marcus/gosentinel/internal/models"
)

func GenerateConsoleReport(report models.ScanReport) {
	fmt.Println()
	fmt.Println("==============================================================")
	fmt.Println("              GoSentinel Security Report                       ")
	fmt.Println("==============================================================")
	fmt.Printf("\n  Target:     %s\n", report.TargetURL)
	fmt.Printf("  Endpoints:  %d discovered\n", report.TotalEndpoints)
	fmt.Printf("  Scan Mode:  %s\n", strings.ToUpper(report.ScanMode))
	fmt.Printf("  Scan Date:  %s\n", time.Now().Format("2006-01-02 15:04:05"))

	fmt.Println()
	fmt.Println("  +-----------------------------+")
	fmt.Printf("  |  Security Score: %3d/100 [%s] |\n", report.Score.Value, report.Score.Grade)
	fmt.Printf("  |  Rating: %-18s |\n", report.Score.Label)
	fmt.Println("  +-----------------------------+")

	fmt.Println()
	fmt.Println("  Severity Breakdown:")
	fmt.Println("  -------------------")
	for _, s := range []struct {
		name  string
		count int
	}{
		{"CRITICAL", report.Summary.Critical},
		{"HIGH", report.Summary.High},
		{"MEDIUM", report.Summary.Medium},
		{"LOW", report.Summary.Low},
		{"INFO", report.Summary.Info},
	} {
		bar := strings.Repeat("#", s.count)
		if s.count > 0 {
			fmt.Printf("  %-12s %2d %s\n", s.name, s.count, bar)
		} else {
			fmt.Printf("  %-12s %2d\n", s.name, s.count)
		}
	}
	fmt.Printf("\n  Total Findings: %d\n", report.Summary.Total)

	if len(report.Findings) > 0 {
		fmt.Println()
		fmt.Println("  Detailed Findings:")
		fmt.Println("  ==================")
		for i, f := range report.Findings {
			fmt.Printf("\n  [%d] [%s] %s\n", i+1, f.Severity, f.Finding)
			fmt.Printf("      Scanner: %s\n", f.Scanner)
			fmt.Printf("      URL:     %s\n", f.URL)
			fmt.Printf("      Evidence: %s\n", f.Evidence)
			fmt.Printf("      Fix:     %s\n", f.Recommendation)
		}
	}
	fmt.Println()
}

func GenerateJSONReport(report models.ScanReport, outputFile string) error {
	data, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(outputFile, data, 0644)
}

const htmlTemplate = `<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>GoSentinel Security Report</title>
    <style>
        :root {
            --bg: #0d1117; --surface: #161b22; --border: #30363d;
            --text: #e6edf3; --text-muted: #8b949e;
            --critical: #f85149; --high: #f0883e; --medium: #d29922;
            --low: #58a6ff; --info: #8b949e; --success: #3fb950;
        }
        * { margin: 0; padding: 0; box-sizing: border-box; }
        body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Helvetica, Arial, sans-serif; background: var(--bg); color: var(--text); line-height: 1.6; padding: 2rem; }
        .container { max-width: 960px; margin: 0 auto; }
        h1 { font-size: 1.8rem; margin-bottom: 0.5rem; }
        .subtitle { color: var(--text-muted); margin-bottom: 2rem; }
        .mode-badge { display: inline-block; padding: 2px 10px; border-radius: 12px; font-size: 0.75rem; font-weight: 600; text-transform: uppercase; background: var(--high); color: #000; margin-left: 0.5rem; }
        .mode-badge.passive { background: var(--success); }
        .score-card { background: var(--surface); border: 1px solid var(--border); border-radius: 12px; padding: 2rem; text-align: center; margin-bottom: 2rem; }
        .score-value { font-size: 4rem; font-weight: 700; }
        .score-grade { display: inline-block; padding: 0.25rem 1rem; border-radius: 20px; font-weight: 600; font-size: 1.2rem; margin-left: 1rem; }
        .grade-A { background: var(--success); color: #000; } .grade-B { background: var(--low); color: #000; }
        .grade-C { background: var(--medium); color: #000; } .grade-D { background: var(--high); color: #000; }
        .grade-F { background: var(--critical); color: #fff; }
        .summary { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 1rem; margin-bottom: 2rem; }
        .summary-card { background: var(--surface); border: 1px solid var(--border); border-radius: 8px; padding: 1rem; text-align: center; }
        .summary-card .count { font-size: 2rem; font-weight: 700; }
        .summary-card.critical .count { color: var(--critical); } .summary-card.high .count { color: var(--high); }
        .summary-card.medium .count { color: var(--medium); } .summary-card.low .count { color: var(--low); }
        .summary-card.info .count { color: var(--info); }
        .findings { margin-top: 2rem; }
        .finding { background: var(--surface); border: 1px solid var(--border); border-radius: 8px; padding: 1.5rem; margin-bottom: 1rem; border-left: 4px solid; }
        .finding.sev-CRITICAL { border-left-color: var(--critical); } .finding.sev-HIGH { border-left-color: var(--high); }
        .finding.sev-MEDIUM { border-left-color: var(--medium); } .finding.sev-LOW { border-left-color: var(--low); }
        .finding.sev-INFO { border-left-color: var(--info); }
        .severity-badge { display: inline-block; padding: 2px 10px; border-radius: 12px; font-size: 0.75rem; font-weight: 600; text-transform: uppercase; }
        .severity-badge.CRITICAL { background: var(--critical); color: #fff; } .severity-badge.HIGH { background: var(--high); color: #000; }
        .severity-badge.MEDIUM { background: var(--medium); color: #000; } .severity-badge.LOW { background: var(--low); color: #000; }
        .severity-badge.INFO { background: var(--info); color: #000; }
        .finding h3 { margin: 0.5rem 0; } .finding .meta { color: var(--text-muted); font-size: 0.85rem; margin-bottom: 0.5rem; }
        .finding .evidence { background: var(--bg); border-radius: 4px; padding: 0.75rem; font-family: monospace; font-size: 0.85rem; margin: 0.5rem 0; overflow-x: auto; }
        .finding .recommendation { color: var(--success); font-size: 0.9rem; }
        footer { text-align: center; color: var(--text-muted); margin-top: 3rem; padding-top: 1rem; border-top: 1px solid var(--border); }
    </style>
</head>
<body>
    <div class="container">
        <h1>GoSentinel Security Report <span class="mode-badge {{if eq .ScanMode "passive"}}passive{{end}}">{{.ScanMode}}</span></h1>
        <p class="subtitle">Target: {{.TargetURL}} | Endpoints: {{.TotalEndpoints}} | Generated: {{.Timestamp}}</p>
        <div class="score-card">
            <span class="score-value">{{.Score.Value}}</span><span class="score-grade grade-{{.Score.Grade}}">{{.Score.Grade}}</span>
            <p style="color: var(--text-muted); margin-top: 0.5rem;">{{.Score.Label}}</p>
        </div>
        <div class="summary">
            <div class="summary-card critical"><div class="count">{{.Summary.Critical}}</div><div>Critical</div></div>
            <div class="summary-card high"><div class="count">{{.Summary.High}}</div><div>High</div></div>
            <div class="summary-card medium"><div class="count">{{.Summary.Medium}}</div><div>Medium</div></div>
            <div class="summary-card low"><div class="count">{{.Summary.Low}}</div><div>Low</div></div>
            <div class="summary-card info"><div class="count">{{.Summary.Info}}</div><div>Info</div></div>
        </div>
        <div class="findings">
            <h2>Findings ({{.Summary.Total}})</h2>
            {{range .Findings}}
            <div class="finding sev-{{.Severity}}">
                <span class="severity-badge {{.Severity}}">{{.Severity}}</span>
                <h3>{{.Finding}}</h3>
                <p class="meta">Scanner: {{.Scanner}} | URL: {{.URL}}</p>
                <div class="evidence">{{.Evidence}}</div>
                <p class="recommendation">{{.Recommendation}}</p>
            </div>
            {{end}}
        </div>
        <footer>Generated by GoSentinel - Automated Web Application Security Scanner</footer>
    </div>
</body>
</html>`

type htmlReportData struct {
	models.ScanReport
	Timestamp string
}

func GenerateHTMLReport(report models.ScanReport, outputFile string) error {
	tmpl, err := template.New("report").Parse(htmlTemplate)
	if err != nil {
		return fmt.Errorf("failed to parse HTML template: %w", err)
	}

	f, err := os.Create(outputFile)
	if err != nil {
		return fmt.Errorf("failed to create HTML file: %w", err)
	}
	defer f.Close()

	data := htmlReportData{
		ScanReport: report,
		Timestamp:  time.Now().Format("2006-01-02 15:04:05"),
	}

	return tmpl.Execute(f, data)
}
