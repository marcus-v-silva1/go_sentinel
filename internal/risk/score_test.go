package risk

import (
	"testing"

	"github.com/marcus/gosentinel/internal/models"
)

func TestCalculateScore_NoFindings(t *testing.T) {
	score := CalculateScore(nil)
	if score.Value != 100 {
		t.Errorf("expected score 100 for no findings, got %d", score.Value)
	}
	if score.Grade != "A" {
		t.Errorf("expected grade A, got %s", score.Grade)
	}
	if score.Label != "Excellent" {
		t.Errorf("expected label Excellent, got %s", score.Label)
	}
}

func TestCalculateScore_CriticalFinding(t *testing.T) {
	findings := []models.Finding{
		{Severity: "CRITICAL"},
	}
	score := CalculateScore(findings)
	if score.Value != 75 {
		t.Errorf("expected score 75 for 1 critical finding (-25), got %d", score.Value)
	}
	if score.Grade != "B" {
		t.Errorf("expected grade B, got %s", score.Grade)
	}
}

func TestCalculateScore_MixedFindings(t *testing.T) {
	findings := []models.Finding{
		{Severity: "HIGH"},   // -15
		{Severity: "MEDIUM"}, // -8
		{Severity: "LOW"},    // -3
	}
	score := CalculateScore(findings)
	expected := 100 - 15 - 8 - 3 // = 74
	if score.Value != expected {
		t.Errorf("expected score %d, got %d", expected, score.Value)
	}
	if score.Grade != "C" {
		t.Errorf("expected grade C for score %d, got %s", expected, score.Grade)
	}
}

func TestCalculateScore_FloorAtZero(t *testing.T) {
	findings := []models.Finding{
		{Severity: "CRITICAL"},
		{Severity: "CRITICAL"},
		{Severity: "CRITICAL"},
		{Severity: "CRITICAL"},
		{Severity: "CRITICAL"},
	}
	score := CalculateScore(findings)
	if score.Value != 0 {
		t.Errorf("expected score to floor at 0, got %d", score.Value)
	}
	if score.Grade != "F" {
		t.Errorf("expected grade F, got %s", score.Grade)
	}
}

func TestBuildSummary(t *testing.T) {
	findings := []models.Finding{
		{Severity: "CRITICAL"},
		{Severity: "HIGH"},
		{Severity: "HIGH"},
		{Severity: "MEDIUM"},
		{Severity: "LOW"},
		{Severity: "LOW"},
		{Severity: "LOW"},
		{Severity: "INFO"},
	}

	summary := BuildSummary(findings)
	if summary.Critical != 1 { t.Errorf("expected 1 critical, got %d", summary.Critical) }
	if summary.High != 2 { t.Errorf("expected 2 high, got %d", summary.High) }
	if summary.Medium != 1 { t.Errorf("expected 1 medium, got %d", summary.Medium) }
	if summary.Low != 3 { t.Errorf("expected 3 low, got %d", summary.Low) }
	if summary.Info != 1 { t.Errorf("expected 1 info, got %d", summary.Info) }
	if summary.Total != 8 { t.Errorf("expected 8 total, got %d", summary.Total) }
}

func TestBuildReport(t *testing.T) {
	findings := []models.Finding{
		{Severity: "MEDIUM", URL: "https://example.com"},
	}

	report := BuildReport("https://example.com", 5, "passive", findings)
	if report.TargetURL != "https://example.com" {
		t.Errorf("unexpected target URL: %s", report.TargetURL)
	}
	if report.TotalEndpoints != 5 {
		t.Errorf("unexpected endpoint count: %d", report.TotalEndpoints)
	}
	if report.Score.Value != 92 {
		t.Errorf("expected score 92, got %d", report.Score.Value)
	}
	if report.ScanMode != "passive" {
		t.Errorf("expected scan mode passive, got %s", report.ScanMode)
	}
}
