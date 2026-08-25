package risk

import (
	"github.com/marcus/gosentinel/internal/models"
)

var severityPenalties = map[string]int{
	"CRITICAL": 25,
	"HIGH":     15,
	"MEDIUM":   8,
	"LOW":      3,
	"INFO":     0,
}

func CalculateScore(findings []models.Finding) models.SecurityScore {
	totalPenalty := 0
	for _, f := range findings {
		if penalty, ok := severityPenalties[f.Severity]; ok {
			totalPenalty += penalty
		}
	}

	score := 100 - totalPenalty
	if score < 0 {
		score = 0
	}

	return models.SecurityScore{
		Value: score,
		Grade: gradeFromScore(score),
		Label: labelFromScore(score),
	}
}

func BuildSummary(findings []models.Finding) models.SeveritySummary {
	summary := models.SeveritySummary{Total: len(findings)}
	for _, f := range findings {
		switch f.Severity {
		case "CRITICAL":
			summary.Critical++
		case "HIGH":
			summary.High++
		case "MEDIUM":
			summary.Medium++
		case "LOW":
			summary.Low++
		case "INFO":
			summary.Info++
		}
	}
	return summary
}

func BuildReport(targetURL string, totalEndpoints int, scanMode string, findings []models.Finding) models.ScanReport {
	return models.ScanReport{
		TargetURL:      targetURL,
		TotalEndpoints: totalEndpoints,
		ScanMode:       scanMode,
		Findings:       findings,
		Score:          CalculateScore(findings),
		Summary:        BuildSummary(findings),
	}
}

func gradeFromScore(score int) string {
	switch {
	case score >= 90:
		return "A"
	case score >= 75:
		return "B"
	case score >= 60:
		return "C"
	case score >= 40:
		return "D"
	default:
		return "F"
	}
}

func labelFromScore(score int) string {
	switch {
	case score >= 90:
		return "Excellent"
	case score >= 75:
		return "Good"
	case score >= 60:
		return "Fair"
	case score >= 40:
		return "Poor"
	default:
		return "Critical"
	}
}
