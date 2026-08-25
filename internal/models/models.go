package models

type Target struct {
	URL    string
	Params map[string]string
}

type Finding struct {
	Scanner        string `json:"scanner"`
	Severity       string `json:"severity"`
	URL            string `json:"url"`
	Finding        string `json:"finding"`
	Evidence       string `json:"evidence"`
	Recommendation string `json:"recommendation"`
}

type ScanReport struct {
	TargetURL      string          `json:"target_url"`
	TotalEndpoints int             `json:"total_endpoints"`
	ScanMode       string          `json:"scan_mode"`
	Findings       []Finding       `json:"findings"`
	Score          SecurityScore   `json:"security_score"`
	Summary        SeveritySummary `json:"summary"`
}

type SecurityScore struct {
	Value int    `json:"value"`
	Grade string `json:"grade"`
	Label string `json:"label"`
}

type SeveritySummary struct {
	Critical int `json:"critical"`
	High     int `json:"high"`
	Medium   int `json:"medium"`
	Low      int `json:"low"`
	Info     int `json:"info"`
	Total    int `json:"total"`
}
