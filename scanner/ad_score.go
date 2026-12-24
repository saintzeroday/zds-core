package scanner

func computeOverallScore(results []ADCheckResult) int {
	if len(results) == 0 {
		return -1
	}
	score := 100
	for _, r := range results {
		if r.Status != "pass" && r.Status != "fail" {
			return -1
		}
		if r.Status == "fail" {
			switch r.Severity {
			case "critical":
				score -= 15
			case "high":
				score -= 10
			case "medium":
				score -= 5
			case "low":
				score -= 2
			}
		}
	}
	if score < 0 {
		score = 0
	}
	return score
}

func buildCategoryScores(cats map[string]*categoryScore) map[string]int {
	result := make(map[string]int)
	for cat, cs := range cats {
		if cs.total == 0 || cs.incomplete {
			result[cat] = -1
			continue
		}
		result[cat] = (cs.passed * 100) / cs.total
	}
	return result
}

func countPassed(results []ADCheckResult) int {
	n := 0
	for _, r := range results {
		if r.Status == "pass" {
			n++
		}
	}
	return n
}

func countFailed(results []ADCheckResult) int {
	n := 0
	for _, r := range results {
		if r.Status == "fail" {
			n++
		}
	}
	return n
}
