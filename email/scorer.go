package email

// ScoreDomain computes an overall 0-100 email security score for a domain.
// Weights: SPF 30%, DMARC 40%, DKIM 30%.
func ScoreDomain(posture DomainPosture) int {
	_, spfScore, _ := AnalyzeSPF(posture.SPFRecord)
	_, dmarcScore, _ := AnalyzeDMARC(posture.DMARCRecord)
	_, dkimScore, _ := AnalyzeDKIM(posture.DKIMRecord)

	score := (spfScore*30 + dmarcScore*40 + dkimScore*30) / 100

	if score < 0 {
		return 0
	}
	if score > 100 {
		return 100
	}
	return score
}
