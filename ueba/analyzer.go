package ueba

import (
	"fmt"
	"math"
	"sort"
	"time"
)

// UpdateBaseline updates a baseline with a new observation using a rolling
// window approach. It adds new hours, days, IPs, geolocations, and resources,
// then recalculates event statistics with Welford's online algorithm.
func UpdateBaseline(baseline *Baseline, obs Observation) {
	baseline.DataPoints++
	baseline.UpdatedAt = obs.Timestamp

	// add hour if not present
	hour := obs.Timestamp.Hour()
	if !containsInt(baseline.LoginHours, hour) {
		baseline.LoginHours = append(baseline.LoginHours, hour)
		sort.Ints(baseline.LoginHours)
	}

	// add day if not present
	day := int(obs.Timestamp.Weekday())
	if !containsInt(baseline.LoginDays, day) {
		baseline.LoginDays = append(baseline.LoginDays, day)
		sort.Ints(baseline.LoginDays)
	}

	// add source IP (keep top 20)
	if obs.SourceIP != "" && !containsStr(baseline.SourceIPs, obs.SourceIP) {
		baseline.SourceIPs = append(baseline.SourceIPs, obs.SourceIP)
		if len(baseline.SourceIPs) > 20 {
			baseline.SourceIPs = baseline.SourceIPs[len(baseline.SourceIPs)-20:]
		}
	}

	// add geolocation
	if obs.GeoLocation != "" && !containsStr(baseline.GeoLocations, obs.GeoLocation) {
		baseline.GeoLocations = append(baseline.GeoLocations, obs.GeoLocation)
	}

	// add resource (keep top 50)
	if obs.Resource != "" && !containsStr(baseline.Resources, obs.Resource) {
		baseline.Resources = append(baseline.Resources, obs.Resource)
		if len(baseline.Resources) > 50 {
			baseline.Resources = baseline.Resources[len(baseline.Resources)-50:]
		}
	}

	// Welford's online algorithm for running mean and stddev
	value := float64(obs.EventCount)
	delta := value - baseline.AvgEventsPerDay
	baseline.AvgEventsPerDay += delta / float64(baseline.DataPoints)
	delta2 := value - baseline.AvgEventsPerDay
	baseline.welfordM2 += delta * delta2

	if baseline.DataPoints > 1 {
		baseline.StdDevEvents = math.Sqrt(baseline.welfordM2 / float64(baseline.DataPoints-1))
	}
}

// DetectAnomalies checks an observation against a baseline and returns any
// detected anomalies.
func DetectAnomalies(baseline Baseline, obs Observation) []Anomaly {
	var anomalies []Anomaly
	now := time.Now()

	// unusual hour: requires at least 7 data points
	if baseline.DataPoints > 7 {
		hour := obs.Timestamp.Hour()
		if !containsInt(baseline.LoginHours, hour) {
			anomalies = append(anomalies, Anomaly{
				TenantID:    baseline.TenantID,
				EntityType:  baseline.EntityType,
				EntityID:    baseline.EntityID,
				AnomalyType: "unusual_hour",
				Score:       40,
				Severity:    severityFromScore(40),
				Description: fmt.Sprintf("login at hour %d outside normal hours", hour),
				Evidence:    fmt.Sprintf(`{"hour":%d,"normal_hours":%v}`, hour, baseline.LoginHours),
				DetectedAt:  now,
			})
		}
	}

	// unusual location: requires at least 7 data points
	if baseline.DataPoints > 7 && obs.GeoLocation != "" {
		if !containsStr(baseline.GeoLocations, obs.GeoLocation) {
			anomalies = append(anomalies, Anomaly{
				TenantID:    baseline.TenantID,
				EntityType:  baseline.EntityType,
				EntityID:    baseline.EntityID,
				AnomalyType: "unusual_location",
				Score:       70,
				Severity:    severityFromScore(70),
				Description: fmt.Sprintf("login from unusual location %s", obs.GeoLocation),
				Evidence:    fmt.Sprintf(`{"location":"%s","normal_locations":%v}`, obs.GeoLocation, baseline.GeoLocations),
				DetectedAt:  now,
			})
		}
	}

	// unusual volume: z-score > 3
	if baseline.DataPoints > 7 && baseline.StdDevEvents > 0 {
		z := ZScore(float64(obs.EventCount), baseline.AvgEventsPerDay, baseline.StdDevEvents)
		if z > 3 {
			anomalies = append(anomalies, Anomaly{
				TenantID:    baseline.TenantID,
				EntityType:  baseline.EntityType,
				EntityID:    baseline.EntityID,
				AnomalyType: "unusual_volume",
				Score:       50,
				Severity:    severityFromScore(50),
				Description: fmt.Sprintf("event count %d is %.1f standard deviations above mean", obs.EventCount, z),
				Evidence:    fmt.Sprintf(`{"count":%d,"mean":%.1f,"stddev":%.1f,"zscore":%.1f}`, obs.EventCount, baseline.AvgEventsPerDay, baseline.StdDevEvents, z),
				DetectedAt:  now,
			})
		}
	}

	// unusual resource: requires at least 14 data points
	if baseline.DataPoints > 14 && obs.Resource != "" {
		if !containsStr(baseline.Resources, obs.Resource) {
			anomalies = append(anomalies, Anomaly{
				TenantID:    baseline.TenantID,
				EntityType:  baseline.EntityType,
				EntityID:    baseline.EntityID,
				AnomalyType: "unusual_resource",
				Score:       30,
				Severity:    severityFromScore(30),
				Description: fmt.Sprintf("accessed unusual resource %s", obs.Resource),
				Evidence:    fmt.Sprintf(`{"resource":"%s"}`, obs.Resource),
				DetectedAt:  now,
			})
		}
	}

	return anomalies
}

// CalculateEntityRisk aggregates anomalies into a single risk assessment.
func CalculateEntityRisk(anomalies []Anomaly) EntityRisk {
	if len(anomalies) == 0 {
		return EntityRisk{RiskLevel: "low"}
	}

	var risk EntityRisk
	risk.EntityType = anomalies[0].EntityType
	risk.EntityID = anomalies[0].EntityID
	risk.AnomalyCount = len(anomalies)

	var totalScore float64
	seen := make(map[string]bool)
	for _, a := range anomalies {
		totalScore += a.Score
		if !seen[a.AnomalyType] {
			risk.TopAnomalies = append(risk.TopAnomalies, a.AnomalyType)
			seen[a.AnomalyType] = true
		}
		if a.DetectedAt.After(risk.LastAnomaly) {
			risk.LastAnomaly = a.DetectedAt
		}
	}

	risk.RiskScore = math.Min(totalScore, 100)
	risk.RiskLevel = riskLevelFromScore(risk.RiskScore)
	return risk
}

// ZScore returns the z-score of a value given mean and standard deviation.
// Returns 0 if stddev is 0.
func ZScore(value, mean, stddev float64) float64 {
	if stddev == 0 {
		return 0
	}
	return (value - mean) / stddev
}

// CompareToPeers returns the percentile rank (0-100) of an entity's risk
// relative to peers.
func CompareToPeers(entityRisk EntityRisk, peerRisks []EntityRisk) float64 {
	if len(peerRisks) == 0 {
		return 0
	}

	below := 0
	for _, pr := range peerRisks {
		if pr.RiskScore < entityRisk.RiskScore {
			below++
		}
	}
	return (float64(below) / float64(len(peerRisks))) * 100
}

func severityFromScore(score float64) string {
	switch {
	case score >= 70:
		return "high"
	case score >= 40:
		return "medium"
	default:
		return "low"
	}
}

func riskLevelFromScore(score float64) string {
	switch {
	case score >= 80:
		return "critical"
	case score >= 60:
		return "high"
	case score >= 40:
		return "medium"
	default:
		return "low"
	}
}

func containsInt(s []int, v int) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}

func containsStr(s []string, v string) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}
