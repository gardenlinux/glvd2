package affectedness_test

import (
	"testing"

	"github.com/gardenlinux/glvd2/internal/assessment"
	"github.com/gardenlinux/glvd2/internal/model/cve_v5"
)

func TestUpstreamIntervalBounds(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		lower    string
		upper    string
		upperInc bool
		version  string
		reason   assessment.ReleaseStatusReason
	}{
		{
			name: "invalid lower", lower: "unspecified", upper: "2.0", version: "1.4.2",
			reason: assessment.ReleaseReasonUnknownEscalated,
		},
		{
			name: "invalid exclusive upper", lower: "0", upper: "unspecified", version: "1.4.2",
			reason: assessment.ReleaseReasonUnknownEscalated,
		},
		{
			name: "invalid inclusive upper", lower: "0", upper: "unspecified", upperInc: true, version: "1.4.2",
			reason: assessment.ReleaseReasonUnknownEscalated,
		},
		{
			name: "invalid open lower", lower: "unspecified", version: "1.4.2",
			reason: assessment.ReleaseReasonUnknownEscalated,
		},
		{
			name: "reversed exclusive bounds", lower: "3.0", upper: "2.0", version: "1.4.2",
			reason: assessment.ReleaseReasonUnknownEscalated,
		},
		{
			name: "reversed inclusive bounds", lower: "3.0", upper: "2.0", upperInc: true, version: "1.4.2",
			reason: assessment.ReleaseReasonUnknownEscalated,
		},
		{
			name: "empty half open interval", lower: "2.0", upper: "2.0", version: "1.4.2",
			reason: assessment.ReleaseReasonUnknownEscalated,
		},
		{
			name: "equivalent empty endpoints", lower: "2.0", upper: "2.0.0", version: "1.4.2",
			reason: assessment.ReleaseReasonUnknownEscalated,
		},
		{
			name: "inclusive exact point", lower: "2.0", upper: "2.0", upperInc: true, version: "2.0",
			reason: assessment.ReleaseReasonVersionVulnerable,
		},
		{
			name: "equivalent inclusive point", lower: "2.0", upper: "2.0.0", upperInc: true, version: "2.0",
			reason: assessment.ReleaseReasonVersionVulnerable,
		},
		{
			name: "outside exact point", lower: "2.0", upper: "2.0", upperInc: true, version: "2.0.1",
			reason: assessment.ReleaseReasonVersionFixed,
		},
		{
			name: "valid range", lower: "1.0", upper: "2.0", version: "1.4.2",
			reason: assessment.ReleaseReasonVersionVulnerable,
		},
		{
			name: "valid open range", lower: "1.0", version: "1.4.2",
			reason: assessment.ReleaseReasonAffectedEscalated,
		},
	}

	for _, tt := range tests {
		ver := cve_v5.Version{Version: tt.lower, Status: cve_v5.StatusAffected}
		match := cve_v5.CPEMatch{Vulnerable: true, VersionStartIncluding: tt.lower}
		if tt.upperInc {
			ver.LessThanOrEqual = tt.upper
			match.VersionEndIncluding = tt.upper
		} else {
			ver.LessThan = tt.upper
			match.VersionEndExcluding = tt.upper
			if tt.upper == "" {
				ver.LessThan = "*"
			}
		}

		applicability := &cve_v5.CVEV5{}
		applicability.Containers.CNAContainer.CPEApplicability = []cve_v5.CPEApplicabilityStatement{
			{Nodes: []cve_v5.LogicalNode{{Operator: cve_v5.OperatorOr, CPEMatch: []cve_v5.CPEMatch{match}}}},
		}

		for source, cve := range map[string]*cve_v5.CVEV5{
			"affected versions": affectedCVE(cve_v5.StatusUnaffected, ver),
			"applicability":     applicability,
		} {
			t.Run(source+"/"+tt.name, func(t *testing.T) {
				t.Parallel()

				assessUpstreamVersion(t, cve, tt.version, tt.reason)
			})
		}
	}
}

func TestUpstreamInvalidExactVersion(t *testing.T) {
	t.Parallel()

	cve := affectedCVE(cve_v5.StatusUnaffected,
		cve_v5.Version{Version: "unspecified", Status: cve_v5.StatusAffected})

	assessUpstreamVersion(t, cve, "1.4.2", assessment.ReleaseReasonUnknownEscalated)
}

func TestUpstreamEmptyExclusiveStart(t *testing.T) {
	t.Parallel()

	for _, endInclusive := range []bool{false, true} {
		name := "exclusive upper"
		if endInclusive {
			name = "inclusive upper"
		}

		t.Run(name, func(t *testing.T) {
			t.Parallel()

			cve := cpeApplicabilityCVE("2.0", "2.0")
			if endInclusive {
				match := &cve.Containers.CNAContainer.CPEApplicability[0].Nodes[0].CPEMatch[0]
				match.VersionEndExcluding = ""
				match.VersionEndIncluding = "2.0"
			}

			assessUpstreamVersion(t, cve, "2.0", assessment.ReleaseReasonUnknownEscalated)
		})
	}
}

func TestUpstreamInvalidBoundsNotMasked(t *testing.T) {
	t.Parallel()

	for _, invalidFirst := range []bool{false, true} {
		versions := []cve_v5.Version{
			{Version: "0", LessThan: "2.0", Status: cve_v5.StatusAffected},
			{Version: "0", LessThan: "unspecified", Status: cve_v5.StatusAffected},
		}
		matches := []cve_v5.CPEMatch{
			{Vulnerable: true, VersionEndExcluding: "2.0"},
			{Vulnerable: true, VersionEndExcluding: "unspecified"},
		}
		order := "invalid last"
		if invalidFirst {
			order = "invalid first"
			versions[0], versions[1] = versions[1], versions[0]
			matches[0], matches[1] = matches[1], matches[0]
		}

		applicability := affectedCVE(cve_v5.StatusUnaffected,
			cve_v5.Version{Version: "0", LessThan: "2.0", Status: cve_v5.StatusAffected})
		applicability.Containers.CNAContainer.CPEApplicability = []cve_v5.CPEApplicabilityStatement{
			{Nodes: []cve_v5.LogicalNode{{Operator: cve_v5.OperatorOr, CPEMatch: matches}}},
		}

		for source, cve := range map[string]*cve_v5.CVEV5{
			"affected versions": affectedCVE(cve_v5.StatusUnaffected, versions...),
			"applicability":     applicability,
		} {
			t.Run(source+"/"+order, func(t *testing.T) {
				t.Parallel()

				assessUpstreamVersion(t, cve, "3.0", assessment.ReleaseReasonUnknownEscalated)
			})
		}
	}
}

func TestUpstreamBranchForestInvalidVersions(t *testing.T) {
	t.Parallel()

	tests := map[string]cve_v5.Version{
		"invalid floor":        {Version: "0", LessThan: "unspecified", Status: cve_v5.StatusUnaffected},
		"invalid catch all":    {Version: "unspecified", LessThanOrEqual: "*", Status: cve_v5.StatusUnaffected},
		"missing catch all":    {LessThanOrEqual: "*", Status: cve_v5.StatusUnaffected},
		"invalid branch fix":   {Version: "unspecified", LessThanOrEqual: "6.6.*", Status: cve_v5.StatusUnaffected},
		"invalid introduction": {Version: "unspecified", Status: cve_v5.StatusAffected},
	}

	for name, invalid := range tests {
		for _, version := range []string{"3.0", "6.6.30", "6.8.5"} {
			t.Run(name+"/"+version, func(t *testing.T) {
				t.Parallel()

				cve := forestCVE(forestBlock(
					cve_v5.Version{Version: "4.17", Status: cve_v5.StatusAffected},
					cve_v5.Version{Version: "6.6.34", LessThanOrEqual: "6.6.*", Status: cve_v5.StatusUnaffected},
					invalid,
				))

				assessUpstreamVersion(t, cve, version, assessment.ReleaseReasonUnknownEscalated)
			})
		}
	}
}
