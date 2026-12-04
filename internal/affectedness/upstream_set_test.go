package affectedness_test

import (
	"testing"

	"github.com/gardenlinux/glvd2/internal/affectedness"
	"github.com/gardenlinux/glvd2/internal/assessment"
	"github.com/gardenlinux/glvd2/internal/debsectracker"
	"github.com/gardenlinux/glvd2/internal/gardenlinux/pkgbuild"
	"github.com/gardenlinux/glvd2/internal/model/cve_v5"
	"github.com/gardenlinux/glvd2/internal/releasestatus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestUpstreamOpenIntervalUnion(t *testing.T) {
	t.Parallel()

	cpe := &cve_v5.CVEV5{}
	cpe.Containers.CNAContainer.CPEApplicability = []cve_v5.CPEApplicabilityStatement{
		{Nodes: []cve_v5.LogicalNode{{Operator: cve_v5.OperatorOr, CPEMatch: []cve_v5.CPEMatch{
			{Vulnerable: true, VersionStartIncluding: "6.6", VersionEndExcluding: "6.8"},
			{Vulnerable: true, VersionStartIncluding: "6.9"},
		}}}},
	}
	versions := []cve_v5.Version{
		{Version: "6.6", LessThan: "6.8", Status: cve_v5.StatusAffected, VersionType: "semver"},
		{Version: "6.9", LessThan: "*", Status: cve_v5.StatusAffected, VersionType: "semver"},
	}

	tests := []struct {
		name          string
		version       string
		reason        assessment.ReleaseStatusReason
		unknownReason assessment.ReleaseStatusReason
	}{
		{
			name: "before introduction", version: "6.5",
			reason: assessment.ReleaseReasonVersionFixed, unknownReason: assessment.ReleaseReasonUnknownEscalated,
		},
		{
			name: "at introduction", version: "6.6",
			reason: assessment.ReleaseReasonVersionVulnerable, unknownReason: assessment.ReleaseReasonVersionVulnerable,
		},
		{
			name: "inside bounded interval", version: "6.7",
			reason: assessment.ReleaseReasonVersionVulnerable, unknownReason: assessment.ReleaseReasonVersionVulnerable,
		},
		{
			name: "at excluded upper bound", version: "6.8",
			reason: assessment.ReleaseReasonVersionFixed, unknownReason: assessment.ReleaseReasonUnknownEscalated,
		},
		{
			name: "inside gap", version: "6.8.5",
			reason: assessment.ReleaseReasonVersionFixed, unknownReason: assessment.ReleaseReasonUnknownEscalated,
		},
		{
			name: "at open lower bound", version: "6.9",
			reason: assessment.ReleaseReasonAffectedEscalated, unknownReason: assessment.ReleaseReasonAffectedEscalated,
		},
		{
			name: "inside open interval", version: "6.10",
			reason: assessment.ReleaseReasonAffectedEscalated, unknownReason: assessment.ReleaseReasonAffectedEscalated,
		},
		{
			name:   "missing comparison version",
			reason: assessment.ReleaseReasonUnknownEscalated, unknownReason: assessment.ReleaseReasonUnknownEscalated,
		},
		{
			name: "invalid comparison version", version: "garbage",
			reason: assessment.ReleaseReasonUnknownEscalated, unknownReason: assessment.ReleaseReasonUnknownEscalated,
		},
	}

	for _, tt := range tests {
		sources := map[string]struct {
			cve    *cve_v5.CVEV5
			reason assessment.ReleaseStatusReason
		}{
			"CPE applicability":  {cve: cpe, reason: tt.reason},
			"unaffected default": {cve: affectedCVE(cve_v5.StatusUnaffected, versions...), reason: tt.reason},
			"unknown default":    {cve: affectedCVE(cve_v5.StatusUnknown, versions...), reason: tt.unknownReason},
		}

		for sourceName, source := range sources {
			t.Run(sourceName+"/"+tt.name, func(t *testing.T) {
				t.Parallel()

				res := assessUpstreamVersion(t, source.cve, tt.version, source.reason)
				if source.reason == assessment.ReleaseReasonVersionFixed ||
					source.reason == assessment.ReleaseReasonVersionVulnerable {
					require.NotNil(t, res.Range)
					assert.Len(t, res.Range.Intervals, 2)
					assert.True(t, res.Range.Contains("6.7"))
					assert.False(t, res.Range.Contains("6.8.5"))
					assert.True(t, res.Range.Contains("6.10"))
				}
			})
		}
	}
}

func TestUpstreamOpenCPEUnionEndpoints(t *testing.T) {
	t.Parallel()

	type versionCase struct {
		name    string
		version string
		reason  assessment.ReleaseStatusReason
	}

	tests := []struct {
		name     string
		matches  []cve_v5.CPEMatch
		versions []versionCase
	}{
		{
			name: "unbounded below",
			matches: []cve_v5.CPEMatch{
				{Vulnerable: true, VersionEndExcluding: "6.8"},
				{Vulnerable: true, VersionStartIncluding: "6.9"},
			},
			versions: []versionCase{
				{name: "affected", version: "6.7", reason: assessment.ReleaseReasonVersionVulnerable},
				{name: "gap", version: "6.8.5", reason: assessment.ReleaseReasonVersionFixed},
			},
		},
		{
			name: "inclusive upper and exclusive lower",
			matches: []cve_v5.CPEMatch{
				{Vulnerable: true, VersionEndIncluding: "6.8"},
				{Vulnerable: true, VersionStartExcluding: "6.9"},
			},
			versions: []versionCase{
				{name: "at upper bound", version: "6.8", reason: assessment.ReleaseReasonVersionVulnerable},
				{name: "at lower bound", version: "6.9", reason: assessment.ReleaseReasonVersionFixed},
				{name: "above lower bound", version: "6.9.1", reason: assessment.ReleaseReasonAffectedEscalated},
			},
		},
		{
			name: "single point gap is not universal",
			matches: []cve_v5.CPEMatch{
				{Vulnerable: true, VersionEndExcluding: "6.8"},
				{Vulnerable: true, VersionStartExcluding: "6.8"},
			},
			versions: []versionCase{
				{name: "gap", version: "6.8", reason: assessment.ReleaseReasonVersionFixed},
			},
		},
		{
			name: "multiple gaps",
			matches: []cve_v5.CPEMatch{
				{Vulnerable: true, VersionEndExcluding: "6.8"},
				{Vulnerable: true, VersionStartIncluding: "6.9", VersionEndExcluding: "6.10"},
				{Vulnerable: true, VersionStartIncluding: "6.11"},
			},
			versions: []versionCase{
				{name: "first gap", version: "6.8.5", reason: assessment.ReleaseReasonVersionFixed},
				{name: "middle affected interval", version: "6.9.5", reason: assessment.ReleaseReasonVersionVulnerable},
				{name: "second gap", version: "6.10.5", reason: assessment.ReleaseReasonVersionFixed},
				{name: "open interval", version: "6.11.1", reason: assessment.ReleaseReasonAffectedEscalated},
			},
		},
	}

	for _, tt := range tests {
		for _, reverse := range []bool{false, true} {
			name := tt.name + "/open last"
			if reverse {
				name = tt.name + "/open first"
			}

			for _, version := range tt.versions {
				t.Run(name+"/"+version.name, func(t *testing.T) {
					t.Parallel()

					matches := append([]cve_v5.CPEMatch(nil), tt.matches...)
					if reverse {
						matches[0], matches[len(matches)-1] = matches[len(matches)-1], matches[0]
					}

					cve := &cve_v5.CVEV5{}
					cve.Containers.CNAContainer.CPEApplicability = []cve_v5.CPEApplicabilityStatement{
						{Nodes: []cve_v5.LogicalNode{{Operator: cve_v5.OperatorOr, CPEMatch: matches}}},
					}

					assessUpstreamVersion(t, cve, version.version, version.reason)
				})
			}
		}
	}
}

func TestUpstreamAdjacentAffectedIntervalsCoverAllVersions(t *testing.T) {
	t.Parallel()

	sources := map[string]*cve_v5.CVEV5{
		"two intervals": affectedCVE(cve_v5.StatusUnaffected,
			cve_v5.Version{Version: "0", LessThan: "6.8", Status: cve_v5.StatusAffected},
			cve_v5.Version{Version: "6.8", LessThan: "*", Status: cve_v5.StatusAffected},
		),
		"three intervals": affectedCVE(cve_v5.StatusUnaffected,
			cve_v5.Version{Version: "0", LessThan: "6.8", Status: cve_v5.StatusAffected},
			cve_v5.Version{Version: "6.8", LessThan: "6.9", Status: cve_v5.StatusAffected},
			cve_v5.Version{Version: "6.9", LessThan: "*", Status: cve_v5.StatusAffected},
		),
	}

	for name, cve := range sources {
		for _, version := range []string{"6.7", "6.8", "6.9", "7.0", "", "garbage"} {
			t.Run(name+"/version="+version, func(t *testing.T) {
				t.Parallel()

				assessUpstreamVersion(t, cve, version, assessment.ReleaseReasonAffectedEscalated)
			})
		}
	}
}

func assessUpstreamVersion(
	t *testing.T, cve *cve_v5.CVEV5, version string, want assessment.ReleaseStatusReason,
) affectedness.Result {
	t.Helper()

	a := analysis(pkgbuild.ProvenanceBuiltFromUpstream)
	a.Signals.UpstreamVersion = version

	res := resolve(t, a, debsectracker.Verdict{}, cve)
	decisions := releasestatus.Assess(releasestatus.Input{
		Releases: []releasestatus.ReleaseInput{{
			Release: "test",
			Packages: []releasestatus.PackageInput{{
				SourcePURL: testSource, ShippedVersion: testVersion, Affectedness: res,
			}},
		}},
	})

	ps := decisions["test"].Auto.Packages[testSource]
	assert.Equal(t, want, ps.Reason, res.Why)

	switch want {
	case assessment.ReleaseReasonVersionFixed, assessment.ReleaseReasonVersionVulnerable:
		require.Equal(t, affectedness.OutcomeVersionRange, res.Outcome, res.Why)
		assert.Equal(t, affectedness.AuthorityUpstream, res.Authority)
		assert.Equal(t, affectedness.BasisUpstreamDerived, res.Basis)
		assert.Equal(t, version, res.CompareVersion)
		assert.NotEmpty(t, ps.VulnerableRange)
	case assessment.ReleaseReasonAffectedEscalated:
		assert.Equal(t, affectedness.OutcomeAffectedNoRange, res.Outcome, res.Why)
		assert.Equal(t, affectedness.AuthorityUpstream, res.Authority)
		assert.Equal(t, affectedness.BasisUpstreamUnfixed, res.Basis)
		assert.Nil(t, res.Range)
	case assessment.ReleaseReasonUnknownEscalated:
		assert.Equal(t, affectedness.OutcomeUndecided, res.Outcome, res.Why)
		assert.Equal(t, affectedness.BasisNoAuthority, res.Basis)
		assert.Nil(t, res.Range)
	default:
		t.Fatalf("unexpected test reason %q", want)
	}

	return res
}
