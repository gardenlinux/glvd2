package affectedness_test

import (
	"testing"

	"github.com/gardenlinux/glvd2/internal/affectedness"
	"github.com/gardenlinux/glvd2/internal/debsectracker"
	"github.com/gardenlinux/glvd2/internal/gardenlinux/pkgbuild"
	"github.com/gardenlinux/glvd2/internal/model/cve_v5"
	"github.com/git-pkgs/vers"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestUpstreamApplicabilityBounded(t *testing.T) {
	t.Parallel()

	res := resolveUpstream(t, cpeApplicabilityCVE("1.0", "2.0"))

	require.Equal(t, affectedness.OutcomeVersionRange, res.Outcome)

	assert.Equal(t, affectedness.AuthorityUpstream, res.Authority)
	assert.Equal(t, affectedness.BasisUpstreamDerived, res.Basis)

	assert.Equal(t, "generic", res.Range.Scheme)
	// Upstream portion of 1.4.2-1 is 1.4.2, inside (1.0, 2.0).
	assert.Equal(t, "1.4.2", res.CompareVersion)
}

func TestUpstreamApplicabilityUnbounded(t *testing.T) {
	t.Parallel()

	// Vulnerable from 1.0 with no upper bound, shipped 1.4.2 is above 1.0 -> affected, no bounding fix.
	res := resolveUpstream(t, cpeApplicabilityCVE("1.0", ""))

	assert.Equal(t, affectedness.OutcomeAffectedNoRange, res.Outcome)
	assert.Equal(t, affectedness.AuthorityUpstream, res.Authority)
	assert.Equal(t, affectedness.BasisUpstreamUnfixed, res.Basis)

	assert.Nil(t, res.Range)
}

func TestUpstreamApplicabilityUnboundedBelowLower(t *testing.T) {
	t.Parallel()

	// Vulnerable from 2.0 with no upper bound. Shipped 1.4.2 predates the lower
	// bound, so the open-above interval keeps 2.0 and reports not-affected.
	res := resolveUpstream(t, cpeApplicabilityCVE("2.0", ""))

	assert.Equal(t, affectedness.OutcomeNotAffected, res.Outcome)
	assert.Equal(t, affectedness.AuthorityUpstream, res.Authority)
	assert.Equal(t, affectedness.BasisNotAffected, res.Basis)

	assert.Nil(t, res.Range)
}

func TestUpstreamApplicabilityAmbiguous(t *testing.T) {
	t.Parallel()

	cve := cpeApplicabilityCVE("1.0", "2.0")
	// A vulnerable:false exception needs set subtraction -> escalate.
	cve.Containers.CNAContainer.CPEApplicability[0].Nodes[0].CPEMatch = append(
		cve.Containers.CNAContainer.CPEApplicability[0].Nodes[0].CPEMatch,
		cve_v5.CPEMatch{Vulnerable: false, VersionEndExcluding: "1.5"},
	)

	res := resolveUpstream(t, cve)

	assert.Equal(t, affectedness.OutcomeUndecided, res.Outcome)
	assert.Equal(t, affectedness.BasisNoAuthority, res.Basis)
}

func TestUpstreamApplicabilityAndNodeEscalates(t *testing.T) {
	t.Parallel()

	cve := cpeApplicabilityCVE("1.0", "2.0")
	cve.Containers.CNAContainer.CPEApplicability[0].Nodes[0].Operator = cve_v5.OperatorAnd

	res := resolveUpstream(t, cve)

	assert.Equal(t, affectedness.OutcomeUndecided, res.Outcome)
}

func TestUpstreamNoSignal(t *testing.T) {
	t.Parallel()

	res := resolveUpstream(t, &cve_v5.CVEV5{})

	assert.Equal(t, affectedness.OutcomeUndecided, res.Outcome)
	assert.Equal(t, affectedness.BasisNoAuthority, res.Basis)
}

func TestUpstreamEmptyApplicabilityFallsBackToAffected(t *testing.T) {
	t.Parallel()

	// An applicability statement with no usable bounds yields no signal.
	// The resolver must fall through to affected.versions rather than giving up.
	cve := affectedCVE(cve_v5.StatusUnaffected,
		cve_v5.Version{Version: "0", LessThan: "2.0", Status: cve_v5.StatusAffected})
	cve.Containers.CNAContainer.CPEApplicability = []cve_v5.CPEApplicabilityStatement{
		{Nodes: []cve_v5.LogicalNode{{Operator: cve_v5.OperatorOr}}},
	}

	res := resolveUpstream(t, cve)

	require.Equal(t, affectedness.OutcomeVersionRange, res.Outcome)
	assert.Equal(t, affectedness.AuthorityUpstream, res.Authority)
	assert.Equal(t, "vers:generic/<2.0", vers.ToVersString(res.Range, "generic"))
}

func TestUpstreamBuiltFromUpstreamUnusableVersion(t *testing.T) {
	t.Parallel()

	// Version-dependent evidence requires a usable comparison version.

	affectedOnly := mixedBlockCVE()
	affectedOnly.Containers.CNAContainer.CPEApplicability = nil
	tests := map[string]struct {
		cve     *cve_v5.CVEV5
		outcome affectedness.Outcome
		basis   affectedness.Basis
	}{
		"bounded applicability requires comparison": {
			cve: cpeApplicabilityCVE(
				"",
				"2.0",
			),
			outcome: affectedness.OutcomeUndecided,
			basis:   affectedness.BasisNoAuthority,
		},
		"bounded affected entry requires comparison": {
			cve: affectedCVE(cve_v5.StatusUnaffected,
				cve_v5.Version{Version: "0", LessThan: "2.0", Status: cve_v5.StatusAffected}),
			outcome: affectedness.OutcomeUndecided, basis: affectedness.BasisNoAuthority,
		},
		"open interval requires comparison": {
			cve: cpeApplicabilityCVE(
				"1.0",
				"",
			),
			outcome: affectedness.OutcomeUndecided,
			basis:   affectedness.BasisNoAuthority,
		},
		"wildcard affected entry requires comparison": {
			cve: affectedCVE(cve_v5.StatusUnaffected,
				cve_v5.Version{Version: "45.0", LessThan: "*", Status: cve_v5.StatusAffected}),
			outcome: affectedness.OutcomeUndecided, basis: affectedness.BasisNoAuthority,
		},
		"universal affected entry does not require comparison": {
			cve: affectedCVE(cve_v5.StatusUnaffected,
				cve_v5.Version{Version: "0", LessThan: "*", Status: cve_v5.StatusAffected}),
			outcome: affectedness.OutcomeAffectedNoRange, basis: affectedness.BasisUpstreamUnfixed,
		},
		"mixed affected blocks require branch selection": {
			cve: affectedOnly, outcome: affectedness.OutcomeUndecided, basis: affectedness.BasisNoAuthority,
		},
		"overlapping applicability requires branch selection": {
			cve: mixedBlockCVE(), outcome: affectedness.OutcomeUndecided, basis: affectedness.BasisNoAuthority,
		},
		"whole product does not require a version": {
			cve: affectedCVE(
				cve_v5.StatusAffected,
			),
			outcome: affectedness.OutcomeAffectedNoRange,
			basis:   affectedness.BasisUpstreamUnfixed,
		},
		"boundless applicability without affected evidence remains undecided": {
			cve: cpeApplicabilityCVE(
				"",
				"",
			),
			outcome: affectedness.OutcomeUndecided,
			basis:   affectedness.BasisNoAuthority,
		},
		"no evidence remains undecided": {
			cve: &cve_v5.CVEV5{}, outcome: affectedness.OutcomeUndecided, basis: affectedness.BasisNoAuthority,
		},
	}

	for versionName, version := range map[string]string{"missing": "", "invalid": "garbage"} {
		for name, tc := range tests {
			t.Run(versionName+"/"+name, func(t *testing.T) {
				t.Parallel()

				a := analysis(pkgbuild.ProvenanceBuiltFromUpstream)
				a.Signals.UpstreamVersion = version

				res := resolve(t, a, debsectracker.Verdict{}, tc.cve)

				assert.Equal(t, tc.outcome, res.Outcome)
				assert.Equal(t, tc.basis, res.Basis)

				assert.Nil(t, res.Range)
			})
		}
	}
}

func TestUpstreamDebianInvalidComparisonVersion(t *testing.T) {
	t.Parallel()

	const shipped = "1:garbage-1"
	builds := fakeBuilds{analyses: map[string]pkgbuild.Analysis{
		"openssl\x00" + shipped: {Provenance: pkgbuild.ProvenanceTakenFromTesting},
	}}
	s := affectedness.NewResolver(builds, fakeVerdicts{
		verdict: debsectracker.Verdict{Reason: debsectracker.ReasonUndetermined},
	})

	res, err := s.Resolve(t.Context(), affectedness.Request{
		CVEID: testCVE, SourcePURL: testSource, ShippedVersion: shipped,
		CVE: cpeApplicabilityCVE("1.0", ""),
	})

	require.NoError(t, err)

	assert.Equal(t, affectedness.OutcomeUndecided, res.Outcome)
	assert.Equal(t, affectedness.BasisNoAuthority, res.Basis)

	assert.Nil(t, res.Range)
}

func TestUpstreamDisjointMultiRangeStillFlattens(t *testing.T) {
	t.Parallel()

	// Two disjoint vulnerable intervals cannot over-report, so the flatten path (a multi-interval union) is kept.
	node := cve_v5.LogicalNode{Operator: cve_v5.OperatorOr, CPEMatch: []cve_v5.CPEMatch{
		{Vulnerable: true, VersionStartExcluding: "1.0", VersionEndExcluding: "2.0"},
		{Vulnerable: true, VersionStartExcluding: "3.0", VersionEndExcluding: "4.0"},
	}}
	cve := &cve_v5.CVEV5{}
	cve.Containers.CNAContainer.CPEApplicability = []cve_v5.CPEApplicabilityStatement{
		{Nodes: []cve_v5.LogicalNode{node}},
	}

	res := resolveUpstream(t, cve)

	require.Equal(t, affectedness.OutcomeVersionRange, res.Outcome)
	assert.Equal(t, "vers:generic/>1.0|<2.0|>3.0|<4.0", vers.ToVersString(res.Range, "generic"))
}
