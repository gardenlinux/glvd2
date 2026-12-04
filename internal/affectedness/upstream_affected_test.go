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

func TestUpstreamAffectedSafeBaselineBounded(t *testing.T) {
	t.Parallel()

	cve := affectedCVE(cve_v5.StatusUnaffected,
		cve_v5.Version{Version: "0", LessThan: "2.0", Status: cve_v5.StatusAffected})

	res := resolveUpstream(t, cve)

	require.Equal(t, affectedness.OutcomeVersionRange, res.Outcome)
	assert.Equal(t, affectedness.AuthorityUpstream, res.Authority)
	assert.Equal(t, "vers:generic/<2.0", vers.ToVersString(res.Range, "generic"))
}

func TestUpstreamAffectedWildcardUpperBound(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name            string
		introduced      string
		version         string
		lessThanOrEqual string
		outcome         affectedness.Outcome
	}{
		{
			name: "below introduction", introduced: "45.0", version: "44.0",
			outcome: affectedness.OutcomeNotAffected,
		},
		{
			name: "at introduction", introduced: "45.0", version: "45.0",
			outcome: affectedness.OutcomeAffectedNoRange,
		},
		{
			name: "above introduction", introduced: "45.0", version: "51.0",
			outcome: affectedness.OutcomeAffectedNoRange,
		},
		{
			name: "missing comparison version", introduced: "45.0",
			outcome: affectedness.OutcomeUndecided,
		},
		{
			name: "no lower bound or comparison version", introduced: "0",
			outcome: affectedness.OutcomeAffectedNoRange,
		},
		{
			name: "contradictory upper bounds", introduced: "45.0", version: "51.0", lessThanOrEqual: "52.0",
			outcome: affectedness.OutcomeUndecided,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			// The affected entry follows CVE-2026-118598.
			cve := affectedCVE(cve_v5.StatusUnaffected, cve_v5.Version{
				Version: tt.introduced, LessThan: "*", LessThanOrEqual: tt.lessThanOrEqual,
				Status: cve_v5.StatusAffected, VersionType: "semver",
			})
			a := analysis(pkgbuild.ProvenanceBuiltFromUpstream)
			a.Signals.UpstreamVersion = tt.version

			res := resolve(t, a, debsectracker.Verdict{}, cve)

			assert.Equal(t, tt.outcome, res.Outcome)
			assert.Nil(t, res.Range)
		})
	}
}

func TestUpstreamAffectedLessThanOrEqual(t *testing.T) {
	t.Parallel()

	cve := affectedCVE("",
		cve_v5.Version{Version: "1.0", LessThanOrEqual: "1.9", Status: cve_v5.StatusAffected})

	res := resolveUpstream(t, cve)

	require.Equal(t, affectedness.OutcomeVersionRange, res.Outcome)
	assert.Equal(t, "vers:generic/>=1.0|<=1.9", vers.ToVersString(res.Range, "generic"))
}

func TestUpstreamAffectedDefaultAffectedWholeProduct(t *testing.T) {
	t.Parallel()

	// defaultStatus affected with no version items: the whole product is affected.
	res := resolveUpstream(t, affectedCVE(cve_v5.StatusAffected))

	assert.Equal(t, affectedness.OutcomeAffectedNoRange, res.Outcome)
	assert.Equal(t, affectedness.BasisUpstreamUnfixed, res.Basis)
}

func TestUpstreamAffectedDefaultAffectedWithExceptionsEscalates(t *testing.T) {
	t.Parallel()

	// Exact-version exceptions to an affected default are not implemented yet.
	cve := affectedCVE(cve_v5.StatusAffected,
		cve_v5.Version{Version: "2.0", Status: cve_v5.StatusUnaffected})

	res := resolveUpstream(t, cve)

	assert.Equal(t, affectedness.OutcomeUndecided, res.Outcome)
}

func TestUpstreamAffectedChangesEscalates(t *testing.T) {
	t.Parallel()

	// Version status changes within a range are not implemented yet.
	cve := affectedCVE(cve_v5.StatusUnaffected,
		cve_v5.Version{
			Version: "1.0", LessThan: "2.0", Status: cve_v5.StatusAffected,
			Changes: []cve_v5.VersionStatusChange{{At: "1.5", Status: cve_v5.StatusUnaffected}},
		})

	res := resolveUpstream(t, cve)

	assert.Equal(t, affectedness.OutcomeUndecided, res.Outcome)
}

func TestUpstreamOverlapNoBranchMapEscalates(t *testing.T) {
	t.Parallel()

	// Overlapping applicability (shared lower bound) with no readable branch map
	// to disambiguate escalates rather than flattening the union.
	node := cve_v5.LogicalNode{Operator: cve_v5.OperatorOr, CPEMatch: []cve_v5.CPEMatch{
		{Vulnerable: true, VersionStartIncluding: "4.17", VersionEndExcluding: "6.1.94"},
		{Vulnerable: true, VersionStartIncluding: "4.17", VersionEndExcluding: "6.6.34"},
	}}
	cve := &cve_v5.CVEV5{}
	cve.Containers.CNAContainer.CPEApplicability = []cve_v5.CPEApplicabilityStatement{
		{Nodes: []cve_v5.LogicalNode{node}},
	}

	res := resolveUpstream(t, cve)

	assert.Equal(t, affectedness.OutcomeUndecided, res.Outcome)
	assert.Equal(t, affectedness.BasisNoAuthority, res.Basis)
}

func TestUpstreamOverlapBaselineUnaffectedUsesFlat(t *testing.T) {
	t.Parallel()

	// Overlapping cpeApplicability intervals with only a baseline-unaffected affected block.
	// The flat affected range [6.6.32, 6.6.142) is explicit; no branch-map is needed.
	res := resolveKernel(t, overlapBaselineUnaffectedCVE(), "6.6.40")

	require.Equal(t, affectedness.OutcomeVersionRange, res.Outcome)
	assert.Equal(t, affectedness.AuthorityUpstream, res.Authority)
	assert.Equal(t, affectedness.BasisUpstreamDerived, res.Basis)
	assert.Equal(t, "vers:generic/>=6.6.32|<6.6.142", vers.ToVersString(res.Range, "generic"))
}
