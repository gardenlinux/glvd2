package affectedness_test

import (
	"fmt"
	"testing"

	"github.com/gardenlinux/glvd2/internal/affectedness"
	"github.com/gardenlinux/glvd2/internal/assessment"
	"github.com/gardenlinux/glvd2/internal/model/cve_v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestUpstreamMixedBlocksBranchRanges(t *testing.T) {
	t.Parallel()

	inputs := map[string]struct {
		withApplicability bool
		forestFirst       bool
	}{
		"affected only mixed first":    {},
		"affected only forest first":   {forestFirst: true},
		"overlapping CPE mixed first":  {withApplicability: true},
		"overlapping CPE forest first": {withApplicability: true, forestFirst: true},
	}

	versions := []struct {
		name       string
		version    string
		vulnerable bool
		unfixed    bool
	}{
		{name: "before backport", version: "6.6.31"},
		{name: "at backport introduction", version: "6.6.32", vulnerable: true},
		{name: "inside backport", version: "6.6.40", vulnerable: true},
		{name: "before backport fix", version: "6.6.141", vulnerable: true},
		{name: "at backport fix", version: "6.6.142"},
		{name: "after backport fix", version: "6.6.200"},
		{name: "at mainline introduction without known fix", version: "6.9", unfixed: true},
		{name: "affected branch without known fix", version: "6.10.1", unfixed: true},
		{name: "mainline introduced branch", version: "6.12.91", vulnerable: true},
		{name: "mainline branch fixed", version: "6.12.92"},
		{name: "highest named branch vulnerable", version: "6.18.33", vulnerable: true},
		{name: "highest named branch fixed", version: "6.18.34"},
		{name: "catch all vulnerable", version: "7.0.1", vulnerable: true},
		{name: "catch all fixed", version: "7.1"},
	}

	for name, input := range inputs {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			for _, tc := range versions {
				t.Run(tc.name, func(t *testing.T) {
					t.Parallel()

					cve := mixedBlockCVE()
					container := &cve.Containers.CNAContainer
					if !input.withApplicability {
						container.CPEApplicability = nil
					}
					if input.forestFirst {
						container.Affected[0], container.Affected[1] = container.Affected[1], container.Affected[0]
					}

					res := resolveKernel(t, cve, tc.version)

					if tc.unfixed {
						require.Equal(t, affectedness.OutcomeAffectedNoRange, res.Outcome, res.Why)
						assert.Equal(t, affectedness.AuthorityUpstream, res.Authority)
						assert.Equal(t, affectedness.BasisUpstreamUnfixed, res.Basis)
						assert.Nil(t, res.Range)
						return
					}

					require.Equal(t, affectedness.OutcomeVersionRange, res.Outcome, res.Why)
					require.NotNil(t, res.Range)

					assert.Equal(t, affectedness.AuthorityUpstream, res.Authority)
					assert.Equal(t, affectedness.BasisUpstreamDerived, res.Basis)

					assert.Equal(t, "generic", res.Range.Scheme)
					assert.Equal(t, tc.version, res.CompareVersion)
					assert.Equal(t, tc.vulnerable, res.Range.Contains(res.CompareVersion))
				})
			}
		})
	}
}

func TestUpstreamMixedBlocksUnion(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		lower      string
		upper      string
		version    string
		vulnerable bool
	}{
		{
			name:       "overlapping supplements extend affected range",
			lower:      "6.6.140",
			upper:      "6.6.150",
			version:    "6.6.145",
			vulnerable: true,
		},
		{
			name:       "overlapping supplements retain first interval",
			lower:      "6.6.140",
			upper:      "6.6.150",
			version:    "6.6.40",
			vulnerable: true,
		},
		{name: "overlapping supplements retain exclusive fix", lower: "6.6.140", upper: "6.6.150", version: "6.6.150"},
		{name: "disjoint supplements retain gap", lower: "6.6.160", upper: "6.6.170", version: "6.6.155"},
		{
			name:       "disjoint supplements include second interval",
			lower:      "6.6.160",
			upper:      "6.6.170",
			version:    "6.6.160",
			vulnerable: true,
		},
		{name: "disjoint supplements retain exclusive fix", lower: "6.6.160", upper: "6.6.170", version: "6.6.170"},
		{
			// The forest marks 6.12.94 unaffected after the 6.12.92 fix, but the added
			// block marks it affected until 6.12.95. Union semantics retain the affected
			// interval despite the conflicting fix evidence rather than escalating.
			// So, we should over report here with a false-positive for now.
			name:       "supplement extends resolved forest interval",
			lower:      "6.12.90",
			upper:      "6.12.95",
			version:    "6.12.94",
			vulnerable: true,
		},
		{
			name:       "supplement retains forest contribution",
			lower:      "6.12.90",
			upper:      "6.12.95",
			version:    "6.12.80",
			vulnerable: true,
		},
		{name: "combined forest and supplement fixed", lower: "6.12.90", upper: "6.12.95", version: "6.12.95"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			cve := mixedBlockCVE()
			container := &cve.Containers.CNAContainer
			container.CPEApplicability = nil
			container.Affected = append(container.Affected, cve_v5.Affected{
				Vendor: "linux", Product: "linux", DefaultStatus: cve_v5.StatusUnaffected,
				Versions: []cve_v5.Version{{
					Version: tc.lower, LessThan: tc.upper, Status: cve_v5.StatusAffected, VersionType: "semver",
				}},
			})

			res := resolveKernel(t, cve, tc.version)

			require.Equal(t, affectedness.OutcomeVersionRange, res.Outcome, res.Why)
			require.NotNil(t, res.Range)
			assert.Equal(t, "generic", res.Range.Scheme)
			assert.Equal(t, tc.version, res.CompareVersion)
			assert.Equal(t, tc.vulnerable, res.Range.Contains(res.CompareVersion))
		})
	}
}

func TestUpstreamMixedBlocksMultipleIntervalsInOneBlock(t *testing.T) {
	t.Parallel()

	tests := []struct {
		version    string
		vulnerable bool
	}{
		{version: "6.6.40", vulnerable: true},
		{version: "6.6.155", vulnerable: false},
		{version: "6.6.165", vulnerable: true},
		{version: "6.6.170", vulnerable: false},
	}

	for _, tc := range tests {
		t.Run(tc.version, func(t *testing.T) {
			t.Parallel()

			cve := mixedBlockCVE()
			container := &cve.Containers.CNAContainer
			container.CPEApplicability = nil
			container.Affected[0].Versions = append(container.Affected[0].Versions, cve_v5.Version{
				Version: "6.6.160", LessThan: "6.6.170", Status: cve_v5.StatusAffected, VersionType: "semver",
			})

			res := resolveKernel(t, cve, tc.version)

			require.Equal(t, affectedness.OutcomeVersionRange, res.Outcome)
			assert.Equal(t, tc.vulnerable, res.Range.Contains(res.CompareVersion))
		})
	}
}

func TestUpstreamMixedBlocksCrossBranchOverlapEscalates(t *testing.T) {
	t.Parallel()

	cve := mixedBlockCVE()
	container := &cve.Containers.CNAContainer
	container.CPEApplicability = nil
	container.Affected[0].Versions = append(container.Affected[0].Versions, cve_v5.Version{
		Version: "6.6.32", LessThan: "6.12.92", Status: cve_v5.StatusAffected, VersionType: "semver",
	})

	res := resolveKernel(t, cve, "6.6.150")

	assert.Equal(t, affectedness.OutcomeUndecided, res.Outcome)
	assert.Equal(t, affectedness.BasisNoAuthority, res.Basis)
	assert.Nil(t, res.Range)
}

func TestUpstreamGitOnlyVersionsHaveNoComparableEvidence(t *testing.T) {
	t.Parallel()

	cve := mixedBlockCVE()
	container := &cve.Containers.CNAContainer
	container.CPEApplicability = nil
	container.Affected = container.Affected[:1]
	container.Affected[0].Versions = container.Affected[0].Versions[:1]

	res := resolveKernel(t, cve, "6.6.40")

	assert.Equal(t, affectedness.OutcomeUndecided, res.Outcome)
	assert.Equal(t, affectedness.BasisNoAuthority, res.Basis)
	assert.Nil(t, res.Range)
}

func TestUpstreamAffectedInvalidDefaultStatusEscalates(t *testing.T) {
	t.Parallel()

	tests := map[string][]cve_v5.Version{
		"empty": nil,
		"git only": {
			{Version: "8df4bcdb0a42", LessThan: "e43cb36d4d78", Status: cve_v5.StatusAffected, VersionType: "git"},
		},
		"mixed": {
			{Version: "8df4bcdb0a42", LessThan: "e43cb36d4d78", Status: cve_v5.StatusAffected, VersionType: "git"},
			{Version: "6.6.32", LessThan: "6.6.142", Status: cve_v5.StatusAffected, VersionType: "semver"},
		},
	}

	for name, versions := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			cve := mixedBlockCVE()
			container := &cve.Containers.CNAContainer
			container.CPEApplicability = nil
			container.Affected = append(container.Affected, cve_v5.Affected{
				Vendor: "linux", Product: "linux", DefaultStatus: "unsupported",
				Versions: versions,
			})

			res := resolveKernel(t, cve, "6.6.40")

			assert.Equal(t, affectedness.OutcomeUndecided, res.Outcome)
			assert.Equal(t, affectedness.BasisNoAuthority, res.Basis)
			assert.Nil(t, res.Range)
		})
	}
}

func TestUpstreamMixedBlocksPreserveInput(t *testing.T) {
	t.Parallel()

	for _, withApplicability := range []bool{false, true} {
		t.Run(fmt.Sprintf("withApplicability=%t", withApplicability), func(t *testing.T) {
			t.Parallel()

			cve := mixedBlockCVE()
			want := mixedBlockCVE()
			if !withApplicability {
				cve.Containers.CNAContainer.CPEApplicability = nil
				want.Containers.CNAContainer.CPEApplicability = nil
			}

			res := resolveKernel(t, cve, "6.6.40")

			require.Equal(t, affectedness.OutcomeVersionRange, res.Outcome)
			assert.Equal(t, want, cve) // no changes after the processing
		})
	}
}

func TestUpstreamMixedBlocksUnsupportedEvidenceEscalates(t *testing.T) {
	t.Parallel()

	for _, forestFirst := range []bool{false, true} {
		for _, withApplicability := range []bool{false, true} {
			t.Run(
				fmt.Sprintf("forestFirst=%t/withApplicability=%t", forestFirst, withApplicability),
				func(t *testing.T) {
					t.Parallel()

					cve := mixedBlockCVE()
					container := &cve.Containers.CNAContainer
					container.Affected[0].Versions[1].Changes = []cve_v5.VersionStatusChange{
						{At: "6.6.50", Status: cve_v5.StatusUnaffected},
					}
					if forestFirst {
						container.Affected[0], container.Affected[1] = container.Affected[1], container.Affected[0]
					}
					if !withApplicability {
						container.CPEApplicability = nil
					}

					res := resolveKernel(t, cve, "6.6.40")

					assert.Equal(t, affectedness.OutcomeUndecided, res.Outcome, res.Why)
					assert.Equal(t, affectedness.BasisNoAuthority, res.Basis)
					assert.Nil(t, res.Range)
				},
			)
		}
	}
}

func TestUpstreamMixedBlocksIdentityMismatchEscalates(t *testing.T) {
	t.Parallel()

	for _, withApplicability := range []bool{false, true} {
		t.Run(fmt.Sprintf("withApplicability=%t", withApplicability), func(t *testing.T) {
			t.Parallel()

			cve := mixedBlockCVE()
			cve.Containers.CNAContainer.Affected[0].Product = "other-product"
			if !withApplicability {
				cve.Containers.CNAContainer.CPEApplicability = nil
			}

			res := resolveKernel(t, cve, "6.6.40")

			assert.Equal(t, affectedness.OutcomeUndecided, res.Outcome)
			assert.Equal(t, affectedness.BasisNoAuthority, res.Basis)
		})
	}
}

func TestUpstreamMixedBlocksEmptyContribution(t *testing.T) {
	t.Parallel()

	// Git identifiers provide no comparable evidence, and 6.6.40 predates the forest's introduction.
	cve := forestCVE(
		cve_v5.Affected{
			Vendor: "linux", Product: "linux", DefaultStatus: cve_v5.StatusUnaffected,
			Versions: []cve_v5.Version{
				{Version: "8df4bcdb0a42", LessThan: "e43cb36d4d78", Status: cve_v5.StatusAffected, VersionType: "git"},
			},
		},
		cve_v5.Affected{
			Vendor: "linux", Product: "linux", DefaultStatus: cve_v5.StatusAffected,
			Versions: []cve_v5.Version{
				{Version: "6.9", Status: cve_v5.StatusAffected},
				{Version: "0", LessThan: "6.9", Status: cve_v5.StatusUnaffected, VersionType: "semver"},
				{Version: "6.12.92", LessThanOrEqual: "6.12.*", Status: cve_v5.StatusUnaffected, VersionType: "semver"},
			},
		},
	)

	res := resolveKernel(t, cve, "6.6.40")

	assert.Equal(t, affectedness.OutcomeNotAffected, res.Outcome)
	assert.Equal(t, affectedness.AuthorityUpstream, res.Authority)
	assert.Equal(t, affectedness.BasisNotAffected, res.Basis)
	assert.Nil(t, res.Range)
}

func TestUpstreamOpenCPERespectsBranchFixes(t *testing.T) {
	t.Parallel()

	// The open-ended CPE interval overlaps the bounded CPE intervals, so the resolver
	// uses the affected blocks instead. Their branch-specific fixes determine the result.
	tests := []struct {
		name       string
		version    string
		vulnerable bool
	}{
		{name: "before 6.6 backport", version: "6.6.15", vulnerable: false},
		{name: "at 6.6 backport", version: "6.6.16", vulnerable: true},
		{name: "at 6.6 fix", version: "6.6.142", vulnerable: false},
		{name: "before 6.7 backport", version: "6.7.3", vulnerable: false},
		{name: "at 6.7 backport", version: "6.7.4", vulnerable: true},
		{name: "before 6.12 fix", version: "6.12.91", vulnerable: true},
		{name: "at 6.12 fix", version: "6.12.92", vulnerable: false},
		{name: "after 6.12 fix", version: "6.12.93", vulnerable: false},
		{name: "at 6.18 fix", version: "6.18.34", vulnerable: false},
		{name: "at 7.0 fix", version: "7.0.11", vulnerable: false},
		{name: "at catch-all fix", version: "7.1", vulnerable: false},
		{name: "after catch-all fix", version: "8.0", vulnerable: false},
	}

	// The position of the open-ended CPE must not change the result.
	for name, openFirst := range map[string]bool{"open first": true, "open last": false} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			for _, tc := range tests {
				t.Run(tc.name, func(t *testing.T) {
					t.Parallel()

					cve := orderedOpenBranchCVE(t, openFirst)

					res := resolveKernel(t, cve, tc.version)

					require.Equal(t, affectedness.OutcomeVersionRange, res.Outcome, res.Why)
					require.NotNil(t, res.Range)
					assert.Equal(t, affectedness.AuthorityUpstream, res.Authority)
					assert.Equal(t, affectedness.BasisUpstreamDerived, res.Basis)
					assert.Equal(t, "generic", res.Range.Scheme)
					assert.Equal(t, tc.version, res.CompareVersion)
					assert.Equal(t, tc.vulnerable, res.Range.Contains(res.CompareVersion))
				})
			}
		})
	}
}

func TestUpstreamOpenCPEOverlapWithoutBranchMapEscalates(t *testing.T) {
	t.Parallel()

	tests := map[string][]cve_v5.CPEMatch{
		"bounded and open": {
			{Vulnerable: true, VersionStartIncluding: "6.8", VersionEndExcluding: "6.12.92"},
			{Vulnerable: true, VersionStartIncluding: "6.7.4"},
		},
		"two open intervals": {
			{Vulnerable: true, VersionStartIncluding: "6.8"},
			{Vulnerable: true, VersionStartIncluding: "6.7.4"},
		},
		"shared inclusive endpoint": {
			{Vulnerable: true, VersionEndIncluding: "6.8"},
			{Vulnerable: true, VersionStartIncluding: "6.8"},
		},
		"universal and bounded": {
			{Vulnerable: true},
			{Vulnerable: true, VersionStartIncluding: "6.8", VersionEndExcluding: "6.12.92"},
		},
	}

	for name, matches := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			cve := &cve_v5.CVEV5{}
			cve.Containers.CNAContainer.CPEApplicability = []cve_v5.CPEApplicabilityStatement{
				{Nodes: []cve_v5.LogicalNode{{Operator: cve_v5.OperatorOr, CPEMatch: matches}}},
			}

			res := resolveKernel(t, cve, "6.12.93")

			assert.Equal(t, affectedness.OutcomeUndecided, res.Outcome)
			assert.Equal(t, affectedness.BasisNoAuthority, res.Basis)
			assert.Nil(t, res.Range)
		})
	}
}

func TestUpstreamOpenCPEAdjacentIntervalsCoverAllVersions(t *testing.T) {
	t.Parallel()

	tests := map[string][]cve_v5.CPEMatch{
		"exclusive upper meets inclusive lower": {
			{Vulnerable: true, VersionEndExcluding: "6.8"},
			{Vulnerable: true, VersionStartIncluding: "6.8"},
		},
		"inclusive upper meets exclusive lower": {
			{Vulnerable: true, VersionEndIncluding: "6.8"},
			{Vulnerable: true, VersionStartExcluding: "6.8"},
		},
	}

	for name, matches := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			cve := &cve_v5.CVEV5{}
			cve.Containers.CNAContainer.CPEApplicability = []cve_v5.CPEApplicabilityStatement{
				{Nodes: []cve_v5.LogicalNode{{Operator: cve_v5.OperatorOr, CPEMatch: matches}}},
			}

			for _, version := range []string{"6.7", "6.8", "6.12.93", "", "garbage"} {
				t.Run("version="+version, func(t *testing.T) {
					t.Parallel()

					assessUpstreamVersion(t, cve, version, assessment.ReleaseReasonAffectedEscalated)
				})
			}
		})
	}
}
