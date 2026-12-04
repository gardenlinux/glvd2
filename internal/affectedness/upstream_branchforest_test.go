package affectedness_test

import (
	"fmt"
	"testing"

	"github.com/gardenlinux/glvd2/internal/affectedness"
	"github.com/gardenlinux/glvd2/internal/model/cve_v5"
	"github.com/git-pkgs/vers"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestUpstreamBranchForestVersionSelection(t *testing.T) {
	t.Parallel()

	cve := kernelForestCVE()

	tests := []struct {
		name      string
		version   string
		outcome   affectedness.Outcome
		authority affectedness.Authority
		basis     affectedness.Basis
		wantRange string
		extra     func(t *testing.T, res affectedness.Result)
	}{
		{
			name:      "listed branch uses branch-specific fix",
			version:   "6.6.30",
			outcome:   affectedness.OutcomeVersionRange,
			authority: affectedness.AuthorityUpstream,
			basis:     affectedness.BasisUpstreamDerived,
			wantRange: "vers:generic/>=4.17|<6.6.34",
		},
		{
			name:      "version at or above branch fix falls outside range",
			version:   "6.6.40",
			outcome:   affectedness.OutcomeVersionRange,
			authority: affectedness.AuthorityUpstream,
			basis:     affectedness.BasisUpstreamDerived,
			wantRange: "vers:generic/>=4.17|<6.6.34",
			extra: func(t *testing.T, res affectedness.Result) {
				t.Helper()
				assert.False(t, res.Range.Contains(res.CompareVersion))
			},
		},
		{
			name:      "below introduction point is not affected",
			version:   "3.16.80",
			outcome:   affectedness.OutcomeNotAffected,
			authority: affectedness.AuthorityUpstream,
			basis:     affectedness.BasisNotAffected,
		},
		{
			name:      "non-semver version cannot be assigned to a branch",
			version:   "20240115",
			outcome:   affectedness.OutcomeUndecided,
			authority: affectedness.AuthorityNone,
			basis:     affectedness.BasisNoAuthority,
		},
		{
			name:      "version above all listed branches uses catch-all fix",
			version:   "6.8.5",
			outcome:   affectedness.OutcomeVersionRange,
			authority: affectedness.AuthorityUpstream,
			basis:     affectedness.BasisUpstreamDerived,
			wantRange: "vers:generic/>=4.17|<6.10",
		},
		{
			name:      "version in gap between branches has no fix",
			version:   "5.4.270",
			outcome:   affectedness.OutcomeAffectedNoRange,
			authority: affectedness.AuthorityUpstream,
			basis:     affectedness.BasisUpstreamUnfixed,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			res := resolveKernel(t, cve, tt.version)

			assert.Equal(t, tt.outcome, res.Outcome)
			assert.Equal(t, tt.authority, res.Authority)
			assert.Equal(t, tt.basis, res.Basis)

			if tt.wantRange != "" {
				require.NotNil(t, res.Range)
				assert.Equal(t, tt.wantRange, vers.ToVersString(res.Range, "generic"))
				assert.Equal(t, tt.version, res.CompareVersion)
			}
			if tt.extra != nil {
				tt.extra(t, res)
			}
		})
	}
}

func TestUpstreamBranchForestGitInAffectedBlockIgnored(t *testing.T) {
	t.Parallel()

	// Git identifiers do not invalidate the comparable versions in the same block.
	cve := &cve_v5.CVEV5{}
	cve.Containers.CNAContainer.Affected = []cve_v5.Affected{
		{DefaultStatus: cve_v5.StatusAffected, Versions: []cve_v5.Version{
			{Version: "4.17", Status: cve_v5.StatusAffected},
			{Version: "0", LessThan: "4.17", Status: cve_v5.StatusUnaffected, VersionType: "semver"},
			{Version: "6.6.34", LessThanOrEqual: "6.6.*", Status: cve_v5.StatusUnaffected, VersionType: "semver"},
			{Version: "a043fbab", LessThan: "92deed4a", Status: cve_v5.StatusAffected, VersionType: "git"},
		}},
	}

	res := resolveKernel(t, cve, "6.6.30")

	require.Equal(t, affectedness.OutcomeVersionRange, res.Outcome)

	assert.Equal(t, affectedness.BasisUpstreamDerived, res.Basis)
	assert.Equal(t, "vers:generic/>=4.17|<6.6.34", vers.ToVersString(res.Range, "generic"))
}

func TestUpstreamBranchForestGitOnlyBlockIgnored(t *testing.T) {
	t.Parallel()

	// A git-only representation contributes no version interval or default status.
	cve := &cve_v5.CVEV5{}
	cve.Containers.CNAContainer.Affected = []cve_v5.Affected{
		{DefaultStatus: cve_v5.StatusAffected, Versions: []cve_v5.Version{
			{Version: "a043fbab", LessThan: "92deed4a", Status: cve_v5.StatusAffected, VersionType: "git"},
		}},
		{DefaultStatus: cve_v5.StatusAffected, Versions: []cve_v5.Version{
			{Version: "4.17", Status: cve_v5.StatusAffected},
			{Version: "0", LessThan: "4.17", Status: cve_v5.StatusUnaffected, VersionType: "semver"},
			{Version: "6.6.34", LessThanOrEqual: "6.6.*", Status: cve_v5.StatusUnaffected, VersionType: "semver"},
		}},
	}

	res := resolveKernel(t, cve, "6.6.30")

	require.Equal(t, affectedness.OutcomeVersionRange, res.Outcome)

	assert.Equal(t, affectedness.AuthorityUpstream, res.Authority)
	assert.Equal(t, "vers:generic/>=4.17|<6.6.34", vers.ToVersString(res.Range, "generic"))
	assert.Equal(t, "6.6.30", res.CompareVersion)
}

func TestUpstreamBranchForestTwoValidForestsUnion(t *testing.T) {
	t.Parallel()

	// Same-identity forests contribute independently after selecting the shipped branch.
	cve := &cve_v5.CVEV5{}
	cve.Containers.CNAContainer.Affected = []cve_v5.Affected{
		{DefaultStatus: cve_v5.StatusAffected, Versions: []cve_v5.Version{
			{Version: "4.17", Status: cve_v5.StatusAffected},
			{Version: "6.6.34", LessThanOrEqual: "6.6.*", Status: cve_v5.StatusUnaffected, VersionType: "semver"},
		}},
		{DefaultStatus: cve_v5.StatusAffected, Versions: []cve_v5.Version{
			{Version: "4.17", Status: cve_v5.StatusAffected},
			{Version: "6.6.40", LessThanOrEqual: "6.6.*", Status: cve_v5.StatusUnaffected, VersionType: "semver"},
		}},
	}
	for _, version := range []string{"6.6.30", "6.6.35", "6.6.40"} {
		t.Run(version, func(t *testing.T) {
			t.Parallel()

			res := resolveKernel(t, cve, version)

			require.Equal(t, affectedness.OutcomeVersionRange, res.Outcome)

			assert.Equal(t, affectedness.BasisUpstreamDerived, res.Basis)
			assert.Equal(t, "vers:generic/>=4.17|<6.6.40", vers.ToVersString(res.Range, "generic"))
			assert.Equal(t, version != "6.6.40", res.Range.Contains(res.CompareVersion))
		})
	}
}

func TestUpstreamBranchForestStatusMismatchRejected(t *testing.T) {
	t.Parallel()

	// Each row keeps the branch-map geometry but flips one item's status to contradict
	// the role its shape implies. The object is malformed and, being the only object,
	// resolution escalates rather than trusting the inverted meaning.
	tests := map[string]cve_v5.Version{
		"branch cutoff must be unaffected": {
			Version: "6.6.34", LessThanOrEqual: "6.6.*", Status: cve_v5.StatusAffected, VersionType: "semver",
		},
		"catch-all must be unaffected": {
			Version: "6.10", LessThanOrEqual: "*", Status: cve_v5.StatusAffected, VersionType: "semver",
		},
		"introduced lower bound must be unaffected": {
			Version: "0", LessThan: "4.17", Status: cve_v5.StatusAffected, VersionType: "semver",
		},
		"bare introduced point must be affected": {
			Version: "4.17", Status: cve_v5.StatusUnaffected,
		},
	}
	for name, bad := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			cve := forestCVE(forestBlock(
				cve_v5.Version{Version: "4.17", Status: cve_v5.StatusAffected},
				bad,
			))

			res := resolveKernel(t, cve, "6.6.30")

			assert.Equal(t, affectedness.OutcomeUndecided, res.Outcome)
			assert.Equal(t, affectedness.BasisNoAuthority, res.Basis)
		})
	}
}

func TestUpstreamBranchForestNonSemverBarePointRejected(t *testing.T) {
	t.Parallel()

	// A bare affected point whose version is a commit hash rather than a comparable
	// version is rejected even though its versionType is not "git", so the object is
	// malformed and resolution escalates.
	cve := forestCVE(forestBlock(
		cve_v5.Version{Version: "a043fbab", Status: cve_v5.StatusAffected, VersionType: "original_commit_for_fix"},
		cve_v5.Version{
			Version:         "6.6.34",
			LessThanOrEqual: "6.6.*",
			Status:          cve_v5.StatusUnaffected,
			VersionType:     "semver",
		},
	))

	res := resolveKernel(t, cve, "6.6.30")

	assert.Equal(t, affectedness.OutcomeUndecided, res.Outcome)
	assert.Equal(t, affectedness.BasisNoAuthority, res.Basis)
}

func TestUpstreamBranchForestMalformedCutoffRejected(t *testing.T) {
	t.Parallel()

	// A lessThanOrEqual with a .* suffix that is not exactly major.minor.* is not a branch cutoff.
	tests := map[string]string{
		"major only":        "6.*",
		"too many segments": "6.6.6.*",
		"non-numeric":       "foo.*",
	}
	for name, cutoff := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			cve := forestCVE(forestBlock(
				cve_v5.Version{Version: "4.17", Status: cve_v5.StatusAffected},
				cve_v5.Version{
					Version: "6.6.34", LessThanOrEqual: cutoff,
					Status: cve_v5.StatusUnaffected, VersionType: "semver",
				},
			))

			res := resolveKernel(t, cve, "6.6.30")

			assert.Equal(t, affectedness.OutcomeUndecided, res.Outcome)
			assert.Equal(t, affectedness.BasisNoAuthority, res.Basis)
		})
	}
}

func TestUpstreamBranchForestFixOutsideBranchRejected(t *testing.T) {
	t.Parallel()

	// The fixed-at version (6.1.5) does not belong to the branch it closes off (6.6),
	// so the cutoff is incoherent, the object is malformed and resolution escalates.
	cve := forestCVE(forestBlock(
		cve_v5.Version{Version: "4.17", Status: cve_v5.StatusAffected},
		cve_v5.Version{
			Version:         "6.1.5",
			LessThanOrEqual: "6.6.*",
			Status:          cve_v5.StatusUnaffected,
			VersionType:     "semver",
		},
	))

	res := resolveKernel(t, cve, "6.6.30")

	assert.Equal(t, affectedness.OutcomeUndecided, res.Outcome)
	assert.Equal(t, affectedness.BasisNoAuthority, res.Basis)
}

func TestUpstreamBranchForestStatusMismatchNotMaskedByValidBlock(t *testing.T) {
	t.Parallel()

	// Unsupported version evidence cannot be discarded in favor of another readable block.
	blocks := []cve_v5.Affected{
		forestBlock(
			cve_v5.Version{Version: "4.17", Status: cve_v5.StatusAffected},
			cve_v5.Version{
				Version:         "6.6.34",
				LessThanOrEqual: "6.6.*",
				Status:          cve_v5.StatusAffected,
				VersionType:     "semver",
			},
		),
		forestBlock(
			cve_v5.Version{Version: "4.17", Status: cve_v5.StatusAffected},
			cve_v5.Version{Version: "0", LessThan: "4.17", Status: cve_v5.StatusUnaffected, VersionType: "semver"},
			cve_v5.Version{
				Version:         "6.6.34",
				LessThanOrEqual: "6.6.*",
				Status:          cve_v5.StatusUnaffected,
				VersionType:     "semver",
			},
		),
	}
	for _, forestFirst := range []bool{false, true} {
		t.Run(fmt.Sprintf("forestFirst=%t", forestFirst), func(t *testing.T) {
			t.Parallel()

			cve := forestCVE(blocks[0], blocks[1])
			if forestFirst {
				entries := cve.Containers.CNAContainer.Affected
				entries[0], entries[1] = entries[1], entries[0]
			}

			res := resolveKernel(t, cve, "6.6.30")

			assert.Equal(t, affectedness.OutcomeUndecided, res.Outcome)
			assert.Equal(t, affectedness.BasisNoAuthority, res.Basis)
			assert.Nil(t, res.Range)
		})
	}
}

func TestUpstreamBranchForestUnsupportedBoundsEscalate(t *testing.T) {
	t.Parallel()

	tests := map[string]cve_v5.Version{
		"status change": {
			Version: "6.6.34", LessThanOrEqual: "6.6.*", Status: cve_v5.StatusUnaffected,
			Changes: []cve_v5.VersionStatusChange{{At: "6.6.40", Status: cve_v5.StatusAffected}},
		},
		"conflicting bound fields": {
			Version: "6.6.34", LessThan: "6.6.50", LessThanOrEqual: "6.6.*", Status: cve_v5.StatusUnaffected,
		},
	}
	for name, ver := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			cve := forestCVE(forestBlock(
				cve_v5.Version{Version: "4.17", Status: cve_v5.StatusAffected},
				ver,
			))

			res := resolveKernel(t, cve, "6.6.41")

			assert.Equal(t, affectedness.OutcomeUndecided, res.Outcome)
			assert.Equal(t, affectedness.BasisNoAuthority, res.Basis)
			assert.Nil(t, res.Range)
		})
	}
}

func TestUpstreamBranchForestPatchLevelIntroduction(t *testing.T) {
	t.Parallel()

	for _, version := range []string{"6.6.31", "6.6.32", "6.6.40", "6.6.142"} {
		t.Run(version, func(t *testing.T) {
			t.Parallel()

			cve := forestCVE(forestBlock(
				cve_v5.Version{
					Version:     "0",
					LessThan:    "6.6.32",
					Status:      cve_v5.StatusUnaffected,
					VersionType: "semver",
				},
				cve_v5.Version{
					Version:         "6.6.142",
					LessThanOrEqual: "6.6.*",
					Status:          cve_v5.StatusUnaffected,
					VersionType:     "semver",
				},
			))

			res := resolveKernel(t, cve, version)

			if version == "6.6.31" {
				assert.Equal(t, affectedness.OutcomeNotAffected, res.Outcome)
				assert.Nil(t, res.Range)
				return
			}
			require.Equal(t, affectedness.OutcomeVersionRange, res.Outcome)
			assert.Equal(t, "vers:generic/>=6.6.32|<6.6.142", vers.ToVersString(res.Range, "generic"))
			assert.Equal(t, version != "6.6.142", res.Range.Contains(res.CompareVersion))
		})
	}
}

func TestUpstreamBranchForestBareBelowFloorRejected(t *testing.T) {
	t.Parallel()

	// The bare affected point (4.10) sits inside the unaffected floor [0, 4.17), so the
	// same version is asserted affected and unaffected. The object is malformed and
	// resolution escalates.
	cve := forestCVE(forestBlock(
		cve_v5.Version{Version: "4.10", Status: cve_v5.StatusAffected},
		cve_v5.Version{Version: "0", LessThan: "4.17", Status: cve_v5.StatusUnaffected, VersionType: "semver"},
		cve_v5.Version{
			Version:         "6.6.34",
			LessThanOrEqual: "6.6.*",
			Status:          cve_v5.StatusUnaffected,
			VersionType:     "semver",
		},
	))

	res := resolveKernel(t, cve, "6.6.30")

	assert.Equal(t, affectedness.OutcomeUndecided, res.Outcome)
	assert.Equal(t, affectedness.BasisNoAuthority, res.Basis)
}

func TestUpstreamBranchForestBareAboveFloorPrefersFloor(t *testing.T) {
	t.Parallel()

	// A bare affected point (4.20) above the unaffected floor [0, 4.17) is redundant;
	// the floor is the authoritative introduction point. A 4.18 branch therefore sits
	// at/above introduction (4.17) and, lacking a listed fix below the lowest branch,
	// is affected - which it would not be if the bare 4.20 had won.
	cve := forestCVE(forestBlock(
		cve_v5.Version{Version: "4.20", Status: cve_v5.StatusAffected},
		cve_v5.Version{Version: "0", LessThan: "4.17", Status: cve_v5.StatusUnaffected, VersionType: "semver"},
		cve_v5.Version{
			Version:         "6.6.34",
			LessThanOrEqual: "6.6.*",
			Status:          cve_v5.StatusUnaffected,
			VersionType:     "semver",
		},
	))

	res := resolveKernel(t, cve, "4.18.5")

	assert.Equal(t, affectedness.OutcomeAffectedNoRange, res.Outcome)
	assert.Equal(t, affectedness.AuthorityUpstream, res.Authority)
	assert.Equal(t, affectedness.BasisUpstreamUnfixed, res.Basis)
}
