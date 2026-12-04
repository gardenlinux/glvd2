package releasestatus_test

import (
	"encoding/json"
	"testing"

	"github.com/gardenlinux/glvd2/internal/affectedness"
	"github.com/gardenlinux/glvd2/internal/assessment"
	"github.com/gardenlinux/glvd2/internal/gardenlinux/pkgbuild"
	"github.com/gardenlinux/glvd2/internal/releasestatus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAssessProvenanceOverride(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		outcome   affectedness.Outcome
		authority affectedness.Authority
		basis     affectedness.Basis
		reason    assessment.ReleaseStatusReason
	}{
		{
			outcome: affectedness.OutcomeFixed, authority: affectedness.AuthorityPkgBuild,
			basis: affectedness.BasisFixEvidence, reason: assessment.ReleaseReasonVersionFixed,
		},
		{
			outcome: affectedness.OutcomeNotAffected, authority: affectedness.AuthorityUpstream,
			basis: affectedness.BasisNotAffected, reason: assessment.ReleaseReasonDeclaredNotAffected,
		},
		{
			outcome: affectedness.OutcomeVersionRange, authority: affectedness.AuthorityUpstream,
			basis: affectedness.BasisUpstreamDerived, reason: assessment.ReleaseReasonVersionFixed,
		},
		{
			outcome: affectedness.OutcomeUndecided, authority: affectedness.AuthorityNone,
			basis: affectedness.BasisNoAuthority, reason: assessment.ReleaseReasonUnknownEscalated,
		},
	} {
		t.Run(string(tc.outcome), func(t *testing.T) {
			t.Parallel()

			result := affectedness.Result{
				Outcome:    tc.outcome,
				Authority:  tc.authority,
				Basis:      tc.basis,
				Why:        "CVE evidence",
				Provenance: pkgbuild.ProvenanceBuiltFromUpstream,
				ProvenanceOverride: &pkgbuild.ProvenanceOverride{
					Automatic: pkgbuild.AutomaticProvenanceDecision{Provenance: pkgbuild.ProvenanceUnknown},
					Configured: pkgbuild.ConfiguredProvenanceOverride{
						Provenance: pkgbuild.ProvenanceBuiltFromUpstream, Reason: "Branch policy",
					},
				},
			}
			if tc.outcome == affectedness.OutcomeVersionRange {
				result.Range = mustRange(t, "vers:generic/>=4.17|<6.18.60")
				result.CompareVersion = "6.18.65"
			}

			got := releasestatus.Assess(releasestatus.Input{Releases: []releasestatus.ReleaseInput{{
				Release: "2150.0", Packages: []releasestatus.PackageInput{{
					SourcePURL: "pkg:deb/gardenlinux/linux", ShippedVersion: "6.18.65-1gl0~bp2150", Affectedness: result,
				}},
			}}})["2150.0"].Auto.Packages["pkg:deb/gardenlinux/linux"]

			assert.Equal(t, tc.reason, got.Reason)
			assert.Equal(t, string(tc.authority), got.Authority)
			assert.Equal(t, string(tc.basis), got.Basis)
			assert.Equal(t, result.Why, got.BasisWhy)
			assert.Equal(
				t,
				&assessment.ProvenanceOverride{
					Automatic: assessment.AutomaticProvenanceDecision{Provenance: "unknown"},
					Configured: assessment.ConfiguredProvenanceOverride{
						Provenance: "built-from-upstream",
						Reason:     "Branch policy",
					},
				},
				got.ProvenanceOverride,
			)

			data, err := json.Marshal(got)
			require.NoError(t, err)
			assert.Contains(
				t,
				string(data),
				`"provenance_override":{"automatic":{"provenance":"unknown"},`+
					`"configured":{"provenance":"built-from-upstream","reason":"Branch policy"}}`,
			)

			var restored assessment.PackageStatus
			require.NoError(t, json.Unmarshal(data, &restored))
			assert.Equal(t, got, restored)

			result.ProvenanceOverride.Configured.Reason = "changed elsewhere"
			assert.Equal(t, "Branch policy", got.ProvenanceOverride.Configured.Reason)
		})
	}
}
