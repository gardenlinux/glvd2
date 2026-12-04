package affectedness_test

import (
	"testing"

	"github.com/gardenlinux/glvd2/internal/affectedness"
	"github.com/gardenlinux/glvd2/internal/debsectracker"
	"github.com/gardenlinux/glvd2/internal/gardenlinux/pkgbuild"
	"github.com/gardenlinux/glvd2/internal/model/cve_v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type countingVerdicts struct {
	fakeVerdicts

	calls int
}

func (v *countingVerdicts) Lookup(cve, source string) (debsectracker.Verdict, error) {
	v.calls++

	return v.fakeVerdicts.Lookup(cve, source)
}

func overrideKernelCVE() *cve_v5.CVEV5 {
	cve := &cve_v5.CVEV5{}
	cve.Containers.CNAContainer.Affected = []cve_v5.Affected{{
		DefaultStatus: cve_v5.StatusAffected,
		Versions: []cve_v5.Version{
			{Version: "4.17", Status: cve_v5.StatusAffected},
			{Version: "0", LessThan: "4.17", Status: cve_v5.StatusUnaffected, VersionType: "semver"},
			{Version: "6.12.100", LessThanOrEqual: "6.12.*", Status: cve_v5.StatusUnaffected, VersionType: "semver"},
			{Version: "6.18.60", LessThanOrEqual: "6.18.*", Status: cve_v5.StatusUnaffected, VersionType: "semver"},
			{Version: "6.19", LessThanOrEqual: "*", Status: cve_v5.StatusUnaffected, VersionType: "semver"},
		},
	}}

	return cve
}

func TestResolveProvenanceOverride(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name         string
		upstream     string
		shipped      string
		patched      bool
		packageCount int
		noSignal     bool
		ambiguous    bool
		outcome      affectedness.Outcome
		authority    affectedness.Authority
		wantRange    string
	}{
		{
			name: "6.12 branch fixed before sid", upstream: "6.12.119", shipped: "6.12.119-1gl15~bp1877",
			outcome: affectedness.OutcomeVersionRange, authority: affectedness.AuthorityUpstream, wantRange: "[4.17,6.12.100)",
		},
		{
			name: "6.18 branch fixed before sid", upstream: "6.18.65", shipped: "6.18.65-1gl0~bp2150",
			outcome: affectedness.OutcomeVersionRange, authority: affectedness.AuthorityUpstream, wantRange: "[4.17,6.18.60)",
		},
		{
			name: "build patch wins without version", patched: true,
			outcome: affectedness.OutcomeFixed, authority: affectedness.AuthorityPkgBuild,
		},
		{name: "missing version", shipped: "6.12.119-1gl15~bp1877", outcome: affectedness.OutcomeUndecided},
		{name: "invalid version", upstream: "garbage", outcome: affectedness.OutcomeUndecided},
		{name: "ambiguous attribution", upstream: "6.18.65", packageCount: 2, outcome: affectedness.OutcomeUndecided},
		{name: "ambiguous upstream", upstream: "6.18.65", ambiguous: true, outcome: affectedness.OutcomeUndecided},
		{name: "no upstream evidence", noSignal: true, outcome: affectedness.OutcomeUndecided},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			a := pkgbuild.Analysis{
				Provenance: pkgbuild.ProvenanceBuiltFromUpstream,
				ProvenanceOverride: &pkgbuild.ProvenanceOverride{
					Automatic: pkgbuild.AutomaticProvenanceDecision{Provenance: pkgbuild.ProvenanceUnknown},
					Configured: pkgbuild.ConfiguredProvenanceOverride{
						Provenance: pkgbuild.ProvenanceBuiltFromUpstream, Reason: "Kernel policy",
					},
				},
				Signals: pkgbuild.BuildSignals{UpstreamVersion: tc.upstream},
			}
			if tc.patched {
				a.FixedCVEs = []pkgbuild.FixedCVE{{ID: testCVE, Kind: pkgbuild.EvidenceKindPatchFilename}}
			}

			cve := overrideKernelCVE()
			if tc.noSignal {
				cve = nil
			} else if tc.ambiguous {
				cve.Containers.CNAContainer.Affected[0].Versions[2].Version = "6.1.5"
			}

			verdicts := &countingVerdicts{fakeVerdicts: fakeVerdicts{
				verdict:      debsectracker.Verdict{Reason: debsectracker.ReasonFixed, FixedVersion: "6.19-1"},
				packageCount: tc.packageCount,
			}}
			s := affectedness.NewResolver(
				fakeBuilds{analyses: map[string]pkgbuild.Analysis{"linux\x00" + tc.shipped: a}},
				verdicts,
			)
			got, err := s.Resolve(t.Context(), affectedness.Request{
				CVEID: testCVE, SourcePURL: "pkg:deb/gardenlinux/linux", ShippedVersion: tc.shipped, CVE: cve,
			})
			require.NoError(t, err)
			assert.Zero(t, verdicts.calls)

			assert.Equal(t, tc.outcome, got.Outcome)
			assert.Equal(t, tc.authority, got.Authority)
			assert.Equal(t, a.Provenance, got.Provenance)
			assert.Equal(t, a.ProvenanceOverride, got.ProvenanceOverride)
			if tc.wantRange != "" {
				require.NotNil(t, got.Range)
				assert.Equal(t, tc.wantRange, got.Range.String())
				assert.Equal(t, tc.upstream, got.CompareVersion)
				assert.False(t, got.Range.Contains(got.CompareVersion))
			}

			if tc.noSignal {
				assert.NotContains(t, got.Why, "Debian verdict")
			}
		})
	}
}

func TestResolveNonOverriddenDebianLineageStillUsesDebian(t *testing.T) {
	t.Parallel()

	verdicts := &countingVerdicts{fakeVerdicts: fakeVerdicts{
		verdict: debsectracker.Verdict{Reason: debsectracker.ReasonFixed, FixedVersion: "6.19-1"},
	}}
	a := pkgbuild.Analysis{Provenance: pkgbuild.ProvenancePatchedFromDebian}
	s := affectedness.NewResolver(
		fakeBuilds{analyses: map[string]pkgbuild.Analysis{"linux\x006.12.119-1": a}},
		verdicts,
	)
	got, err := s.Resolve(t.Context(), affectedness.Request{
		CVEID: testCVE, SourcePURL: "pkg:deb/debian/linux", ShippedVersion: "6.12.119-1", CVE: overrideKernelCVE(),
	})
	require.NoError(t, err)

	assert.Equal(t, 1, verdicts.calls)
	assert.Equal(t, affectedness.AuthorityDebian, got.Authority)
	require.NotNil(t, got.Range)

	assert.True(t, got.Range.Contains(got.CompareVersion))
	assert.Nil(t, got.ProvenanceOverride)
}
