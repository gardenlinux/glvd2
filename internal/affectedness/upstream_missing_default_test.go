package affectedness_test

import (
	"encoding/json"
	"os"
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

func TestUpstreamMissingDefault(t *testing.T) {
	t.Parallel()

	data, err := os.ReadFile("testdata/CVE-2023-7104.json")
	require.NoError(t, err)

	var cve cve_v5.CVEV5
	require.NoError(t, json.Unmarshal(data, &cve))
	require.Len(t, cve.Containers.CNAContainer.Affected, 1)
	require.Empty(t, cve.Containers.CNAContainer.Affected[0].DefaultStatus)

	// Without defaultStatus, unlisted versions are unknown, not unaffected.
	// Bare affected versions are exact points, not entire minor release lines.
	// Generic comparison treats 3.40.0 as equal to 3.40, but not 3.40.1.
	tests := []struct {
		name    string
		version string
		outcome affectedness.Outcome
		reason  assessment.ReleaseStatusReason
	}{
		{
			name: "listed affected version", version: "3.40-1",
			outcome: affectedness.OutcomeVersionRange, reason: assessment.ReleaseReasonVersionVulnerable,
		},
		{
			name: "equivalent affected version", version: "3.40.0-1",
			outcome: affectedness.OutcomeVersionRange, reason: assessment.ReleaseReasonVersionVulnerable,
		},
		{
			name: "unlisted patch version", version: "3.40.1-2",
			outcome: affectedness.OutcomeUndecided, reason: assessment.ReleaseReasonUnknownEscalated,
		},
		{
			name: "version beyond listed versions", version: "3.44.0-1",
			outcome: affectedness.OutcomeUndecided, reason: assessment.ReleaseReasonUnknownEscalated,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			const source = "pkg:deb/debian/sqlite3"
			builds := fakeBuilds{analyses: map[string]pkgbuild.Analysis{
				"sqlite3\x00" + tt.version: {
					PkgName: "sqlite3", Version: tt.version, Provenance: pkgbuild.ProvenanceTakenFromTesting,
				},
			}}
			s := affectedness.NewResolver(builds, fakeVerdicts{
				verdict: debsectracker.Verdict{Reason: debsectracker.ReasonNoEntry}, packageCount: 1,
			})

			res, resolveErr := s.Resolve(t.Context(), affectedness.Request{
				CVEID: cve.Metadata.ID, SourcePURL: source, ShippedVersion: tt.version, CVE: &cve,
			})
			require.NoError(t, resolveErr)
			require.Equal(t, tt.outcome, res.Outcome, res.Why)

			decisions := releasestatus.Assess(releasestatus.Input{
				Releases: []releasestatus.ReleaseInput{{
					Release: "test",
					Packages: []releasestatus.PackageInput{{
						SourcePURL: source, ShippedVersion: tt.version, Affectedness: res,
					}},
				}},
			})

			ps := decisions["test"].Auto.Packages[source]
			assert.Equal(t, tt.reason, ps.Reason)
			assert.Equal(t, tt.reason.NeedsEscalation(), ps.Reason.NeedsEscalation())
			if tt.outcome == affectedness.OutcomeUndecided {
				assert.Nil(t, res.Range)
			}
		})
	}
}
