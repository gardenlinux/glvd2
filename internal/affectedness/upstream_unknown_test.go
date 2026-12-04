package affectedness_test

import (
	"testing"

	"github.com/gardenlinux/glvd2/internal/assessment"
	"github.com/gardenlinux/glvd2/internal/debsectracker"
	"github.com/gardenlinux/glvd2/internal/gardenlinux/pkgbuild"
	"github.com/gardenlinux/glvd2/internal/model/cve_v5"
	"github.com/gardenlinux/glvd2/internal/releasestatus"
	"github.com/stretchr/testify/assert"
)

func TestUpstreamUnknownDefault(t *testing.T) {
	t.Parallel()

	bounded := cve_v5.Affected{
		DefaultStatus: cve_v5.StatusUnknown,
		Versions: []cve_v5.Version{
			{Version: "4.0", LessThanOrEqual: "6.1.6", Status: cve_v5.StatusAffected, VersionType: "semver"},
		},
	}

	open := cve_v5.Affected{
		DefaultStatus: cve_v5.StatusUnknown,
		Versions: []cve_v5.Version{
			{Version: "7.0", LessThan: "*", Status: cve_v5.StatusAffected, VersionType: "semver"},
		},
	}

	empty := cve_v5.Affected{DefaultStatus: cve_v5.StatusUnknown}

	gitOnly := cve_v5.Affected{
		DefaultStatus: cve_v5.StatusUnknown,
		Versions: []cve_v5.Version{
			{Version: "a043fbab", LessThan: "92deed4a", Status: cve_v5.StatusAffected, VersionType: "git"},
		},
	}

	known := cve_v5.Affected{DefaultStatus: cve_v5.StatusUnaffected, Versions: bounded.Versions}

	branch := forestBlock(
		cve_v5.Version{Version: "0", LessThan: "4.0", Status: cve_v5.StatusUnaffected},
		cve_v5.Version{Version: "6.1.7", LessThanOrEqual: "6.1.*", Status: cve_v5.StatusUnaffected},
	)

	universal := cve_v5.Affected{
		DefaultStatus: cve_v5.StatusUnknown,
		Versions: []cve_v5.Version{
			{Version: "0", LessThan: "*", Status: cve_v5.StatusAffected},
		},
	}

	tests := []struct {
		name    string
		blocks  []cve_v5.Affected
		version string
		reason  assessment.ReleaseStatusReason
	}{
		{
			name: "below lower bound", blocks: []cve_v5.Affected{bounded}, version: "3.9",
			reason: assessment.ReleaseReasonUnknownEscalated,
		},
		{
			name: "at lower bound", blocks: []cve_v5.Affected{bounded}, version: "4.0",
			reason: assessment.ReleaseReasonVersionVulnerable,
		},
		{
			name: "inside interval", blocks: []cve_v5.Affected{bounded}, version: "5.0",
			reason: assessment.ReleaseReasonVersionVulnerable,
		},
		{
			name: "at upper bound", blocks: []cve_v5.Affected{bounded}, version: "6.1.6",
			reason: assessment.ReleaseReasonVersionVulnerable,
		},
		{
			name: "above upper bound", blocks: []cve_v5.Affected{bounded}, version: "6.1.7",
			reason: assessment.ReleaseReasonUnknownEscalated,
		},
		{
			name: "missing comparison version", blocks: []cve_v5.Affected{bounded},
			reason: assessment.ReleaseReasonUnknownEscalated,
		},
		{
			name: "invalid comparison version", blocks: []cve_v5.Affected{bounded}, version: "garbage",
			reason: assessment.ReleaseReasonUnknownEscalated,
		},
		{
			name: "below open interval", blocks: []cve_v5.Affected{open}, version: "6.9",
			reason: assessment.ReleaseReasonUnknownEscalated,
		},
		{
			name: "at open interval lower bound", blocks: []cve_v5.Affected{open}, version: "7.0",
			reason: assessment.ReleaseReasonAffectedEscalated,
		},
		{
			name: "open interval with missing comparison version", blocks: []cve_v5.Affected{open},
			reason: assessment.ReleaseReasonUnknownEscalated,
		},
		{
			name: "open interval with invalid comparison version", blocks: []cve_v5.Affected{open}, version: "garbage",
			reason: assessment.ReleaseReasonUnknownEscalated,
		},
		{
			name: "gap between bounded and open intervals", blocks: []cve_v5.Affected{bounded, open}, version: "6.5",
			reason: assessment.ReleaseReasonUnknownEscalated,
		},
		{
			name:    "empty unknown block does not clear outside known interval",
			blocks:  []cve_v5.Affected{empty, known},
			version: "6.1.7",
			reason:  assessment.ReleaseReasonUnknownEscalated,
		},
		{
			name:    "git only unknown block does not clear outside known interval",
			blocks:  []cve_v5.Affected{known, gitOnly},
			version: "6.1.7",
			reason:  assessment.ReleaseReasonUnknownEscalated,
		},
		{
			name:    "known affected interval survives empty unknown block",
			blocks:  []cve_v5.Affected{known, empty},
			version: "5.0",
			reason:  assessment.ReleaseReasonVersionVulnerable,
		},
		{
			name:    "unknown block prevents branch fix from clearing package",
			blocks:  []cve_v5.Affected{branch, empty},
			version: "6.1.7",
			reason:  assessment.ReleaseReasonUnknownEscalated,
		},
		{
			name:    "unknown block prevents pre introduction clearance",
			blocks:  []cve_v5.Affected{empty, branch},
			version: "3.9",
			reason:  assessment.ReleaseReasonUnknownEscalated,
		},
		{
			name:    "vulnerable branch survives unknown block",
			blocks:  []cve_v5.Affected{branch, empty},
			version: "6.1.6",
			reason:  assessment.ReleaseReasonVersionVulnerable,
		},
		{
			name: "universal affected interval needs no comparison version", blocks: []cve_v5.Affected{universal},
			reason: assessment.ReleaseReasonAffectedEscalated,
		},
		{
			name:    "known unaffected baseline before introduction uses fixed",
			blocks:  []cve_v5.Affected{known},
			version: "3.9",
			reason:  assessment.ReleaseReasonVersionFixed,
		},
		{
			name: "known unaffected baseline unchanged", blocks: []cve_v5.Affected{known}, version: "6.1.7",
			reason: assessment.ReleaseReasonVersionFixed,
		},
		{
			name: "known branch fix unchanged", blocks: []cve_v5.Affected{branch}, version: "6.1.7",
			reason: assessment.ReleaseReasonVersionFixed,
		},
	}

	for _, tt := range tests {
		for defaultName, defaultStatus := range map[string]cve_v5.VersionStatusType{
			"explicit unknown": cve_v5.StatusUnknown,
			"omitted":          "",
		} {
			t.Run(defaultName+"/"+tt.name, func(t *testing.T) {
				t.Parallel()

				blocks := append([]cve_v5.Affected(nil), tt.blocks...)
				for i := range blocks {
					if blocks[i].DefaultStatus == cve_v5.StatusUnknown {
						blocks[i].DefaultStatus = defaultStatus
					}
				}

				cve := forestCVE(blocks...)
				a := analysis(pkgbuild.ProvenanceBuiltFromUpstream)
				a.Signals.UpstreamVersion = tt.version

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
				assert.Equal(t, tt.reason, ps.Reason, res.Why)
				assert.Equal(t, tt.reason.NeedsEscalation(), ps.Reason.NeedsEscalation())
			})
		}
	}
}
