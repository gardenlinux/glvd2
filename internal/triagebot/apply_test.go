package triagebot_test

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/gardenlinux/glvd2/internal/assessment"
	"github.com/gardenlinux/glvd2/internal/triagebot"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func testRecord() *assessment.Record {
	return &assessment.Record{
		ID: "CVE-2024-1234",
		Upstream: assessment.UpstreamData{
			Description: "upstream description",
			CVSSv3:      &assessment.CVSSScore{Score: 7.5, Vector: "upstream vector"},
		},
		Screening: assessment.Screening{
			Auto: assessment.AutoScreening{
				Reason:  assessment.ScreeningReasonAffectsDebianPackage,
				Matched: []string{"pkg:deb/debian/linux"},
			},
			Manual: assessment.ManualScreening{
				Status:        assessment.RelevanceNotRelevant,
				Justification: "previous state reason",
			},
		},
		Meta: assessment.Metadata{
			IssueNumber: 42,
			FirstSeenAt: time.Date(2026, time.January, 1, 0, 0, 0, 0, time.UTC),
		},
		Releases: map[string]assessment.ReleaseDecision{
			"1592.15": {
				Auto: assessment.AutoReleaseStatus{Packages: map[string]assessment.PackageStatus{
					"pkg:deb/debian/linux": {
						Reason:         assessment.ReleaseReasonVersionVulnerable,
						ShippedVersion: "1.0",
					},
					"pkg:deb/debian/openssl": {Reason: assessment.ReleaseReasonVersionFixed},
				}},
				Manual: assessment.ManualReleaseStatus{Packages: map[string]assessment.PackageOverride{
					"pkg:deb/gardenlinux/linux": {
						Status:        assessment.ReleaseStatusNotAffected,
						Justification: "old override",
					},
				}},
			},
			"2150.8.0": {
				Auto: assessment.AutoReleaseStatus{Packages: map[string]assessment.PackageStatus{
					"pkg:deb/debian/linux": {Reason: assessment.ReleaseReasonVersionFixed},
				}},
			},
		},
	}
}

func cloneRecord(t *testing.T, rec *assessment.Record) *assessment.Record {
	t.Helper()

	data, err := json.Marshal(rec)
	require.NoError(t, err)

	var cloned *assessment.Record
	require.NoError(t, json.Unmarshal(data, &cloned))

	return cloned
}

func TestApplyScreeningPreservesUnrelatedData(t *testing.T) {
	t.Parallel()

	cases := []struct {
		status   assessment.RelevanceStatus
		packages []string
		want     []string
	}{
		{assessment.RelevanceRelevant, []string{"openssl", "linux", "openssl"}, []string{"linux", "openssl"}},
		{assessment.RelevanceNotRelevant, nil, nil},
	}

	for _, tc := range cases {
		t.Run(string(tc.status), func(t *testing.T) {
			t.Parallel()

			rec := testRecord()
			want := cloneRecord(t, rec)
			want.Screening.Manual = assessment.ManualScreening{
				Status: tc.status, Packages: tc.want, Justification: "new decision",
			}
			s := triagebot.ScreeningCommand{Status: tc.status, Packages: tc.packages, Justification: "new decision"}

			err := s.Apply(rec)
			require.NoError(t, err)

			assert.Equal(t, want, rec)
			assert.Equal(t, tc.status, rec.GetGlobalStatus())
		})
	}
}

func TestApplyAffectedness(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name    string
		release string
		pkg     string
		key     string
		status  assessment.ReleaseStatus
	}{
		{"replace", "1592.15", "linux", "pkg:deb/gardenlinux/linux", assessment.ReleaseStatusAffected},
		{"new override", "1592.15", "openssl", "pkg:deb/gardenlinux/openssl", assessment.ReleaseStatusNotAffected},
		{"unknown", "1592.15", "linux", "pkg:deb/gardenlinux/linux", assessment.ReleaseStatusUnknown},
		{"initialize manual map", "2150.8.0", "linux", "pkg:deb/gardenlinux/linux", assessment.ReleaseStatusAffected},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			rec := testRecord()
			want := cloneRecord(t, rec)
			rd := want.Releases[tc.release]
			if rd.Manual.Packages == nil {
				rd.Manual.Packages = make(map[string]assessment.PackageOverride)
			}

			rd.Manual.Packages[tc.key] = assessment.PackageOverride{Status: tc.status, Justification: "new decision"}
			want.Releases[tc.release] = rd

			s := triagebot.AffectednessCommand{
				Release:       tc.release,
				Pkg:           tc.pkg,
				Status:        tc.status,
				Justification: "new decision",
			}

			err := s.Apply(rec)
			require.NoError(t, err)

			assert.Equal(t, want, rec)
			assert.False(t, rec.Releases[tc.release].Manual.Packages[tc.key].IsEmpty())
		})
	}
}

// The override is always stored under the gardenlinux key and applies to the auto entry in either namespace.
func TestApplyAffectednessStoresGardenLinuxKey(t *testing.T) {
	t.Parallel()

	for _, autoKey := range []string{"pkg:deb/debian/linux", "pkg:deb/gardenlinux/linux"} {
		t.Run(autoKey, func(t *testing.T) {
			t.Parallel()

			rec := testRecord()
			rec.Releases["1592.15"] = assessment.ReleaseDecision{
				Auto: assessment.AutoReleaseStatus{Packages: map[string]assessment.PackageStatus{
					autoKey: {Reason: assessment.ReleaseReasonVersionFixed},
				}},
			}

			s := triagebot.AffectednessCommand{
				Release: "1592.15", Pkg: "linux", Status: assessment.ReleaseStatusAffected, Justification: "confirmed",
			}

			err := s.Apply(rec)
			require.NoError(t, err)

			override := assessment.PackageOverride{Status: assessment.ReleaseStatusAffected, Justification: "confirmed"}
			rd := rec.Releases["1592.15"]
			assert.Equal(
				t,
				map[string]assessment.PackageOverride{"pkg:deb/gardenlinux/linux": override},
				rd.Manual.Packages,
			)
			assert.Equal(t, map[string]assessment.PackageOverride{autoKey: override}, rd.ActiveOverrides())
		})
	}
}

func TestApplyClearScreening(t *testing.T) {
	t.Parallel()

	rec := testRecord()
	want := cloneRecord(t, rec)
	want.Screening.Manual = assessment.ManualScreening{}

	s := triagebot.ClearCommand{Screening: true, Justification: "trust automatic screening"}

	err := s.Apply(rec)
	require.NoError(t, err)
	assert.Equal(t, want, rec)

	assert.Equal(t, rec.Screening.Auto.Status(), rec.GetGlobalStatus())
}

func TestApplyClearAffectedness(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name       string
		pkg        string
		removeAuto bool
	}{
		{"with automatic entry", "linux", false},
		{"manual only", "linux", true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			rec := testRecord()
			if tc.removeAuto {
				delete(rec.Releases["1592.15"].Auto.Packages, "pkg:deb/debian/linux")
			}

			rec.Releases["1592.15"].Manual.Packages["pkg:deb/gardenlinux/openssl"] = assessment.PackageOverride{
				Status: assessment.ReleaseStatusAffected, Justification: "keep this override",
			}

			want := cloneRecord(t, rec)
			delete(want.Releases["1592.15"].Manual.Packages, "pkg:deb/gardenlinux/linux")

			s := triagebot.ClearCommand{Release: "1592.15", Pkg: tc.pkg, Justification: "obsolete override"}

			err := s.Apply(rec)
			require.NoError(t, err)

			assert.Equal(t, want, rec)
			assert.NotContains(t, rec.Releases["1592.15"].Manual.Packages, "pkg:deb/gardenlinux/linux")
			if tc.removeAuto {
				assert.NotContains(t, rec.Releases["1592.15"].EffectiveReasons(), "pkg:deb/debian/linux")
			} else {
				assert.Equal(t, assessment.ReleaseReasonVersionVulnerable,
					rec.Releases["1592.15"].EffectiveReasons()["pkg:deb/debian/linux"])
			}
		})
	}
}

// A retry after a committed but unacknowledged write reapplies the command to the reloaded record.
func TestApplyClearIsIdempotentAfterReload(t *testing.T) {
	t.Parallel()

	removeAutoLinux := func(rec *assessment.Record) {
		delete(rec.Releases["1592.15"].Auto.Packages, "pkg:deb/debian/linux")
	}

	cases := []struct {
		name    string
		cmd     triagebot.ClearCommand
		prepare func(*assessment.Record)
	}{
		{"screening", triagebot.ClearCommand{Screening: true, Justification: "reason"}, nil},
		{"short name", triagebot.ClearCommand{Release: "1592.15", Pkg: "linux", Justification: "reason"}, nil},
		{
			"manual only short name",
			triagebot.ClearCommand{Release: "1592.15", Pkg: "linux", Justification: "reason"},
			removeAutoLinux,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			rec := testRecord()
			if tc.prepare != nil {
				tc.prepare(rec)
			}

			s := tc.cmd
			require.NoError(t, s.Apply(rec))

			reloaded := cloneRecord(t, rec)
			want := cloneRecord(t, rec)

			err := s.Apply(reloaded)

			require.NoError(t, err)
			assert.Equal(t, want, reloaded)
		})
	}
}

func TestApplyClearWithoutManualAffectedness(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name      string
		pkg       string
		emptyMaps bool
	}{
		{"automatic package", "linux", false},
		{"unknown package", "missing", false},
		{"empty maps", "linux", true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			rec := testRecord()
			if tc.emptyMaps {
				rec.Releases["2150.8.0"] = assessment.ReleaseDecision{}
			}

			want := cloneRecord(t, rec)

			s := triagebot.ClearCommand{Release: "2150.8.0", Pkg: tc.pkg, Justification: "trust automatic affectedness"}
			err := s.Apply(rec)
			require.NoError(t, err)

			assert.Equal(t, want, rec)
			assert.Nil(t, rec.Releases["2150.8.0"].Manual.Packages)
		})
	}
}

func TestApplyRejectsWithoutMutation(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		cmd  triagebot.Command
	}{
		{
			"missing screening reason",
			triagebot.ScreeningCommand{Status: assessment.RelevanceRelevant, Packages: []string{"linux"}},
		},
		{
			"whitespace reason",
			triagebot.ScreeningCommand{
				Status:        assessment.RelevanceRelevant,
				Packages:      []string{"linux"},
				Justification: " \t",
			},
		},
		{
			"relevant without packages",
			triagebot.ScreeningCommand{Status: assessment.RelevanceRelevant, Justification: "reason"},
		},
		{
			"invalid package name",
			triagebot.ScreeningCommand{
				Status:        assessment.RelevanceRelevant,
				Packages:      []string{"Linux"},
				Justification: "reason",
			},
		},
		{
			"not relevant with packages",
			triagebot.ScreeningCommand{
				Status:        assessment.RelevanceNotRelevant,
				Packages:      []string{"linux"},
				Justification: "reason",
			},
		},
		{"invalid relevance", triagebot.ScreeningCommand{Status: "invalid", Justification: "reason"}},
		{"unset relevance", triagebot.ScreeningCommand{Justification: "reason"}},
		{
			"missing affectedness reason",
			triagebot.AffectednessCommand{Release: "1592.15", Pkg: "linux", Status: assessment.ReleaseStatusFixed},
		},
		{
			"invalid package status",
			triagebot.AffectednessCommand{Release: "1592.15", Pkg: "linux", Status: "invalid", Justification: "reason"},
		},
		{
			"unset package status",
			triagebot.AffectednessCommand{Release: "1592.15", Pkg: "linux", Justification: "reason"},
		},
		{"missing clear reason", triagebot.ClearCommand{}},
		{"untargeted clear", triagebot.ClearCommand{Justification: "reason"}},
		{"blank screening clear reason", triagebot.ClearCommand{Screening: true, Justification: " \t"}},
		{"missing screening clear reason", triagebot.ClearCommand{Screening: true}},
		{"conflicting clear targets", triagebot.ClearCommand{
			Screening: true, Release: "1592.15", Pkg: "linux", Justification: "reason",
		}},
		{"screening with release", triagebot.ClearCommand{
			Screening: true, Release: "1592.15", Justification: "reason",
		}},
		{"screening with package", triagebot.ClearCommand{
			Screening: true, Pkg: "linux", Justification: "reason",
		}},
		{"missing release", triagebot.ClearCommand{Pkg: "linux", Justification: "reason"}},
		{"missing package", triagebot.ClearCommand{Release: "1592.15", Justification: "reason"}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			rec := testRecord()
			want := cloneRecord(t, rec)

			s := tc.cmd
			err := s.Apply(rec)
			require.Error(t, err)

			assert.Equal(t, want, rec)
		})
	}
}

func TestApplyRejectsInvalidTargets(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name    string
		release string
		pkg     string
		prepare func(*assessment.Record)
	}{
		{"unknown release", "missing", "linux", nil},
		{"no release map", "1592.15", "linux", func(rec *assessment.Record) { rec.Releases = nil }},
		{"missing package argument", "1592.15", "", nil},
		{"missing release argument", "", "linux", nil},
		{"full purl", "1592.15", "pkg:deb/gardenlinux/linux", nil},
		{"canonical purl", "1592.15", "pkg:deb/linux@1.0", nil},
		{"malformed purl", "1592.15", "pkg:invalid", nil},
		{"invalid name", "1592.15", "Linux", nil},
	}

	for _, tc := range cases {
		for _, kind := range []string{"affectedness", "clear"} {
			t.Run(tc.name+"/"+kind, func(t *testing.T) {
				t.Parallel()

				rec := testRecord()
				if tc.prepare != nil {
					tc.prepare(rec)
				}

				want := cloneRecord(t, rec)

				var s triagebot.Command = triagebot.AffectednessCommand{
					Release: tc.release, Pkg: tc.pkg, Status: assessment.ReleaseStatusAffected, Justification: "reason",
				}
				if kind == "clear" {
					s = triagebot.ClearCommand{Release: tc.release, Pkg: tc.pkg, Justification: "reason"}
				}

				err := s.Apply(rec)
				require.Error(t, err)

				assert.Equal(t, want, rec)
			})
		}
	}
}

func TestApplyAffectednessRejectsInvalidAutoEntries(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		auto map[string]assessment.PackageStatus
	}{
		{"unknown package", map[string]assessment.PackageStatus{"pkg:deb/debian/openssl": {}}},
		{"name in both namespaces", map[string]assessment.PackageStatus{
			"pkg:deb/debian/linux": {}, "pkg:deb/gardenlinux/linux": {},
		}},
		{"invalid stored purl", map[string]assessment.PackageStatus{"invalid": {}}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			rec := testRecord()
			rec.Releases["1592.15"] = assessment.ReleaseDecision{Auto: assessment.AutoReleaseStatus{Packages: tc.auto}}
			want := cloneRecord(t, rec)

			s := triagebot.AffectednessCommand{
				Release: "1592.15", Pkg: "linux", Status: assessment.ReleaseStatusAffected, Justification: "reason",
			}

			err := s.Apply(rec)
			require.Error(t, err)

			assert.Equal(t, want, rec)
		})
	}
}

func TestApplyAffectednessRejectsManualOnlyPackage(t *testing.T) {
	t.Parallel()

	rec := testRecord()
	delete(rec.Releases["1592.15"].Auto.Packages, "pkg:deb/debian/linux")
	want := cloneRecord(t, rec)

	s := triagebot.AffectednessCommand{
		Release: "1592.15", Pkg: "linux", Status: assessment.ReleaseStatusFixed, Justification: "reason",
	}

	err := s.Apply(rec)
	require.Error(t, err)

	assert.Equal(t, want, rec)
}

// Stored manual decisions are only written under gardenlinux keys, so any other key is a bug.
func TestApplyRejectsNonGardenLinuxManualKey(t *testing.T) {
	t.Parallel()

	commands := map[string]triagebot.Command{
		"screening": triagebot.ScreeningCommand{
			Status: assessment.RelevanceRelevant, Packages: []string{"linux"}, Justification: "reason",
		},
		"affectedness": triagebot.AffectednessCommand{
			Release: "1592.15", Pkg: "openssl", Status: assessment.ReleaseStatusAffected, Justification: "reason",
		},
		"clear": triagebot.ClearCommand{Release: "1592.15", Pkg: "linux", Justification: "reason"},
	}

	for name, command := range commands {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			rec := testRecord()
			rec.Releases["2150.8.0"] = assessment.ReleaseDecision{
				Manual: assessment.ManualReleaseStatus{Packages: map[string]assessment.PackageOverride{
					"pkg:deb/debian/linux": {Status: assessment.ReleaseStatusFixed, Justification: "old key"},
				}},
			}
			want := cloneRecord(t, rec)

			s := command
			err := s.Apply(rec)
			require.Error(t, err)

			assert.Equal(t, want, rec)
		})
	}
}

func TestApplyRejectsInvalidRecord(t *testing.T) {
	t.Parallel()

	commands := map[string]triagebot.Command{
		"screening": triagebot.ScreeningCommand{
			Status: assessment.RelevanceRelevant, Packages: []string{"linux"}, Justification: "reason",
		},
		"affectedness": triagebot.AffectednessCommand{
			Release: "1592.15", Pkg: "linux", Status: assessment.ReleaseStatusAffected, Justification: "reason",
		},
		"clear": triagebot.ClearCommand{Screening: true, Justification: "reason"},
	}

	for name, command := range commands {
		for _, id := range []string{"", "invalid", "nil"} {
			t.Run(name+"/"+id, func(t *testing.T) {
				t.Parallel()

				rec := testRecord()
				rec.ID = id
				if id == "nil" {
					rec = nil
				}

				want := cloneRecord(t, rec)

				s := command
				err := s.Apply(rec)
				require.Error(t, err)

				assert.Equal(t, want, rec)
			})
		}
	}
}
