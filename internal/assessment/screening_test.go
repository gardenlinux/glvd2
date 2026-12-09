package assessment_test

import (
	"encoding/json"
	"testing"

	"github.com/gardenlinux/glvd2/internal/assessment"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	debianA = "pkg:deb/debian/alpha"
	debianB = "pkg:deb/debian/beta"
	debianC = "pkg:deb/debian/gamma"
	glA     = "pkg:deb/gardenlinux/alpha"
	glB     = "pkg:deb/gardenlinux/beta"
	glC     = "pkg:deb/gardenlinux/gamma"
)

func relevantManual(packages ...string) assessment.ManualScreening {
	return assessment.ManualScreening{
		Status: assessment.RelevanceRelevant, Packages: packages, Justification: "confirmed",
	}
}

func notRelevantManual() assessment.ManualScreening {
	return assessment.ManualScreening{Status: assessment.RelevanceNotRelevant, Justification: "not built"}
}

func TestScreening_Effective(t *testing.T) {
	t.Parallel()

	debianAuto := assessment.AutoScreening{
		Reason:  assessment.ScreeningReasonAffectsDebianPackage,
		Matched: []string{debianA},
		Debian:  assessment.DebianEvidence{Packages: []string{debianA}},
	}
	awaiting := assessment.AutoScreening{Reason: assessment.ScreeningReasonAwaitingDebian}

	tests := []struct {
		name      string
		screening assessment.Screening
		want      assessment.EffectiveScreening
	}{
		{
			name:      "automatic assignment without manual decision",
			screening: assessment.Screening{Auto: debianAuto},
			want: assessment.EffectiveScreening{
				Status:  assessment.RelevanceRelevant,
				Source:  assessment.ScreeningSourceAuto,
				Targets: []string{debianA},
				Route:   assessment.RouteDirect,
			},
		},
		{
			name:      "awaiting Debian has no targets",
			screening: assessment.Screening{Auto: awaiting},
			want:      assessment.EffectiveScreening{Source: assessment.ScreeningSourceAuto},
		},
		{
			name: "automatic vendored match takes the vendored route",
			screening: assessment.Screening{Auto: assessment.AutoScreening{
				Reason:  assessment.ScreeningReasonAffectsVendoredDependency,
				Matched: []string{debianA},
			}},
			want: assessment.EffectiveScreening{
				Status:  assessment.RelevanceRelevant,
				Source:  assessment.ScreeningSourceAuto,
				Targets: []string{debianA},
				Route:   assessment.RouteVendored,
			},
		},
		{
			name:      "manual assignment while awaiting Debian",
			screening: assessment.Screening{Auto: awaiting, Manual: relevantManual("beta")},
			want: assessment.EffectiveScreening{
				Status:  assessment.RelevanceRelevant,
				Source:  assessment.ScreeningSourceManual,
				Targets: []string{glB},
				Route:   assessment.RouteDirect,
			},
		},
		{
			name:      "manual assignment replaces the automatic one",
			screening: assessment.Screening{Auto: debianAuto, Manual: relevantManual("beta", "gamma")},
			want: assessment.EffectiveScreening{
				Status:     assessment.RelevanceRelevant,
				Source:     assessment.ScreeningSourceManual,
				Targets:    []string{glB, glC},
				Route:      assessment.RouteDirect,
				Superseded: []string{debianA},
			},
		},
		{
			name: "manual assignment never inherits the vendored route",
			screening: assessment.Screening{
				Auto: assessment.AutoScreening{
					Reason:  assessment.ScreeningReasonAffectsVendoredDependency,
					Matched: []string{glA},
				},
				Manual: relevantManual("alpha"),
			},
			want: assessment.EffectiveScreening{
				Status:  assessment.RelevanceRelevant,
				Source:  assessment.ScreeningSourceManual,
				Targets: []string{glA},
				Route:   assessment.RouteDirect,
			},
		},
		{
			name: "manual not-relevant supersedes all matches",
			screening: assessment.Screening{Auto: debianAuto, Manual: assessment.ManualScreening{
				Status: assessment.RelevanceNotRelevant, Justification: "not built",
			}},
			want: assessment.EffectiveScreening{
				Status:     assessment.RelevanceNotRelevant,
				Source:     assessment.ScreeningSourceManual,
				Superseded: []string{debianA},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			got, err := tt.screening.Effective()
			require.NoError(t, err)

			assert.Equal(t, tt.want, got)
			assert.Equal(t, tt.want.Status, tt.screening.Status())
		})
	}
}

func TestScreening_Disagreements(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		auto   assessment.AutoScreening
		manual assessment.ManualScreening
		want   []assessment.Disagreement
	}{
		{
			name:   "awaiting Debian is missing evidence",
			auto:   assessment.AutoScreening{Reason: assessment.ScreeningReasonAwaitingDebian},
			manual: relevantManual("beta"),
		},
		{
			name: "same Debian packages agree",
			auto: assessment.AutoScreening{
				Reason: assessment.ScreeningReasonAffectsDebianPackage,
				Debian: assessment.DebianEvidence{Packages: []string{debianA, debianB}},
			},
			manual: relevantManual("alpha", "beta"),
		},
		{
			name: "different Debian packages disagree",
			auto: assessment.AutoScreening{
				Reason: assessment.ScreeningReasonAffectsDebianPackage,
				Debian: assessment.DebianEvidence{Packages: []string{debianA}},
			},
			manual: relevantManual("beta"),
			want:   []assessment.Disagreement{assessment.DisagreementPackages},
		},
		{
			name: "unshipped Debian packages are still Debian's assignment",
			auto: assessment.AutoScreening{
				Reason:  assessment.ScreeningReasonDebianPackageNotShipped,
				Matched: []string{debianA},
				Debian:  assessment.DebianEvidence{Packages: []string{debianA}},
			},
			manual: relevantManual("alpha"),
		},
		{
			name: "Debian evidence masked by a curated match is compared",
			auto: assessment.AutoScreening{
				Reason:  assessment.ScreeningReasonAffectsGardenLinuxPackage,
				Matched: []string{"pkg:deb/gardenlinux/beta"},
				Debian:  assessment.DebianEvidence{Packages: []string{debianA}},
			},
			manual: relevantManual("beta"),
			want:   []assessment.Disagreement{assessment.DisagreementPackages},
		},
		{
			name: "curated match alone is not escalated",
			auto: assessment.AutoScreening{
				Reason:  assessment.ScreeningReasonAffectsGardenLinuxPackage,
				Matched: []string{"pkg:deb/gardenlinux/alpha"},
			},
			manual: relevantManual("beta"),
		},
		{
			name:   "relevant contradicts upstream rejection",
			auto:   assessment.AutoScreening{Reason: assessment.ScreeningReasonRejectedUpstream},
			manual: relevantManual("beta"),
			want:   []assessment.Disagreement{assessment.DisagreementStatus},
		},
		{
			name: "relevant contradicts masked Debian not-for-us",
			auto: assessment.AutoScreening{
				Reason:  assessment.ScreeningReasonAffectsVendoredDependency,
				Matched: []string{debianB},
				Debian:  assessment.DebianEvidence{NotForUs: true},
			},
			manual: relevantManual("beta"),
			want:   []assessment.Disagreement{assessment.DisagreementStatus},
		},
		{
			name: "relevant contradicts rejection and Debian packages, status first",
			auto: assessment.AutoScreening{
				Reason: assessment.ScreeningReasonRejectedUpstream,
				Debian: assessment.DebianEvidence{Packages: []string{debianA}},
			},
			manual: relevantManual("beta"),
			want:   []assessment.Disagreement{assessment.DisagreementStatus, assessment.DisagreementPackages},
		},
		{
			name: "not-relevant contradicts Debian assigned packages",
			auto: assessment.AutoScreening{
				Reason: assessment.ScreeningReasonAffectsDebianPackage,
				Debian: assessment.DebianEvidence{Packages: []string{debianA}},
			},
			manual: notRelevantManual(),
			want:   []assessment.Disagreement{assessment.DisagreementStatus},
		},
		{
			name:   "not-relevant agrees with awaiting Debian",
			auto:   assessment.AutoScreening{Reason: assessment.ScreeningReasonAwaitingDebian},
			manual: notRelevantManual(),
		},
		{
			name: "not-relevant agrees with Debian not-for-us",
			auto: assessment.AutoScreening{
				Reason: assessment.ScreeningReasonDebianNotForUs,
				Debian: assessment.DebianEvidence{NotForUs: true, Packages: []string{debianA}},
			},
			manual: notRelevantManual(),
		},
		{
			name: "not-relevant agrees with upstream rejection",
			auto: assessment.AutoScreening{
				Reason: assessment.ScreeningReasonRejectedUpstream,
				Debian: assessment.DebianEvidence{Packages: []string{debianA}},
			},
			manual: notRelevantManual(),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			got, err := assessment.Screening{Auto: tt.auto, Manual: tt.manual}.Disagreements()
			require.NoError(t, err)

			assert.Equal(t, tt.want, got)
		})
	}
}

func TestScreening_EffectiveRejectsMalformedMatch(t *testing.T) {
	t.Parallel()

	s := assessment.Screening{
		Auto: assessment.AutoScreening{
			Reason: assessment.ScreeningReasonAffectsDebianPackage,
			// Matched holds PURLs, so "bad" is an invalid PURL rather than a package name.
			Matched: []string{"bad"},
		},
		Manual: relevantManual("beta"),
	}

	_, err := s.Effective()
	require.Error(t, err)

	_, err = json.Marshal(s)
	require.Error(t, err)
}

func TestScreening_DisagreementsRejectsMalformedDebianPackage(t *testing.T) {
	t.Parallel()

	s := assessment.Screening{
		Auto: assessment.AutoScreening{
			Reason: assessment.ScreeningReasonAffectsDebianPackage,
			Debian: assessment.DebianEvidence{Packages: []string{"bad"}},
		},
		Manual: relevantManual("beta"),
	}

	_, err := s.Disagreements()
	require.Error(t, err)

	_, err = json.Marshal(s)
	require.Error(t, err)
}

func TestScreening_MarshalJSON_EmitsDisagreements(t *testing.T) {
	t.Parallel()

	s := assessment.Screening{
		Auto: assessment.AutoScreening{
			Reason: assessment.ScreeningReasonAffectsDebianPackage,
			Debian: assessment.DebianEvidence{Packages: []string{debianA}},
		},
		Manual: notRelevantManual(),
	}

	data, err := json.Marshal(s)
	require.NoError(t, err)

	assert.JSONEq(t, `{
		"auto": {
			"status": "relevant",
			"reason": "affects-debian-package",
			"debian": {"packages": ["pkg:deb/debian/alpha"]}
		},
		"manual": {"status": "not-relevant", "justification": "not built"},
		"effective": {"status": "not-relevant", "source": "manual"},
		"disagreements": ["status"]
	}`, string(data))
}

func TestScreening_UnmarshalJSON_DerivedFieldsIgnored(t *testing.T) {
	t.Parallel()

	raw := `{
		"auto": {"reason": "awaiting-debian"},
		"effective": {"status": "relevant", "source": "manual", "targets": ["pkg:deb/debian/x"]},
		"disagreements": ["status"]
	}`

	var got assessment.Screening
	require.NoError(t, json.Unmarshal([]byte(raw), &got))

	assert.Equal(t, assessment.Screening{
		Auto: assessment.AutoScreening{Reason: assessment.ScreeningReasonAwaitingDebian},
	}, got)
}

func TestManualScreening_Validate(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		manual  assessment.ManualScreening
		wantErr bool
	}{
		{name: "cleared", manual: assessment.ManualScreening{}},
		{name: "relevant with packages", manual: relevantManual("alpha", "beta")},
		{
			name:   "not relevant",
			manual: assessment.ManualScreening{Status: assessment.RelevanceNotRelevant, Justification: "reason"},
		},
		{
			name:    "relevant without packages",
			manual:  assessment.ManualScreening{Status: assessment.RelevanceRelevant, Justification: "reason"},
			wantErr: true,
		},
		{name: "invalid package name", manual: relevantManual("Linux"), wantErr: true},
		{name: "unsorted packages", manual: relevantManual("beta", "alpha"), wantErr: true},
		{name: "duplicate packages", manual: relevantManual("alpha", "alpha"), wantErr: true},
		{
			name: "not relevant with packages",
			manual: assessment.ManualScreening{
				Status: assessment.RelevanceNotRelevant, Packages: []string{"alpha"}, Justification: "reason",
			},
			wantErr: true,
		},
		{
			name:    "missing justification",
			manual:  assessment.ManualScreening{Status: assessment.RelevanceNotRelevant},
			wantErr: true,
		},
		{
			name:    "cleared with leftovers",
			manual:  assessment.ManualScreening{Packages: []string{"alpha"}},
			wantErr: true,
		},
		{
			name:    "unknown status",
			manual:  assessment.ManualScreening{Status: "maybe", Justification: "reason"},
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			err := tt.manual.Validate()
			if tt.wantErr {
				require.Error(t, err)
				return
			}

			require.NoError(t, err)
		})
	}
}

func TestReleaseDecision_InactiveOverridesDoNotContribute(t *testing.T) {
	t.Parallel()

	// A superseded or unshipped package has no auto entry, so its manual override is inactive.
	d := assessment.ReleaseDecision{
		Auto: assessment.AutoReleaseStatus{Packages: map[string]assessment.PackageStatus{
			debianB: {Reason: assessment.ReleaseReasonVersionFixed},
		}},
		Manual: assessment.ManualReleaseStatus{Packages: map[string]assessment.PackageOverride{
			debianA: {Status: assessment.ReleaseStatusAffected, Justification: "old assignment"},
			debianB: {Status: assessment.ReleaseStatusNotAffected, Justification: "not built"},
			debianC: {},
		}},
	}

	assert.Equal(t, map[string]assessment.PackageOverride{
		debianB: {Status: assessment.ReleaseStatusNotAffected, Justification: "not built"},
	}, d.ActiveOverrides())
	assert.Equal(t, map[string]assessment.PackageOverride{
		debianA: {Status: assessment.ReleaseStatusAffected, Justification: "old assignment"},
	}, d.InactiveOverrides())
	assert.Equal(t, map[string]assessment.ReleaseStatusReason{
		debianB: assessment.ReleaseReasonDeclaredNotAffected,
	}, d.EffectiveReasons())
	assert.Equal(t, assessment.ReleaseStatusNotAffected, d.CompositeStatus())
}

func TestReleaseDecision_OverridesMatchEitherNamespace(t *testing.T) {
	t.Parallel()

	// Manual keys are gardenlinux identities, the auto entry came from a Debian match.
	d := assessment.ReleaseDecision{
		Auto: assessment.AutoReleaseStatus{Packages: map[string]assessment.PackageStatus{
			debianA: {Reason: assessment.ReleaseReasonVersionVulnerable},
		}},
		Manual: assessment.ManualReleaseStatus{Packages: map[string]assessment.PackageOverride{
			glA: {Status: assessment.ReleaseStatusNotAffected, Justification: "not built"},
		}},
	}

	assert.Equal(t, map[string]assessment.PackageOverride{
		debianA: {Status: assessment.ReleaseStatusNotAffected, Justification: "not built"},
	}, d.ActiveOverrides())
	assert.Empty(t, d.InactiveOverrides())
	assert.Equal(t, map[string]assessment.ReleaseStatusReason{
		debianA: assessment.ReleaseReasonDeclaredNotAffected,
	}, d.EffectiveReasons())
}

func TestReleaseDecision_ManualOnlyEntryDoesNotAssertShipment(t *testing.T) {
	t.Parallel()

	d := assessment.ReleaseDecision{
		Manual: assessment.ManualReleaseStatus{Packages: map[string]assessment.PackageOverride{
			debianA: {Status: assessment.ReleaseStatusAffected, Justification: "manual only"},
		}},
	}

	assert.Equal(t, assessment.ReleaseReasonPackageNotShipped, d.CompositeReason())
	assert.Empty(t, d.EffectiveReasons())
}
