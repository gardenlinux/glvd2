package screening_test

import (
	"testing"

	"github.com/gardenlinux/glvd2/internal/assessment"
	"github.com/gardenlinux/glvd2/internal/screening"
	"github.com/stretchr/testify/assert"
)

func TestScreen_Rules(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		in          screening.Input
		wantReason  assessment.ScreeningReason
		wantStatus  assessment.RelevanceStatus
		wantMatched []string
	}{
		{
			name: "REJECTED beats everything",
			in: screening.Input{
				Rejected:        true,
				CuratedMatches:  []string{"pkg:deb/gardenlinux/foo"},
				VendoredMatches: []string{"pkg:deb/gardenlinux/bar"},
				DebianAssigned:  true,
				DebianShipped:   []string{"pkg:deb/debian/baz"},
				DebianNotForUs:  true,
			},
			wantReason: assessment.ScreeningReasonRejectedUpstream,
			wantStatus: assessment.RelevanceNotRelevant,
		},
		{
			name: "curated GL map beats NFU, gate and vendored",
			in: screening.Input{
				CuratedMatches:  []string{"pkg:deb/gardenlinux/foo"},
				VendoredMatches: []string{"pkg:deb/gardenlinux/bar"},
				DebianAssigned:  true,
				DebianShipped:   []string{"pkg:deb/debian/bar"},
				DebianNotForUs:  true,
			},
			wantReason:  assessment.ScreeningReasonAffectsGardenLinuxPackage,
			wantStatus:  assessment.RelevanceRelevant,
			wantMatched: []string{"pkg:deb/gardenlinux/foo"},
		},
		{
			name: "vendored beats gate and NFU when curated silent",
			in: screening.Input{
				VendoredMatches: []string{"pkg:deb/gardenlinux/bar"},
				DebianAssigned:  true,
				DebianShipped:   nil, // gate would mark not-shipped, but vendored wins first
				DebianAllPURLs:  []string{"pkg:deb/debian/baz"},
			},
			wantReason:  assessment.ScreeningReasonAffectsVendoredDependency,
			wantStatus:  assessment.RelevanceRelevant,
			wantMatched: []string{"pkg:deb/gardenlinux/bar"},
		},
		{
			name: "Debian package shipped in inventory",
			in: screening.Input{
				DebianAssigned: true,
				DebianShipped:  []string{"pkg:deb/debian/baz"},
				DebianAllPURLs: []string{"pkg:deb/debian/baz"},
			},
			wantReason:  assessment.ScreeningReasonAffectsDebianPackage,
			wantStatus:  assessment.RelevanceRelevant,
			wantMatched: []string{"pkg:deb/debian/baz"},
		},
		{
			name: "Debian package not shipped still records resolved PURL",
			in: screening.Input{
				DebianAssigned: true,
				DebianShipped:  nil,
				DebianAllPURLs: []string{"pkg:deb/debian/baz"},
			},
			wantReason:  assessment.ScreeningReasonDebianPackageNotShipped,
			wantStatus:  assessment.RelevanceNotRelevant,
			wantMatched: []string{"pkg:deb/debian/baz"},
		},
		{
			name: "Debian package not shipped with no resolved PURLs",
			in: screening.Input{
				DebianAssigned: true,
				DebianShipped:  nil,
				DebianAllPURLs: nil,
			},
			wantReason: assessment.ScreeningReasonDebianPackageNotShipped,
			wantStatus: assessment.RelevanceNotRelevant,
		},
		{
			name: "Debian assigned beats NOT-FOR-US",
			in: screening.Input{
				DebianAssigned: true,
				DebianShipped:  []string{"pkg:deb/debian/baz"},
				DebianAllPURLs: []string{"pkg:deb/debian/baz"},
				DebianNotForUs: true,
			},
			wantReason:  assessment.ScreeningReasonAffectsDebianPackage,
			wantStatus:  assessment.RelevanceRelevant,
			wantMatched: []string{"pkg:deb/debian/baz"},
		},
		{
			name: "NOT-FOR-US with no gl-specific mapping",
			in: screening.Input{
				DebianNotForUs: true,
			},
			wantReason: assessment.ScreeningReasonDebianNotForUs,
			wantStatus: assessment.RelevanceNotRelevant,
		},
		{
			name:       "nothing resolves yet",
			in:         screening.Input{},
			wantReason: assessment.ScreeningReasonAwaitingDebian,
			wantStatus: assessment.RelevanceUndecided,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			got := screening.Screen(tt.in)

			assert.Equal(t, tt.wantReason, got.Reason)
			assert.Equal(t, tt.wantStatus, got.Status())
			assert.Equal(t, tt.wantMatched, got.Matched)
		})
	}
}

func TestScreen_RecordsDebianEvidenceWhenMasked(t *testing.T) {
	t.Parallel()

	debian := []string{"pkg:deb/debian/bar", "pkg:deb/debian/baz"}

	tests := []struct {
		name string
		in   screening.Input
		want assessment.DebianEvidence
	}{
		{
			name: "curated match masks Debian assignment",
			in: screening.Input{
				CuratedMatches: []string{"pkg:deb/gardenlinux/foo"},
				DebianAssigned: true,
				DebianAllPURLs: debian,
				DebianShipped:  debian[:1],
			},
			want: assessment.DebianEvidence{Packages: debian},
		},
		{
			name: "vendored match masks Debian not-for-us",
			in: screening.Input{
				VendoredMatches: []string{"pkg:deb/gardenlinux/foo"},
				DebianNotForUs:  true,
			},
			want: assessment.DebianEvidence{NotForUs: true},
		},
		{
			name: "rejection masks Debian assignment",
			in:   screening.Input{Rejected: true, DebianAssigned: true, DebianAllPURLs: debian},
			want: assessment.DebianEvidence{Packages: debian},
		},
		{
			name: "unshipped Debian packages are kept in full",
			in:   screening.Input{DebianAssigned: true, DebianAllPURLs: debian},
			want: assessment.DebianEvidence{Packages: debian},
		},
		{name: "awaiting Debian has no evidence", in: screening.Input{}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, tt.want, screening.Screen(tt.in).Debian)
		})
	}
}
