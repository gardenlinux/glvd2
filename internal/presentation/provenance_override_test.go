package presentation_test

import (
	"encoding/json"
	"path/filepath"
	"testing"

	"github.com/gardenlinux/glvd2/internal/assessment"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestProvenanceOverrideEvidencePages(t *testing.T) {
	t.Parallel()

	const release = "2150.0"
	const reason = `Use <branch> & "upstream" evidence, not <script>alert(1)</script>.`
	for _, tc := range []struct {
		name       string
		reason     assessment.ReleaseStatusReason
		authority  string
		automatic  string
		manual     bool
		manualOnly bool
		override   bool
	}{
		{
			name: "upstream", reason: assessment.ReleaseReasonVersionFixed,
			authority: "upstream", automatic: "unknown", override: true,
		},
		{
			name: "build fixed", reason: assessment.ReleaseReasonVersionFixed,
			authority: "pkg-build", automatic: "unknown", override: true,
		},
		{
			name: "undecided", reason: assessment.ReleaseReasonUnknownEscalated,
			automatic: "unknown", override: true,
		},
		{
			name: "same classification", reason: assessment.ReleaseReasonVersionFixed,
			authority: "upstream", automatic: "built-from-upstream", override: true,
		},
		{name: "legacy", reason: assessment.ReleaseReasonVersionVulnerable, authority: "debian"},
		{name: "manual replaces automated", reason: assessment.ReleaseReasonUnknownEscalated, manual: true, override: true},
		{name: "manual only", manual: true, manualOnly: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			ps := assessment.PackageStatus{
				Reason:     tc.reason,
				Authority:  tc.authority,
				Provenance: "built-from-upstream",
			}
			if tc.override {
				ps.ProvenanceOverride = &assessment.ProvenanceOverride{
					Automatic:  assessment.AutomaticProvenanceDecision{Provenance: tc.automatic},
					Configured: assessment.ConfiguredProvenanceOverride{Provenance: ps.Provenance, Reason: reason},
				}
			}

			rd := autoDecision(map[string]assessment.PackageStatus{glID("linux"): ps})
			if tc.manual {
				rd.Manual.Packages = map[string]assessment.PackageOverride{
					glID("linux"): {Status: assessment.ReleaseStatusNotAffected, Justification: "Human decision"},
				}
			}

			if tc.manualOnly {
				rd.Auto.Packages = nil
			}

			rec := relevantRecord("CVE-2026-1000", map[string]assessment.ReleaseDecision{release: rd})
			before, err := json.Marshal(rec)
			require.NoError(t, err)

			res := render(t, inventory(t, nil), []string{release}, rec)
			for _, page := range []struct {
				path     string
				identity string
				decision string
			}{
				{"cves/" + rec.ID + "/index.html", "Source package", "Decision source"},
				{packagePath("linux"), "CVE", "Decision"},
			} {
				rows := pageTableRecords(t, res.OutDir, page.path, page.identity, page.decision)
				require.Len(t, rows, 1)
				row := rows[0]
				html := readFile(t, filepath.Join(res.OutDir, page.path))

				if tc.manual {
					assert.Equal(t, "Manual", row[page.decision])
					assert.Empty(t, row["Provenance"])
					assert.NotContains(t, html, "Configured override")
					assert.NotContains(t, html, "Automatic provenance")
					continue
				}

				assert.Equal(t, "Automated", row[page.decision])
				assert.Equal(t, tc.authority, row["Authority"])
				assert.Contains(t, row["Provenance"], "built-from-upstream")
				if tc.override {
					assert.Contains(t, row["Provenance"], "Configured override")
					assert.Contains(t, row["Provenance"], "Automatic provenance: "+tc.automatic)
					assert.NotContains(t, row["Provenance"], "Configured provenance:")
					assert.Contains(t, row["Provenance"], "Override reason: "+reason)
					assert.Contains(t, html, "&lt;script&gt;alert(1)&lt;/script&gt;")
					assert.NotContains(t, html, "<script>alert(1)</script>")
				} else {
					assert.Equal(t, ps.Provenance, row["Provenance"])
					assert.NotContains(t, html, "Configured override")
				}
			}

			packageRows := pageTableRecords(t, res.OutDir, packagePath("linux"), "CVE", "Decision")
			wantReview := "No"
			if tc.reason.NeedsEscalation() && !tc.manual {
				wantReview = "Yes"
			}
			assert.Equal(t, wantReview, packageRows[0]["Needs review"])

			after, err := json.Marshal(rec)
			require.NoError(t, err)
			assert.JSONEq(t, string(before), string(after))
		})
	}
}

func TestProvenanceOverridePackageOrdering(t *testing.T) {
	t.Parallel()

	const release = "2150.0"
	ps := autoPkg(assessment.ReleaseReasonUnknownEscalated)
	ps.Provenance = "built-from-upstream"
	ps.ProvenanceOverride = &assessment.ProvenanceOverride{
		Automatic:  assessment.AutomaticProvenanceDecision{Provenance: "unknown"},
		Configured: assessment.ConfiguredProvenanceOverride{Provenance: ps.Provenance, Reason: "Policy"},
	}

	older := relevantRecord("CVE-2025-1000", map[string]assessment.ReleaseDecision{
		release: autoDecision(map[string]assessment.PackageStatus{glID("linux"): ps}),
	})
	newer := relevantRecord("CVE-2026-1000", older.Releases)

	res := render(t, inventory(t, nil), []string{release}, older, newer)
	rows := pageTableRecords(t, res.OutDir, packagePath("linux"), "CVE", "Decision")
	require.Len(t, rows, 2)

	assert.Equal(t, newer.ID, rows[0]["CVE"])
	assert.Equal(t, older.ID, rows[1]["CVE"])

	reversed := render(t, inventory(t, nil), []string{release}, newer, older)
	assert.Equal(t, rows, pageTableRecords(t, reversed.OutDir, packagePath("linux"), "CVE", "Decision"))
}
