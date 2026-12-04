package assessment_test

import (
	"encoding/json"
	"testing"

	"github.com/gardenlinux/glvd2/internal/assessment"
	"github.com/gardenlinux/glvd2/internal/config"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPackageStatusWithoutProvenanceOverride(t *testing.T) {
	t.Parallel()

	const without = `{"reason":"version-fixed","provenance":"taken-from-testing"}`
	var got assessment.PackageStatus
	require.NoError(t, json.Unmarshal([]byte(without), &got))
	assert.Nil(t, got.ProvenanceOverride)

	data, err := json.Marshal(got)
	require.NoError(t, err)
	assert.NotContains(t, string(data), "provenance_override")
}

func TestServiceReplacesProvenanceOverrideAndPreservesManualAndHistorical(t *testing.T) {
	t.Parallel()

	const source = "pkg:deb/gardenlinux/linux"
	for _, replacement := range []*assessment.ProvenanceOverride{
		{
			Automatic:  assessment.AutomaticProvenanceDecision{Provenance: "patched-from-debian"},
			Configured: assessment.ConfiguredProvenanceOverride{Provenance: "built-from-upstream", Reason: "New policy"},
		}, nil,
	} {
		name := "removed"
		if replacement != nil {
			name = "replaced"
		}

		t.Run(name, func(t *testing.T) {
			t.Parallel()

			dir := t.TempDir()
			store := assessment.NewStore(&config.AppConfig{AssessmentsDir: dir})
			original := assessment.PackageStatus{
				Reason: assessment.ReleaseReasonUnknownEscalated, Provenance: "built-from-upstream",
				ProvenanceOverride: &assessment.ProvenanceOverride{
					Automatic: assessment.AutomaticProvenanceDecision{Provenance: "unknown"},
					Configured: assessment.ConfiguredProvenanceOverride{
						Provenance: "built-from-upstream",
						Reason:     "Old policy",
					},
				},
			}
			decision := assessment.ReleaseDecision{
				Auto: assessment.AutoReleaseStatus{Packages: map[string]assessment.PackageStatus{source: original}},
				Manual: assessment.ManualReleaseStatus{Packages: map[string]assessment.PackageOverride{
					source: {Status: assessment.ReleaseStatusNotAffected, Justification: "Human release decision"},
				}},
			}
			stored := assessment.Record{
				ID: "CVE-2026-1000",
				Manual: assessment.ManualOverride{
					ManualTriage: assessment.ManualTriage{Status: assessment.StatusRelevant},
					Notes:        "Human notes",
				},
				Releases: map[string]assessment.ReleaseDecision{"1877.26": decision, "2150.0": decision},
			}
			require.NoError(t, store.Save(stored))

			updated := original
			updated.ProvenanceOverride = replacement
			s := newTestService(t.Context(), t, store, dir, stored)
			got, changes, err := s.Process(t.Context(), assessment.Record{
				ID: stored.ID, Releases: map[string]assessment.ReleaseDecision{
					"2150.0": {
						Auto: assessment.AutoReleaseStatus{
							Packages: map[string]assessment.PackageStatus{source: updated},
						},
					},
				},
			})
			require.NoError(t, err)

			assert.True(t, changes.HasChanges())
			assert.Equal(t, replacement, got.Releases["2150.0"].Auto.Packages[source].ProvenanceOverride)
			assert.Equal(t, stored.Manual, got.Manual)
			assert.Equal(t, decision.Manual, got.Releases["2150.0"].Manual)
			assert.Equal(t, decision, got.Releases["1877.26"])

			persisted, err := store.Get(stored.ID)
			require.NoError(t, err)
			assert.Equal(t, got, persisted)
			assert.Equal(t, "Old policy", original.ProvenanceOverride.Configured.Reason)
		})
	}
}
