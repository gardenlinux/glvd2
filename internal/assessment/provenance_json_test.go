package assessment_test

import (
	"encoding/json"
	"testing"

	"github.com/gardenlinux/glvd2/internal/assessment"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPackageStatusProvenanceOverrideRoundTrip(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name      string
		effective string
		override  string
		want      *assessment.ProvenanceOverride
	}{
		{name: "no override", effective: "taken-from-testing"},
		{name: "null override", effective: "taken-from-testing", override: "null"},
		{
			name: "nested override", effective: "built-from-upstream",
			override: `{"automatic":{"provenance":"unknown"},` +
				`"configured":{"provenance":"built-from-upstream","reason":"Recorded policy"}}`,
			want: &assessment.ProvenanceOverride{
				Automatic:  assessment.AutomaticProvenanceDecision{Provenance: "unknown"},
				Configured: assessment.ConfiguredProvenanceOverride{Provenance: "built-from-upstream", Reason: "Recorded policy"},
			},
		},
		{
			name: "matching classifications retain rule", effective: "unknown",
			override: `{"automatic":{"provenance":"unknown"},` +
				`"configured":{"provenance":"unknown","reason":"Withhold lineage"}}`,
			want: &assessment.ProvenanceOverride{
				Automatic:  assessment.AutomaticProvenanceDecision{Provenance: "unknown"},
				Configured: assessment.ConfiguredProvenanceOverride{Provenance: "unknown", Reason: "Withhold lineage"},
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			input := `{"reason":"version-fixed","status":"affected","provenance":"` + tc.effective + `"`
			if tc.override != "" {
				input += `,"provenance_override":` + tc.override
			}
			input += "}"

			var got assessment.PackageStatus
			require.NoError(t, json.Unmarshal([]byte(input), &got))

			assert.Equal(t, tc.effective, got.Provenance)
			assert.Equal(t, tc.want, got.ProvenanceOverride)
			assert.Equal(t, assessment.ReleaseStatusFixed, got.Status())

			data, err := json.Marshal(got)
			require.NoError(t, err)
			if tc.want == nil {
				assert.NotContains(t, string(data), "provenance_override")
			} else {
				assert.Contains(t, string(data), `"automatic":`)
				assert.Contains(t, string(data), `"configured":`)
			}

			var roundTrip assessment.PackageStatus
			require.NoError(t, json.Unmarshal(data, &roundTrip))
			assert.Equal(t, got, roundTrip)
		})
	}
}

func TestPackageStatusRejectsMalformedProvenanceOverride(t *testing.T) {
	t.Parallel()

	for _, input := range []string{
		`{"provenance_override":"invalid"}`,
		`{"provenance_override":{"automatic":{"provenance":123}}}`,
		`{"provenance_override":{"configured":{"reason":123}}}`,
		`{"provenance":123}`,
	} {
		t.Run(input, func(t *testing.T) {
			t.Parallel()

			var got assessment.PackageStatus
			require.Error(t, json.Unmarshal([]byte(input), &got))
		})
	}
}
