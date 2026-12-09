package triagebot_test

import (
	"testing"

	"github.com/gardenlinux/glvd2/internal/triagebot"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestApplyAndBatchProduceSameManualChanges(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name    string
		body    string
		outcome triagebot.BatchOutcome
	}{
		{
			name:    "set screening",
			body:    "/relevant pkg=linux -- confirmed",
			outcome: triagebot.OutcomeSelected,
		},
		{
			name:    "matching screening",
			body:    "/not-relevant -- previous state reason",
			outcome: triagebot.OutcomeAlreadyMatching,
		},
		{
			name:    "set affectedness",
			body:    "/affectedness release=1592.15 pkg=linux status=fixed -- confirmed",
			outcome: triagebot.OutcomeSelected,
		},
		{
			name:    "clear affectedness",
			body:    "/clear release=1592.15 pkg=linux -- obsolete",
			outcome: triagebot.OutcomeSelected,
		},
		{
			name:    "affectedness of unknown package",
			body:    "/affectedness release=1592.15 pkg=missing status=fixed -- confirmed",
			outcome: triagebot.OutcomeRejected,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			rec := testRecord()
			before := cloneRecord(t, rec)
			applied := cloneRecord(t, rec)
			command, err := triagebot.ParseComment(tc.body)
			require.NoError(t, err)

			applyErr := command.Apply(applied)
			s, err := triagebot.PrepareAuthorizedBatch(rec, []triagebot.Comment{batchComment(1, tc.body)},
				allowedAuthors(t, "alice"))
			require.NoError(t, err)

			require.Len(t, s.Results, 1)
			assert.Equal(t, tc.outcome, s.Results[0].Outcome)
			assert.Equal(t, tc.outcome == triagebot.OutcomeSelected, s.Changed)
			assert.Equal(t, *applied, s.Record)
			assert.Equal(t, before, rec)
			if tc.outcome == triagebot.OutcomeRejected {
				require.Error(t, applyErr)
				require.Error(t, s.Results[0].Err)
				assert.Equal(t, before, applied)
				assert.Empty(t, s.Results[0].CommandLine)
			} else {
				require.NoError(t, applyErr)
				require.NoError(t, s.Results[0].Err)
				assert.Equal(t, tc.body, s.Results[0].CommandLine)
			}
		})
	}
}
