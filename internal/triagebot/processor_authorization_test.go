package triagebot_test

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestProcessorRejectsInactiveMembersWithoutBinding(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name  string
		setup func(*processorFixture)
	}{
		{"pending", func(f *processorFixture) { f.memberships["alice"] = "pending" }},
		{"absent", func(f *processorFixture) { delete(f.memberships, "alice") }},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			f := newProcessorFixture()
			f.rec.Meta.IssueNumber = 0
			tc.setup(f)
			s := f.processor(t, processorConfig())

			require.NoError(t, s.ProcessIssue(t.Context(), 42))

			f.mu.Lock()
			defer f.mu.Unlock()

			assert.Zero(t, f.writes)
			assert.Zero(t, f.rec.Meta.IssueNumber)
			assert.Equal(t, 1, f.posts)
			assert.Contains(t, f.acknowledgement, "**Rejected.**")
		})
	}
}

func TestProcessorLeavesWholeBatchOutstandingOnMembershipFailure(t *testing.T) {
	t.Parallel()

	f := newProcessorFixture()
	before := cloneRecord(t, f.rec)
	newer := humanComment(2, "/not-relevant -- unresolved author")
	newer.User.Login = new("bob")
	f.comments = append(f.comments, newer)
	f.hook = respondWith(http.MethodGet, processorTeamPath+"/memberships/bob", http.StatusServiceUnavailable)
	s := f.processor(t, processorConfig())

	require.Error(t, s.ProcessIssue(t.Context(), 42))

	f.mu.Lock()
	defer f.mu.Unlock()

	assert.Equal(t, 3, f.requests["GET "+processorTeamPath+"/memberships/alice"])
	assert.Equal(t, 3, f.requests["GET "+processorTeamPath+"/memberships/bob"])
	assert.Equal(t, before, f.rec)
	assert.Zero(t, f.writes)
	assert.Zero(t, f.posts)
}

func TestProcessorRechecksBindingAfterConflict(t *testing.T) {
	t.Parallel()

	f := newProcessorFixture()
	f.rec.Meta.IssueNumber = 0
	f.hook = func(w http.ResponseWriter, r *http.Request) bool {
		if r.Method != http.MethodPut {
			return false
		}

		f.rec.Meta.IssueNumber = 43
		w.WriteHeader(http.StatusConflict)
		return true
	}
	s := f.processor(t, processorConfig())

	require.Error(t, s.ProcessIssue(t.Context(), 42))

	f.mu.Lock()
	defer f.mu.Unlock()

	assert.Equal(t, 43, f.rec.Meta.IssueNumber)
	assert.Equal(t, 1, f.requests["PUT "+processorAssessmentPath])
	assert.Zero(t, f.writes)
	assert.Equal(t, 1, f.posts)
	assert.Contains(t, f.acknowledgement, `href="https://github.com/org/repo/issues/43"`)
}
