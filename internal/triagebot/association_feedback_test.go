package triagebot_test

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"testing"

	"github.com/gardenlinux/glvd2/internal/triagebot"
	gogithub "github.com/google/go-github/v93/github"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestProcessorReportsAssociationConflictsInCallingIssue(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name    string
		bound   bool
		matches []int
		wantErr error
	}{
		{"stored association", true, nil, triagebot.ErrIssueAssociationConflict},
		{"different sole search match", false, []int{43}, triagebot.ErrAmbiguousIssue},
		{"duplicate including caller", false, []int{42, 43}, triagebot.ErrAmbiguousIssue},
		{"duplicates excluding caller", false, []int{43, 44}, triagebot.ErrAmbiguousIssue},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			f := newProcessorFixture()
			f.rec.Meta.IssueNumber = 0
			if tc.bound {
				f.rec.Meta.IssueNumber = 43
			}

			f.issues = nil
			for _, number := range tc.matches {
				f.issues = append(f.issues, issueFixture(number, f.rec.ID, "closed"))
			}

			before := cloneRecord(t, f.rec)
			s := f.processor(t, processorConfig())

			require.ErrorIs(t, s.ProcessIssue(t.Context(), 42), tc.wantErr)
			require.NoError(t, s.ProcessIssue(t.Context(), 42))

			f.mu.Lock()
			defer f.mu.Unlock()

			assert.Equal(t, before, f.rec)
			assert.Zero(t, f.writes)
			assert.Equal(t, 1, f.posts, "handled rejection must not be posted again")
			assert.Contains(t, f.acknowledgement, `href="https://github.com/org/repo/issues/43"`)
			for _, number := range tc.matches {
				assert.Contains(
					t,
					f.acknowledgement,
					fmt.Sprintf(`href="https://github.com/org/repo/issues/%d"`, number),
				)
			}

			assert.Contains(t, f.acknowledgement, "No changes were committed")
			assert.Contains(t, f.acknowledgement, "**Rejected.**")
			assert.NotContains(t, f.acknowledgement, "**Applied.**")
			ids, err := triagebot.ParseAcknowledgement(f.acknowledgement)
			require.NoError(t, err)
			assert.Equal(t, []int64{1}, ids)
			if tc.bound {
				assert.Zero(t, f.requests["GET /search/issues"])
			} else {
				assert.Equal(t, 1, f.requests["GET /search/issues"])
			}
		})
	}
}

func TestProcessorReportsBoundedConflictCountsAndLinks(t *testing.T) {
	t.Parallel()

	for _, count := range []int{2, 10, 11, 12} {
		t.Run(strconv.Itoa(count), func(t *testing.T) {
			t.Parallel()

			f := newProcessorFixture()
			f.rec.Meta.IssueNumber = 0
			f.issues = nil
			for number := 42; number < 42+count; number++ {
				f.issues = append(f.issues, issueFixture(number, f.rec.ID, "open"))
			}

			before := cloneRecord(t, f.rec)
			s := f.processor(t, processorConfig())

			require.ErrorIs(t, s.ProcessIssue(t.Context(), 42), triagebot.ErrAmbiguousIssue)

			f.mu.Lock()
			defer f.mu.Unlock()

			shown := min(count, 11)
			qualifier := ""
			if count >= 11 {
				qualifier = "at least "
			}

			assert.Contains(t, f.acknowledgement, fmt.Sprintf("found %s%d issues for %s", qualifier, shown, f.rec.ID))
			assert.Equal(t, shown, strings.Count(f.acknowledgement, "- Existing issue:"))
			for number := 42; number < 42+shown; number++ {
				assert.Contains(
					t,
					f.acknowledgement,
					fmt.Sprintf(`href="https://github.com/org/repo/issues/%d"`, number),
				)
			}

			assert.NotContains(t, f.acknowledgement, `href="https://github.com/org/repo/issues/53"`)
			assert.Contains(t, f.acknowledgement, "No changes were committed")
			assert.Equal(t, 1, f.posts)
			assert.Equal(t, 1, f.requests["GET /search/issues"])
			assert.Zero(t, f.writes)
			assert.Equal(t, before, f.rec)
		})
	}
}

func TestProcessorBindsCallingIssueMissingFromSearchIndex(t *testing.T) {
	t.Parallel()

	f := newProcessorFixture()
	f.rec.Meta.IssueNumber = 0
	f.issues = []*gogithub.Issue{}
	s := f.processor(t, processorConfig())

	require.NoError(t, s.ProcessIssue(t.Context(), 42))

	f.mu.Lock()
	defer f.mu.Unlock()

	assert.Equal(t, 42, f.rec.Meta.IssueNumber)
	assert.Equal(t, 1, f.writes)
	assert.Equal(t, 1, f.posts)
	assert.Contains(t, f.acknowledgement, "**Applied.**")
}

func TestProcessorRetriesIncompleteSearchWithoutAcknowledging(t *testing.T) {
	t.Parallel()

	f := newProcessorFixture()
	f.rec.Meta.IssueNumber = 0
	f.hook = func(w http.ResponseWriter, r *http.Request) bool {
		if r.URL.Path != "/search/issues" {
			return false
		}

		writeRepositoryResponse(t, w, `{"total_count":1,"incomplete_results":true,"items":[]}`)
		return true
	}

	s := f.processor(t, processorConfig())

	err := s.ProcessIssue(t.Context(), 42)

	require.ErrorIs(t, err, triagebot.ErrIssueSearchIncomplete)

	f.mu.Lock()
	defer f.mu.Unlock()

	assert.Equal(t, 3, f.requests["GET /search/issues"])
	assert.Zero(t, f.writes)
	assert.Zero(t, f.posts)
	assert.Zero(t, f.rec.Meta.IssueNumber)
}

func TestProcessorPersistsNoOpAssociationOnce(t *testing.T) {
	t.Parallel()

	f := newProcessorFixture()
	f.rec.Meta.IssueNumber = 0
	f.comments = []*gogithub.IssueComment{humanComment(1, "/not-relevant -- previous state reason")}
	before := cloneRecord(t, f.rec)
	s := f.processor(t, processorConfig())

	require.NoError(t, s.ProcessIssue(t.Context(), 42))

	f.mu.Lock()
	f.comments = append(f.comments, humanComment(2, "/not-relevant -- previous state reason"))
	f.mu.Unlock()

	require.NoError(t, s.ProcessIssue(t.Context(), 42))

	f.mu.Lock()
	defer f.mu.Unlock()

	before.Meta.IssueNumber = 42
	assert.Equal(t, before, f.rec)
	assert.Equal(t, 1, f.writes)
	assert.Equal(t, 2, f.posts)
	assert.Equal(t, 1, f.requests["GET /search/issues"])
	assert.Equal(t, "triage(CVE-2024-1234): update", strings.SplitN(f.message, "\n", 2)[0])
}

func TestProcessorRecoversAssociationOnlyWrite(t *testing.T) {
	t.Parallel()

	f := newProcessorFixture()
	f.rec.Meta.IssueNumber = 0
	f.comments = []*gogithub.IssueComment{humanComment(1, "/not-relevant -- previous state reason")}
	f.writeResponse = `{}`
	s := f.processor(t, processorConfig())

	require.NoError(t, s.ProcessIssue(t.Context(), 42))

	f.mu.Lock()
	defer f.mu.Unlock()

	assert.Equal(t, 42, f.rec.Meta.IssueNumber)
	assert.Equal(t, 1, f.writes)
	assert.Equal(t, 1, f.posts)
	assert.Equal(t, 1, f.requests["GET /search/issues"])
	assert.Contains(t, f.acknowledgement, "**Already matching.**")
}
