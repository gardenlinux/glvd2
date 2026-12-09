package triagebot_test

import (
	"net/http"
	"testing"

	"github.com/gardenlinux/glvd2/internal/triagebot"
	gogithub "github.com/google/go-github/v93/github"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestProcessorIgnoresIssuesWithoutCVELabel(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name   string
		title  string
		labels []*gogithub.Label
	}{
		{"unlabeled CVE", "CVE-2024-1234", nil},
		{"ordinary issue", "ordinary discussion", nil},
		{"different label", "CVE-2024-1234", []*gogithub.Label{{Name: "security"}}},
		{"label prefix", "CVE-2024-1234", []*gogithub.Label{{Name: "cve-triage"}}},
		{"label suffix", "CVE-2024-1234", []*gogithub.Label{{Name: "not-cve"}}},
		{"nil label", "CVE-2024-1234", []*gogithub.Label{nil}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			f := newProcessorFixture()
			f.issue.Labels = tc.labels
			f.issue.Title = new(tc.title)
			before := cloneRecord(t, f.rec)
			s := f.processor(t, processorConfig())

			require.NoError(t, s.ProcessIssue(t.Context(), 42))

			f.mu.Lock()
			defer f.mu.Unlock()

			assert.Equal(t, map[string]int{"GET " + processorIssuePath: 1}, f.requests)
			assert.Equal(t, before, f.rec)
			assert.Zero(t, f.writes)
			assert.Zero(t, f.posts)
		})
	}
}

func TestProcessorAcceptsCVELabelRegardlessOfCase(t *testing.T) {
	t.Parallel()

	for _, label := range []string{"cve", "CVE", "CvE"} {
		t.Run(label, func(t *testing.T) {
			t.Parallel()

			f := newProcessorFixture()
			f.rec.Meta.IssueNumber = 0
			f.issue.Labels = []*gogithub.Label{nil, {Name: "unrelated"}, {Name: label}}
			s := f.processor(t, processorConfig())

			require.NoError(t, s.ProcessIssue(t.Context(), 42))

			f.mu.Lock()
			defer f.mu.Unlock()

			assert.Equal(t, 42, f.rec.Meta.IssueNumber)
			assert.Equal(t, 1, f.writes)
			assert.Equal(t, 1, f.posts)
			assert.Equal(t, 1, f.requests["GET /search/issues"])
		})
	}
}

func TestIssueSearchFiltersLabelsAndTitlesBeforeCountingMatches(t *testing.T) {
	t.Parallel()

	rec := testRecord()
	rec.Meta.IssueNumber = 0
	var issues []*gogithub.Issue
	for number := 1; number <= 11; number++ {
		unlabeled := issueFixture(number, rec.ID, "open")
		unlabeled.Labels = nil
		issues = append(issues, unlabeled, issueFixture(number+11, rec.ID+"5", "open"))
	}

	want := issueFixture(42, rec.ID, "closed")
	want.Labels = []*gogithub.Label{{Name: "CVE"}}
	issues = append(issues, want)
	client := threadTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, `repo:org/repo is:issue label:cve in:title "CVE-2024-1234"`, r.URL.Query().Get("q"))
		writeIssueSearchPage(t, w, issues, len(issues))
	})
	s := triagebot.NewIssueService(client, "org", "repo")

	issue, err := s.ResolveAssessmentIssue(t.Context(), rec, nil)

	require.NoError(t, err)
	assert.Equal(t, want, issue)
	assert.Zero(t, rec.Meta.IssueNumber)
}

func TestProcessorRechecksLabelOnRetry(t *testing.T) {
	t.Parallel()

	f := newProcessorFixture()
	f.rec.Meta.IssueNumber = 0
	before := cloneRecord(t, f.rec)
	f.hook = func(w http.ResponseWriter, r *http.Request) bool {
		if r.Method != http.MethodPut {
			return false
		}

		f.issue.Labels = nil
		w.WriteHeader(http.StatusConflict)
		return true
	}

	cfg := processorConfig()
	cfg.Attempts = 2
	s := f.processor(t, cfg)

	require.NoError(t, s.ProcessIssue(t.Context(), 42))

	f.mu.Lock()
	defer f.mu.Unlock()

	assert.Equal(t, 2, f.requests["GET "+processorIssuePath])
	assert.Equal(t, 1, f.requests["GET "+processorCommentsPath])
	assert.Equal(t, 1, f.requests["PUT "+processorAssessmentPath])
	assert.Equal(t, before, f.rec)
	assert.Zero(t, f.writes)
	assert.Zero(t, f.posts)
}
