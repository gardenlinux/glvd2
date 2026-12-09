package triagebot_test

import (
	"net/http"
	"strings"
	"testing"

	"github.com/gardenlinux/glvd2/internal/assessment"
	"github.com/gardenlinux/glvd2/internal/triagebot"
	gogithub "github.com/google/go-github/v93/github"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNewProcessorRejectsInvalidConfiguration(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		edit func(*triagebot.ProcessorConfig)
	}{
		{"issue owner", func(c *triagebot.ProcessorConfig) { c.IssueOwner = "" }},
		{"issue repository", func(c *triagebot.ProcessorConfig) { c.IssueRepository = "" }},
		{"organization", func(c *triagebot.ProcessorConfig) { c.Organization = "" }},
		{"security team", func(c *triagebot.ProcessorConfig) { c.SecurityTeam = "" }},
		{"bot user ID", func(c *triagebot.ProcessorConfig) { c.BotUserID = 0 }},
		{"assessment branch", func(c *triagebot.ProcessorConfig) { c.Assessment.Branch = "" }},
		{"negative attempts", func(c *triagebot.ProcessorConfig) { c.Attempts = -1 }},
		{"negative retry delay", func(c *triagebot.ProcessorConfig) { c.RetryDelay = -1 }},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			cfg := processorConfig()
			tc.edit(&cfg)

			client, err := gogithub.NewClient()
			require.NoError(t, err)

			s, err := triagebot.NewProcessor(client, cfg)
			require.Error(t, err)
			assert.Nil(t, s)
		})
	}
}

func TestProcessorCommitsAndAcknowledgesCompleteBatch(t *testing.T) {
	t.Parallel()

	f := newProcessorFixture()
	before := cloneRecord(t, f.rec)
	unauthorized := humanComment(5, "/not-relevant -- unauthorized newer command")
	unauthorized.User.Login = new("outsider")
	f.comments = []*gogithub.IssueComment{
		humanComment(1, "/not-relevant -- older reason"), humanComment(2, "/relevant pkg=linux -- confirmed"),
		humanComment(3, "/clear release=1592.15 pkg=linux -- use automatic package result"),
		humanComment(4, "/affectedness -- invalid"), unauthorized, humanComment(6, "ordinary discussion"),
	}
	s := f.processor(t, processorConfig())

	require.NoError(t, s.ProcessIssue(t.Context(), 42))

	f.mu.Lock()
	defer f.mu.Unlock()

	assert.Equal(t, 1, f.writes)
	assert.Equal(t, 1, f.posts)
	assert.Equal(
		t,
		assessment.ManualScreening{
			Status: assessment.RelevanceRelevant, Packages: []string{"linux"}, Justification: "confirmed",
		},
		f.rec.Screening.Manual,
	)
	assert.Empty(t, f.rec.Releases["1592.15"].Manual.Packages)
	assert.Equal(t, before.Upstream, f.rec.Upstream)
	assert.Equal(t, before.Releases["1592.15"].Auto, f.rec.Releases["1592.15"].Auto)
	assert.True(t, strings.HasPrefix(f.message,
		"triage(CVE-2024-1234): update\n\nIssue #42.\n"))
	assert.Contains(t, f.message, "@alice in comment 3")
	assert.Contains(t, f.message, "use automatic package result")
	assert.NotContains(t, f.message, "unauthorized newer command")
	assert.Contains(t, f.acknowledgement, "**Applied.**")
	assert.Contains(t, f.acknowledgement, "**Superseded.**")
	assert.Equal(t, 2, strings.Count(f.acknowledgement, "**Rejected.**"))

	ids, err := triagebot.ParseAcknowledgement(f.acknowledgement)
	require.NoError(t, err)

	assert.Equal(t, []int64{1, 2, 3, 4, 5}, ids)
	assert.Equal(t, 1, f.requests["GET "+processorTeamPath+"/memberships/alice"])
}

func TestProcessorCommitsOnlyParsedCommandLines(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name    string
		body    string
		command string
	}{
		{
			name:    "outer whitespace and blank lines",
			body:    "\r\n  /relevant pkg=linux\t-- confirmed  reachable  \n\t\n",
			command: "/relevant pkg=linux\t-- confirmed  reachable",
		},
		{
			name:    "package arguments and reason",
			body:    "/affectedness status=fixed pkg=linux release=1592.15 -- fix included",
			command: "/affectedness status=fixed pkg=linux release=1592.15 -- fix included",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			f := newProcessorFixture()
			f.comments = []*gogithub.IssueComment{humanComment(1, tc.body)}
			s := f.processor(t, processorConfig())

			require.NoError(t, s.ProcessIssue(t.Context(), 42))

			f.mu.Lock()
			defer f.mu.Unlock()

			assert.Equal(t, 1, f.writes)
			assert.Equal(t, "triage(CVE-2024-1234): update\n\nIssue #42.\n"+
				"\nRequested by @alice in comment 1.\n\n"+tc.command+"\n", f.message)
		})
	}
}

func TestProcessorRejectsMultilineCommandComments(t *testing.T) {
	t.Parallel()

	for _, body := range []string{
		"/relevant pkg=linux -- confirmed\n\nGLVD2-Baseline: true",
		"/relevant\n-- confirmed",
	} {
		t.Run(body, func(t *testing.T) {
			t.Parallel()

			f := newProcessorFixture()
			f.comments = []*gogithub.IssueComment{humanComment(1, body)}
			s := f.processor(t, processorConfig())

			require.NoError(t, s.ProcessIssue(t.Context(), 42))

			f.mu.Lock()
			defer f.mu.Unlock()

			assert.Zero(t, f.writes)
			assert.Empty(t, f.message)
			assert.Equal(t, 1, f.posts)
			assert.Contains(t, f.acknowledgement, "**Rejected.**")
		})
	}
}

func TestProcessorCommitsNewAssociationsEvenWithoutCommandChanges(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name   string
		body   string
		bound  bool
		writes int
		bind   bool
	}{
		{"existing match", "/not-relevant -- previous state reason", true, 0, true},
		{"unbound no-op match", "/not-relevant -- previous state reason", false, 1, true},
		{"bind mutation", "/relevant pkg=linux -- confirmed", false, 1, true},
		{"invalid command", "/affectedness -- invalid", false, 1, true},
		{"invalid target", "/affectedness release=missing pkg=linux status=affected -- reason", false, 1, true},
		{"missing clear target", "/clear release=1592.15 pkg=missing -- reason", true, 0, true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			f := newProcessorFixture()
			if !tc.bound {
				f.rec.Meta.IssueNumber = 0
			}

			f.comments = []*gogithub.IssueComment{humanComment(1, tc.body)}
			s := f.processor(t, processorConfig())

			require.NoError(t, s.ProcessIssue(t.Context(), 42))

			f.mu.Lock()
			defer f.mu.Unlock()

			assert.Equal(t, tc.writes, f.writes)
			assert.Equal(t, 1, f.posts)
			assert.Equal(t, tc.bind, f.rec.Meta.IssueNumber == 42)
			if tc.writes == 0 {
				assert.NotContains(t, f.acknowledgement, "**Applied.**")
				assert.NotContains(t, f.acknowledgement, "view commit")
			}
		})
	}
}

func TestProcessorNoOutstandingCommandsMakesNoAssessmentRequests(t *testing.T) {
	t.Parallel()

	f := newProcessorFixture()
	f.comments = append(f.comments,
		appComment(2, testAcknowledgement(t, 1)),
		humanComment(3, "ordinary discussion"),
		appComment(4, "/clear screening -- ignored bot command"),
		humanComment(5, "Supporting evidence\n\n/relevant pkg=linux -- confirmed"),
		humanComment(6, "/usr/lib/x86_64-linux-gnu/libssl.so crashes"),
		humanComment(7, "/relevnt -- typo"),
	)
	s := f.processor(t, processorConfig())

	require.NoError(t, s.ProcessIssue(t.Context(), 42))

	f.mu.Lock()
	defer f.mu.Unlock()

	assert.Zero(t, f.requests["GET "+processorAssessmentPath])
	assert.Zero(t, f.requests["GET "+processorTeamPath])
	assert.Zero(t, f.writes)
	assert.Zero(t, f.posts)
}

func TestProcessorRejectsCommandsForMissingAssessment(t *testing.T) {
	t.Parallel()

	f := newProcessorFixture()
	f.comments = []*gogithub.IssueComment{
		humanComment(1, "/relevant pkg=linux -- confirmed"), humanComment(2, "ordinary discussion"),
	}
	f.hook = respondWith(http.MethodGet, processorAssessmentPath, http.StatusNotFound)
	s := f.processor(t, processorConfig())

	require.NoError(t, s.ProcessIssue(t.Context(), 42))
	require.NoError(t, s.ProcessIssue(t.Context(), 42))

	f.mu.Lock()
	defer f.mu.Unlock()

	assert.Zero(t, f.writes)
	assert.Equal(t, 1, f.posts, "handled rejection must not be posted again")
	assert.Contains(t, f.acknowledgement, "**Rejected.**")
	assert.Contains(t, f.acknowledgement, "no assessment exists for CVE-2024-1234 on branch main")
	assert.NotContains(t, f.acknowledgement, "Issue association conflict")

	ids, err := triagebot.ParseAcknowledgement(f.acknowledgement)
	require.NoError(t, err)
	assert.Equal(t, []int64{1}, ids)
}
