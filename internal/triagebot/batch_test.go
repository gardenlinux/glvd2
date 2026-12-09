package triagebot_test

import (
	"slices"
	"testing"
	"time"

	"github.com/gardenlinux/glvd2/internal/assessment"
	"github.com/gardenlinux/glvd2/internal/triagebot"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func batchComment(id int64, body string) triagebot.Comment {
	return triagebot.Comment{
		ID:        id,
		Author:    "alice",
		CreatedAt: time.Date(2026, time.January, 1, 0, 0, 0, 0, time.UTC).Add(time.Duration(id) * time.Second),
		Body:      body,
	}
}

func resultFor(t *testing.T, results []triagebot.CommentResult, id int64) triagebot.CommentResult {
	t.Helper()

	for _, result := range results {
		if result.Comment.ID == id {
			return result
		}
	}

	t.Fatalf("no result for comment %d", id)

	return triagebot.CommentResult{}
}

func TestPrepareBatchLatestValidCommandWins(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name         string
		first        string
		last         string
		lastOutcome  triagebot.BatchOutcome
		wantDecision assessment.ManualScreening
	}{
		{
			name:  "replacement",
			first: "/relevant pkg=linux -- first decision", last: "/not-relevant -- final decision",
			lastOutcome: triagebot.OutcomeSelected,
			wantDecision: assessment.ManualScreening{
				Status: assessment.RelevanceNotRelevant, Justification: "final decision",
			},
		},
		{
			name:  "clear supersedes set",
			first: "/relevant pkg=linux -- first decision", last: "/clear screening -- use automatic screening",
			lastOutcome: triagebot.OutcomeSelected,
		},
		{
			name:  "set supersedes clear",
			first: "/clear screening -- use automatic screening", last: "/relevant pkg=linux -- confirmed",
			lastOutcome: triagebot.OutcomeSelected,
			wantDecision: assessment.ManualScreening{
				Status: assessment.RelevanceRelevant, Packages: []string{"linux"}, Justification: "confirmed",
			},
		},
		{
			name:  "latest matches starting state",
			first: "/relevant pkg=linux -- first decision", last: "/not-relevant -- previous state reason",
			lastOutcome: triagebot.OutcomeAlreadyMatching,
			wantDecision: assessment.ManualScreening{
				Status: assessment.RelevanceNotRelevant, Justification: "previous state reason",
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			rec := testRecord()
			before := cloneRecord(t, rec)
			// Input is newest-first, output is oldest-first.
			comments := []triagebot.Comment{batchComment(2, tc.last), batchComment(1, tc.first)}
			originalComments := slices.Clone(comments)
			want := cloneRecord(t, rec)
			want.Screening.Manual = tc.wantDecision

			s, err := triagebot.PrepareAuthorizedBatch(rec, comments, allowedAuthors(t, "alice"))
			require.NoError(t, err)

			assert.Equal(t, *want, s.Record)
			assert.Equal(t, tc.lastOutcome == triagebot.OutcomeSelected, s.Changed)

			require.Len(t, s.Results, 2)

			assert.Equal(t, triagebot.CommentResult{
				Comment: comments[1], CommandLine: tc.first, Outcome: triagebot.OutcomeSuperseded, SupersededBy: 2,
			}, s.Results[0])

			assert.Equal(t, triagebot.CommentResult{
				Comment: comments[0], CommandLine: tc.last, Outcome: tc.lastOutcome,
			}, s.Results[1])

			assert.Equal(t, before, rec)
			assert.Equal(t, originalComments, comments)
		})
	}
}

func TestPrepareBatchSupersedesSamePackage(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name  string
		first string
		last  string
		clear bool
	}{
		{
			name:  "affectedness supersedes affectedness",
			first: "/affectedness release=1592.15 pkg=linux status=fixed -- first",
			last:  "/affectedness release=1592.15 pkg=linux status=affected -- final",
		},
		{
			name:  "clear supersedes affectedness",
			first: "/affectedness release=1592.15 pkg=linux status=fixed -- first",
			last:  "/clear release=1592.15 pkg=linux -- final",
			clear: true,
		},
		{
			name:  "affectedness supersedes clear",
			first: "/clear release=1592.15 pkg=linux -- first",
			last:  "/affectedness release=1592.15 pkg=linux status=affected -- final",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			rec := testRecord()
			before := cloneRecord(t, rec)
			want := cloneRecord(t, rec)
			if tc.clear {
				delete(want.Releases["1592.15"].Manual.Packages, "pkg:deb/gardenlinux/linux")
			} else {
				want.Releases["1592.15"].Manual.Packages["pkg:deb/gardenlinux/linux"] = assessment.PackageOverride{
					Status: assessment.ReleaseStatusAffected, Justification: "final",
				}
			}

			comments := []triagebot.Comment{batchComment(1, tc.first), batchComment(2, tc.last)}

			s, err := triagebot.PrepareAuthorizedBatch(rec, comments, allowedAuthors(t, "alice"))
			require.NoError(t, err)

			assert.True(t, s.Changed)
			assert.Equal(t, *want, s.Record)

			require.Len(t, s.Results, 2)

			assert.Equal(t, triagebot.CommentResult{
				Comment: comments[0], CommandLine: tc.first, Outcome: triagebot.OutcomeSuperseded, SupersededBy: 2,
			}, s.Results[0])
			assert.Equal(
				t,
				triagebot.CommentResult{Comment: comments[1], CommandLine: tc.last, Outcome: triagebot.OutcomeSelected},
				s.Results[1],
			)

			assert.Equal(t, before, rec)
		})
	}
}

func TestPrepareBatchMissingClearScopes(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name       string
		first      string
		last       string
		superseded bool
	}{
		{
			name:  "different missing packages",
			first: "/clear release=1592.15 pkg=missing-one -- reason",
			last:  "/clear release=1592.15 pkg=missing-two -- reason",
		},
		{
			name:  "different releases",
			first: "/clear release=1592.15 pkg=missing -- reason",
			last:  "/clear release=2150.8.0 pkg=missing -- reason",
		},
		{
			name:       "same missing short name",
			first:      "/clear release=1592.15 pkg=missing -- first",
			last:       "/clear release=1592.15 pkg=missing -- last",
			superseded: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			rec := testRecord()
			before := cloneRecord(t, rec)
			comments := []triagebot.Comment{batchComment(1, tc.first), batchComment(2, tc.last)}
			want := []triagebot.CommentResult{
				{Comment: comments[0], CommandLine: tc.first, Outcome: triagebot.OutcomeAlreadyMatching},
				{Comment: comments[1], CommandLine: tc.last, Outcome: triagebot.OutcomeAlreadyMatching},
			}
			if tc.superseded {
				want[0].Outcome = triagebot.OutcomeSuperseded
				want[0].SupersededBy = comments[1].ID
			}

			s, err := triagebot.PrepareAuthorizedBatch(rec, comments, allowedAuthors(t, "alice"))
			require.NoError(t, err)

			assert.Equal(t, want, s.Results)
			assert.False(t, s.Changed)
			assert.Equal(t, *before, s.Record)
			assert.Equal(t, before, rec)
		})
	}
}

func TestPrepareBatchIndependentScopes(t *testing.T) {
	t.Parallel()

	rec := testRecord()
	before := cloneRecord(t, rec)
	comments := []triagebot.Comment{
		batchComment(1, "/relevant pkg=linux -- confirmed"),
		batchComment(2, "/affectedness release=1592.15 pkg=linux status=fixed -- fixed here"),
		batchComment(3, "/affectedness release=1592.15 pkg=openssl status=affected -- confirmed here"),
		batchComment(4, "/affectedness release=2150.8.0 pkg=linux status=unknown -- investigation pending"),
		batchComment(5, "/clear release=1592.15 pkg=linux -- automatic data corrected"),
	}
	want := cloneRecord(t, rec)
	want.Screening.Manual = assessment.ManualScreening{
		Status: assessment.RelevanceRelevant, Packages: []string{"linux"}, Justification: "confirmed",
	}
	delete(want.Releases["1592.15"].Manual.Packages, "pkg:deb/gardenlinux/linux")
	want.Releases["1592.15"].Manual.Packages["pkg:deb/gardenlinux/openssl"] = assessment.PackageOverride{
		Status: assessment.ReleaseStatusAffected, Justification: "confirmed here",
	}

	rd := want.Releases["2150.8.0"]
	rd.Manual.Packages = map[string]assessment.PackageOverride{
		"pkg:deb/gardenlinux/linux": {Status: assessment.ReleaseStatusUnknown, Justification: "investigation pending"},
	}
	want.Releases["2150.8.0"] = rd

	s, err := triagebot.PrepareAuthorizedBatch(rec, comments, allowedAuthors(t, "alice"))
	require.NoError(t, err)

	assert.True(t, s.Changed)
	assert.Equal(t, *want, s.Record)
	require.Len(t, s.Results, len(comments))
	for _, id := range []int64{1, 3, 4, 5} {
		result := resultFor(t, s.Results, id)
		assert.Equal(t, triagebot.OutcomeSelected, result.Outcome)
		require.NoError(t, result.Err)
	}

	assert.Equal(t, int64(5), resultFor(t, s.Results, 2).SupersededBy)
	assert.Equal(t, before, rec)
}

func TestPrepareBatchRejectionsDoNotSuppressValidCommands(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name   string
		body   string
		member bool
	}{
		{"missing reason", "/relevant", true},
		{"multiple commands", "/clear screening -- reason\n/relevant pkg=linux -- reason", true},
		{"untargeted clear", "/clear -- reason", true},
		{"clear screening without reason", "/clear screening", true},
		{"conflicting clear targets", "/clear screening release=1592.15 pkg=linux -- reason", true},
		{"multiline reason", "/not-relevant -- reason\ncontinued", true},
		{"unknown release", "/affectedness release=missing pkg=linux status=fixed -- reason", true},
		{"unknown package", "/affectedness release=1592.15 pkg=missing status=fixed -- reason", true},
		{"purl target", "/clear release=1592.15 pkg=pkg:deb/gardenlinux/linux -- reason", true},
		{"invalid status", "/affectedness release=1592.15 pkg=linux status=invalid -- reason", true},
		{"unauthorized relevance", "/relevant pkg=linux -- reason", false},
		{"unauthorized clear", "/clear release=1592.15 pkg=linux -- reason", false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			rec := testRecord()
			before := cloneRecord(t, rec)
			last := batchComment(3, tc.body)
			last.Author = "bob"
			comments := []triagebot.Comment{
				batchComment(1, "/relevant pkg=linux -- confirmed"),
				batchComment(2, "/affectedness release=1592.15 pkg=linux status=fixed -- confirmed"),
				last,
			}

			decision := triagebot.AuthorizationDenied
			if tc.member {
				decision = triagebot.AuthorizationAllowed
			}

			checks := checkedAuthors(t,
				triagebot.Authorization{Author: "alice", Decision: triagebot.AuthorizationAllowed},
				triagebot.Authorization{Author: "bob", Decision: decision},
			)

			s, err := triagebot.PrepareAuthorizedBatch(rec, comments, checks)
			require.NoError(t, err)

			require.Len(t, s.Results, 3)
			assert.Equal(t, triagebot.OutcomeSelected, s.Results[0].Outcome)
			assert.Equal(t, triagebot.OutcomeSelected, s.Results[1].Outcome)
			assert.Equal(t, triagebot.OutcomeRejected, s.Results[2].Outcome)

			require.Error(t, s.Results[2].Err)
			assert.Zero(t, s.Results[2].SupersededBy)
			assert.Equal(t, assessment.RelevanceRelevant, s.Record.Screening.Manual.Status)
			assert.Equal(t, assessment.ReleaseStatusFixed,
				s.Record.Releases["1592.15"].Manual.Packages["pkg:deb/gardenlinux/linux"].Status)
			assert.Equal(t, before, rec)
		})
	}
}

func TestPrepareBatchAlreadyMatching(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name    string
		body    string
		prepare func(*assessment.Record)
	}{
		{"global", "/not-relevant -- previous state reason", nil},
		{"affectedness", "/affectedness release=1592.15 pkg=linux status=not-affected -- old override", nil},
		{"clear automatic package", "/clear release=2150.8.0 pkg=linux -- reason", nil},
		{"clear missing package", "/clear release=1592.15 pkg=missing -- reason", nil},
		{"clear screening", "/clear screening -- reason", func(rec *assessment.Record) {
			rec.Screening.Manual = assessment.ManualScreening{}
		}},
		{"package list in other order", "/relevant pkg=openssl,linux -- confirmed", func(rec *assessment.Record) {
			rec.Screening.Manual = assessment.ManualScreening{
				Status:        assessment.RelevanceRelevant,
				Packages:      []string{"linux", "openssl"},
				Justification: "confirmed",
			}
		}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			rec := testRecord()
			if tc.prepare != nil {
				tc.prepare(rec)
			}

			before := cloneRecord(t, rec)
			comment := batchComment(1, tc.body)

			s, err := triagebot.PrepareAuthorizedBatch(rec, []triagebot.Comment{comment}, allowedAuthors(t, "alice"))
			require.NoError(t, err)

			assert.False(t, s.Changed)
			assert.Equal(t, *before, s.Record)
			assert.Equal(
				t,
				[]triagebot.CommentResult{
					{Comment: comment, CommandLine: tc.body, Outcome: triagebot.OutcomeAlreadyMatching},
				},
				s.Results,
			)
			assert.Equal(t, before, rec)
		})
	}
}

func TestPrepareBatchMatchingRequiresManualState(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name    string
		body    string
		prepare func(*assessment.Record)
	}{
		{"new global reason", "/not-relevant -- new reason", nil},
		{"new package reason", "/affectedness release=1592.15 pkg=linux status=not-affected -- new reason", nil},
		{
			"automatic status is not manual affectedness",
			"/affectedness release=2150.8.0 pkg=linux status=fixed -- reason",
			nil,
		},
		{"clear empty package entry", "/clear release=1592.15 pkg=linux -- reason", func(rec *assessment.Record) {
			rec.Releases["1592.15"].Manual.Packages["pkg:deb/gardenlinux/linux"] = assessment.PackageOverride{}
		}},
		{"new package list", "/relevant pkg=linux -- confirmed", func(rec *assessment.Record) {
			rec.Screening.Manual = assessment.ManualScreening{
				Status:        assessment.RelevanceRelevant,
				Packages:      []string{"linux", "openssl"},
				Justification: "confirmed",
			}
		}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			rec := testRecord()
			if tc.prepare != nil {
				tc.prepare(rec)
			}

			before := cloneRecord(t, rec)
			comment := batchComment(1, tc.body)

			s, err := triagebot.PrepareAuthorizedBatch(rec, []triagebot.Comment{comment}, allowedAuthors(t, "alice"))
			require.NoError(t, err)

			assert.True(t, s.Changed)
			assert.Equal(
				t,
				[]triagebot.CommentResult{{Comment: comment, CommandLine: tc.body, Outcome: triagebot.OutcomeSelected}},
				s.Results,
			)
			assert.Equal(t, before, rec)
		})
	}
}

func TestPrepareBatchRepeatedManualOnlyClear(t *testing.T) {
	t.Parallel()

	rec := testRecord()
	delete(rec.Releases["1592.15"].Auto.Packages, "pkg:deb/debian/linux")
	before := cloneRecord(t, rec)
	comments := []triagebot.Comment{batchComment(1, "/clear release=1592.15 pkg=linux -- obsolete")}

	s, err := triagebot.PrepareAuthorizedBatch(rec, comments, allowedAuthors(t, "alice"))

	require.NoError(t, err)
	assert.True(t, s.Changed)
	assert.NotContains(t, s.Record.Releases["1592.15"].Manual.Packages, "pkg:deb/gardenlinux/linux")
	assert.Equal(t, before, rec)

	reloaded := cloneRecord(t, &s.Record)
	s, err = triagebot.PrepareAuthorizedBatch(reloaded, comments, allowedAuthors(t, "alice"))

	require.NoError(t, err)
	assert.False(t, s.Changed)
	assert.Equal(t, *reloaded, s.Record)
	assert.Equal(t, []triagebot.CommentResult{
		{Comment: comments[0], CommandLine: comments[0].Body, Outcome: triagebot.OutcomeAlreadyMatching},
	}, s.Results)
}

func TestPrepareBatchOrdersByCreationTimeThenID(t *testing.T) {
	t.Parallel()

	rec := testRecord()
	first := batchComment(30, "/relevant pkg=linux -- oldest")
	second := batchComment(10, "/clear screening -- next")
	third := batchComment(20, "/not-relevant -- newest")
	first.CreatedAt = second.CreatedAt.Add(-time.Second)
	third.CreatedAt = second.CreatedAt
	orders := [][]triagebot.Comment{
		{first, second, third},
		{first, third, second},
		{second, first, third},
		{second, third, first},
		{third, first, second},
		{third, second, first},
	}

	for _, comments := range orders {
		s, err := triagebot.PrepareAuthorizedBatch(rec, comments, allowedAuthors(t, "alice"))
		require.NoError(t, err)

		assert.Equal(t, []triagebot.CommentResult{
			{Comment: first, CommandLine: first.Body, Outcome: triagebot.OutcomeSuperseded, SupersededBy: third.ID},
			{Comment: second, CommandLine: second.Body, Outcome: triagebot.OutcomeSuperseded, SupersededBy: third.ID},
			{Comment: third, CommandLine: third.Body, Outcome: triagebot.OutcomeSelected},
		}, s.Results)
		assert.Equal(t, "newest", s.Record.Screening.Manual.Justification)
	}
}

func TestPrepareBatchMissingAuthorizationAborts(t *testing.T) {
	t.Parallel()

	for index, name := range []string{"earlier author unresolved", "later author unresolved"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			rec := testRecord()
			before := cloneRecord(t, rec)
			comments := []triagebot.Comment{
				batchComment(1, "/relevant pkg=linux -- earlier"),
				batchComment(2, "/not-relevant -- later"),
			}
			comments[index].Author = "unresolved"

			s, err := triagebot.PrepareAuthorizedBatch(rec, comments, allowedAuthors(t, "alice"))
			require.ErrorIs(t, err, triagebot.ErrAuthorizationUnresolved)

			assert.Equal(t, triagebot.Batch{}, s)
			assert.Equal(t, before, rec)
		})
	}
}

func TestPrepareBatchRequiresAuthorizationForInvalidCommands(t *testing.T) {
	t.Parallel()

	bodies := []string{"/relevant pkg=linux -- confirmed", "/relevant", "/relevant pkg=linux -- reason\ncontinued"}
	for _, body := range bodies {
		t.Run(body, func(t *testing.T) {
			t.Parallel()

			rec := testRecord()
			before := cloneRecord(t, rec)
			comments := []triagebot.Comment{batchComment(1, body)}

			s, err := triagebot.PrepareAuthorizedBatch(rec, comments, triagebot.Authorizations{})
			require.ErrorIs(t, err, triagebot.ErrAuthorizationUnresolved)

			assert.Equal(t, triagebot.Batch{}, s)
			assert.Equal(t, before, rec)
		})
	}
}

func TestPrepareBatchDeniedAuthorizationPrecedesSyntaxErrors(t *testing.T) {
	t.Parallel()

	for _, body := range []string{
		"/relevant", "/clear -- reason", "/clear screening -- reason\n/relevant pkg=linux -- reason",
	} {
		t.Run(body, func(t *testing.T) {
			t.Parallel()

			rec := testRecord()
			before := cloneRecord(t, rec)
			comment := batchComment(1, body)
			checks := checkedAuthors(t,
				triagebot.Authorization{Author: comment.Author, Decision: triagebot.AuthorizationDenied},
			)

			s, err := triagebot.PrepareAuthorizedBatch(rec, []triagebot.Comment{comment}, checks)
			require.NoError(t, err)

			require.Len(t, s.Results, 1)
			assert.Equal(t, triagebot.OutcomeRejected, s.Results[0].Outcome)
			require.EqualError(t, s.Results[0].Err, "@"+comment.Author+" is not authorized to triage")
			assert.Empty(t, s.Results[0].CommandLine)
			assert.False(t, s.Changed)
			assert.Equal(t, *before, s.Record)
			assert.Equal(t, before, rec)
		})
	}
}

func TestPrepareBatchIgnoresDiscussion(t *testing.T) {
	t.Parallel()

	rec := testRecord()
	before := cloneRecord(t, rec)
	comments := []triagebot.Comment{
		batchComment(1, "ordinary discussion"),
		batchComment(2, "See https://example.com/path"),
		batchComment(3, "See /relevant pkg=linux -- not really"),
		batchComment(4, "See:\n/relevant pkg=linux -- not really"),
		batchComment(5, "/usr/lib/x86_64-linux-gnu/libssl.so crashes"),
		batchComment(6, "/relevnt -- typo"),
		batchComment(7, "/rescore -- unknown command"),
	}

	s, err := triagebot.PrepareAuthorizedBatch(rec, comments, triagebot.Authorizations{})
	require.NoError(t, err)

	assert.False(t, s.Changed)
	assert.Empty(t, s.Results)
	assert.Equal(t, *before, s.Record)
	assert.Equal(t, before, rec)
}

func TestPrepareBatchRejectsInvalidInput(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		rec  *assessment.Record
		edit func(*triagebot.Comment)
	}{
		{"nil assessment", nil, nil},
		{"invalid assessment", &assessment.Record{ID: "invalid"}, nil},
		{"missing comment ID", testRecord(), func(c *triagebot.Comment) { c.ID = 0 }},
		{"negative comment ID", testRecord(), func(c *triagebot.Comment) { c.ID = -1 }},
		{"missing author", testRecord(), func(c *triagebot.Comment) { c.Author = "" }},
		{"missing creation time", testRecord(), func(c *triagebot.Comment) { c.CreatedAt = time.Time{} }},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			before := cloneRecord(t, tc.rec)
			comment := batchComment(1, "/relevant pkg=linux -- reason")
			if tc.edit != nil {
				tc.edit(&comment)
			}

			s, err := triagebot.PrepareAuthorizedBatch(tc.rec, []triagebot.Comment{comment}, allowedAuthors(t, "alice"))
			require.Error(t, err)

			assert.Equal(t, triagebot.Batch{}, s)
			assert.Equal(t, before, tc.rec)
		})
	}
}

func TestPrepareBatchRejectsDuplicateCommentIDs(t *testing.T) {
	t.Parallel()

	rec := testRecord()
	before := cloneRecord(t, rec)
	comments := []triagebot.Comment{
		batchComment(1, "/relevant pkg=linux -- reason"),
		batchComment(1, "/clear screening -- reason"),
	}

	s, err := triagebot.PrepareAuthorizedBatch(rec, comments, allowedAuthors(t, "alice"))
	require.Error(t, err)

	assert.Equal(t, triagebot.Batch{}, s)
	assert.Equal(t, before, rec)
}
