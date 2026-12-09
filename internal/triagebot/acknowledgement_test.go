package triagebot_test

import (
	"errors"
	"fmt"
	"math"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/gardenlinux/glvd2/internal/triagebot"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	testIssueURL  = "https://github.com/org/repo/issues/42"
	testCommitURL = "https://github.com/org/assessments/commit/abc123"

	// GitHub comment IDs are unique across all repositories, so IDs on one issue are large and sparse.
	storedAckCommentID    int64 = 2581234567
	storedAcknowledgement       = `## GLVD2 triage results

### <a href="https://github.com/org/repo/issues/42#issuecomment-2581234567">Comment #2581234567</a> by @alice

**Already matching.** The requested manual state is already present.

<!-- glvd2-triage-ack: 2581234567 -->
`
)

func testCommentIDs() []int64 {
	return []int64{2581234567, 2581239012, 2581301245, 2581877730}
}

// ackComment fixes the creation time because acknowledgements do not depend on it and deriving it
// from large IDs would overflow time.Duration.
func ackComment(id int64, body string) triagebot.Comment {
	return triagebot.Comment{
		ID:        id,
		Author:    "alice",
		CreatedAt: time.Date(2026, time.January, 1, 0, 0, 0, 0, time.UTC),
		Body:      body,
	}
}

func testAcknowledgement(t *testing.T, ids ...int64) string {
	t.Helper()

	results := make([]triagebot.CommentResult, 0, len(ids))
	for _, id := range ids {
		results = append(results, triagebot.CommentResult{
			Comment: ackComment(id, "/clear screening -- reason"), Outcome: triagebot.OutcomeAlreadyMatching,
		})
	}

	bodies, err := triagebot.FormatAcknowledgement(testIssueURL, "", results)
	require.NoError(t, err)

	require.Len(t, bodies, 1)
	return bodies[0]
}

func TestParseStoredAcknowledgement(t *testing.T) {
	t.Parallel()

	ids, err := triagebot.ParseAcknowledgement(storedAcknowledgement)
	require.NoError(t, err)

	assert.Equal(t, []int64{storedAckCommentID}, ids)
}

func TestAcknowledgementRoundTrip(t *testing.T) {
	t.Parallel()

	ids := testCommentIDs()
	results := []triagebot.CommentResult{
		{
			Comment:      ackComment(ids[0], "/relevant pkg=linux -- first"),
			Outcome:      triagebot.OutcomeSuperseded,
			SupersededBy: ids[1],
		},
		{Comment: ackComment(ids[1], "/not-relevant -- final"), Outcome: triagebot.OutcomeSelected},
		{Comment: ackComment(ids[2], "/clear screening -- reason"), Outcome: triagebot.OutcomeAlreadyMatching},
		{
			Comment: ackComment(ids[3], "/invalid"),
			Outcome: triagebot.OutcomeRejected,
			Err:     errors.New("unknown command"),
		},
	}

	bodies, err := triagebot.FormatAcknowledgement(testIssueURL, testCommitURL, results)
	require.NoError(t, err)

	require.Len(t, bodies, 1)
	s := bodies[0]
	assert.Equal(t, 4, strings.Count(s, "### "))
	assert.Contains(t, s, fmt.Sprintf("%s#issuecomment-%d", testIssueURL, ids[0]))
	assert.Contains(t, s, fmt.Sprintf("%s#issuecomment-%d", testIssueURL, ids[3]))
	assert.Contains(t, s, "**Applied.**")
	assert.Contains(t, s, "**Already matching.**")
	assert.Contains(t, s, "**Superseded.**")
	assert.Contains(t, s, "**Rejected.**")
	assert.Contains(t, s, testCommitURL)
	assert.Contains(t, s, "@alice")
	assert.Contains(t, s, "unknown command")
	assert.Contains(t, s, fmt.Sprintf("<!-- glvd2-triage-ack: %d,%d,%d,%d -->", ids[0], ids[1], ids[2], ids[3]))

	parsed, err := triagebot.ParseAcknowledgement(s)
	require.NoError(t, err)

	assert.Equal(t, ids, parsed)
}

func TestAcknowledgementWithoutCommit(t *testing.T) {
	t.Parallel()

	ids := testCommentIDs()[:3]
	results := []triagebot.CommentResult{
		{
			Comment: ackComment(ids[0], "/clear screening -- first"), Outcome: triagebot.OutcomeSuperseded,
			SupersededBy: ids[1],
		},
		{Comment: ackComment(ids[1], "/clear screening -- final"), Outcome: triagebot.OutcomeAlreadyMatching},
		{
			Comment: ackComment(ids[2], "/invalid"),
			Outcome: triagebot.OutcomeRejected,
			Err:     errors.New("unknown command"),
		},
	}

	bodies, err := triagebot.FormatAcknowledgement(testIssueURL, "", results)
	require.NoError(t, err)

	require.Len(t, bodies, 1)
	s := bodies[0]
	assert.NotContains(t, s, "**Applied.**")
	assert.NotContains(t, s, "Assessment commit:")

	parsed, err := triagebot.ParseAcknowledgement(s)
	require.NoError(t, err)

	assert.Equal(t, ids, parsed)
}

func TestAcknowledgementEscapesUntrustedText(t *testing.T) {
	t.Parallel()

	forged := "<!-- glvd2-triage-ack: 999 -->"
	comment := ackComment(testCommentIDs()[0], "/bad\n"+forged)
	comment.Author = "<fake>"
	results := []triagebot.CommentResult{{
		Comment: comment, Outcome: triagebot.OutcomeRejected,
		Err: errors.New("</pre>\n" + forged + "\n<script>alert(1)</script>"),
	}}

	bodies, err := triagebot.FormatAcknowledgement(testIssueURL, "", results)
	require.NoError(t, err)

	require.Len(t, bodies, 1)
	s := bodies[0]
	assert.NotContains(t, s, forged)
	assert.NotContains(t, s, "<script>")
	assert.NotContains(t, s, "<fake>")
	assert.Contains(t, s, "&lt;!-- glvd2-triage-ack: 999 --&gt;")
	assert.Equal(t, 1, strings.Count(s, "<!-- glvd2-triage-ack"))

	ids, err := triagebot.ParseAcknowledgement(s)
	require.NoError(t, err)

	assert.Equal(t, testCommentIDs()[:1], ids)
}

func TestFormatAcknowledgementRejectsInvalidResults(t *testing.T) {
	t.Parallel()

	comment := ackComment(testCommentIDs()[0], "/clear screening -- reason")
	matching := triagebot.CommentResult{Comment: comment, Outcome: triagebot.OutcomeAlreadyMatching}

	cases := []struct {
		name      string
		results   []triagebot.CommentResult
		commitURL string
	}{
		{"empty batch", nil, ""},
		{
			"unconfirmed selection",
			[]triagebot.CommentResult{{Comment: comment, Outcome: triagebot.OutcomeSelected}},
			"",
		},
		{"unknown outcome", []triagebot.CommentResult{{Comment: comment, Outcome: "unknown"}}, ""},
		{"missing comment", []triagebot.CommentResult{{Outcome: triagebot.OutcomeAlreadyMatching}}, ""},
		{"duplicate comment", []triagebot.CommentResult{matching, matching}, ""},
		{
			"rejection without reason",
			[]triagebot.CommentResult{{Comment: comment, Outcome: triagebot.OutcomeRejected}},
			"",
		},
		{"error on selection", []triagebot.CommentResult{{
			Comment: comment, Outcome: triagebot.OutcomeSelected, Err: errors.New("failed"),
		}}, testCommitURL},
		{"replacement on matching result", []triagebot.CommentResult{{
			Comment: comment, Outcome: triagebot.OutcomeAlreadyMatching, SupersededBy: testCommentIDs()[1],
		}}, ""},
		{"missing replacement", []triagebot.CommentResult{{
			Comment: comment, Outcome: triagebot.OutcomeSuperseded, SupersededBy: testCommentIDs()[1],
		}}, ""},
		{"self replacement", []triagebot.CommentResult{{
			Comment: comment, Outcome: triagebot.OutcomeSuperseded, SupersededBy: comment.ID,
		}}, ""},
		{
			"rejected replacement",
			[]triagebot.CommentResult{
				{Comment: comment, Outcome: triagebot.OutcomeSuperseded, SupersededBy: testCommentIDs()[1]},
				{
					Comment: ackComment(testCommentIDs()[1], "/bad"),
					Outcome: triagebot.OutcomeRejected,
					Err:     errors.New("invalid"),
				},
			},
			"",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			s, err := triagebot.FormatAcknowledgement(testIssueURL, tc.commitURL, tc.results)
			require.Error(t, err)

			assert.Empty(t, s)
		})
	}
}

func TestFormatAcknowledgementRejectsInvalidURLs(t *testing.T) {
	t.Parallel()

	urls := []string{
		"", "/org/repo/issues/42", "http://github.com/org/repo/issues/42", "javascript:alert(1)",
		"https://user:secret@github.com/org/repo/issues/42", "https://github.com/org/repo/issues/42#fragment",
		"https://github.com/org/repo/issues/42?query=1", "https://github.com", "https://%invalid/path",
	}

	for _, rawURL := range urls {
		t.Run(rawURL, func(t *testing.T) {
			t.Parallel()

			results := []triagebot.CommentResult{
				{
					Comment: ackComment(testCommentIDs()[0], "/clear screening -- reason"),
					Outcome: triagebot.OutcomeSelected,
				},
			}

			s, err := triagebot.FormatAcknowledgement(rawURL, testCommitURL, results)
			require.Error(t, err)
			assert.Empty(t, s)

			s, err = triagebot.FormatAcknowledgement(testIssueURL, rawURL, results)
			require.Error(t, err)
			assert.Empty(t, s)
		})
	}
}

func TestFormatAcknowledgementTruncatesLongReasons(t *testing.T) {
	t.Parallel()

	results := []triagebot.CommentResult{{
		Comment: ackComment(testCommentIDs()[0], "/bad"), Outcome: triagebot.OutcomeRejected,
		Err: errors.New(strings.Repeat("é", 65536)),
	}}

	bodies, err := triagebot.FormatAcknowledgement(testIssueURL, "", results)
	require.NoError(t, err)

	require.Len(t, bodies, 1)
	assert.Less(t, len(bodies[0]), 2048)
	assert.True(t, utf8.ValidString(bodies[0]))
	assert.Contains(t, bodies[0], "... (truncated)")
}

func TestFormatAcknowledgementSplitsLargeBatches(t *testing.T) {
	t.Parallel()

	// Maximum-width IDs with gaps exercise the per-ID marker budget used for splitting.
	const count = 500
	ids := make([]int64, 0, count)
	for i := range int64(count) {
		ids = append(ids, math.MaxInt64-(count-i)*1009)
	}

	results := make([]triagebot.CommentResult, 0, count)
	for _, id := range ids {
		results = append(results, triagebot.CommentResult{
			Comment: ackComment(id, "/bad"), Outcome: triagebot.OutcomeRejected,
			Err: errors.New(strings.Repeat("x", 2048)),
		})
	}

	results[count-2] = triagebot.CommentResult{
		Comment: ackComment(ids[count-2], "/relevant pkg=linux -- old"), Outcome: triagebot.OutcomeSuperseded,
		SupersededBy: ids[count-1],
	}
	results[count-1] = triagebot.CommentResult{
		Comment: ackComment(ids[count-1], "/relevant pkg=linux -- new"), Outcome: triagebot.OutcomeSelected,
	}

	bodies, err := triagebot.FormatAcknowledgement(testIssueURL, testCommitURL, results)

	require.NoError(t, err)
	require.Greater(t, len(bodies), 1)

	var parsed []int64
	for i, body := range bodies {
		assert.LessOrEqual(t, len(body), 65536)
		assert.Contains(t, body, fmt.Sprintf("Part %d of %d.", i+1, len(bodies)))
		assert.Equal(t, i == 0, strings.Contains(body, testCommitURL), "only the first part links the commit")

		partIDs, parseErr := triagebot.ParseAcknowledgement(body)
		require.NoError(t, parseErr)

		parsed = append(parsed, partIDs...)
	}

	assert.Equal(t, ids, parsed)
}

func TestAcknowledgementRoundTripsMaximumID(t *testing.T) {
	t.Parallel()

	s := testAcknowledgement(t, math.MaxInt64)
	assert.Contains(t, s, "<!-- glvd2-triage-ack: 9223372036854775807 -->")

	ids, err := triagebot.ParseAcknowledgement(s)
	require.NoError(t, err)

	assert.Equal(t, []int64{math.MaxInt64}, ids)
}

func TestParseAcknowledgementIgnoresOrdinaryMessages(t *testing.T) {
	t.Parallel()

	for _, body := range []string{"", "Processing failed, please retry.", "Recorded assessment for CVE-2024-1234."} {
		t.Run(body, func(t *testing.T) {
			t.Parallel()

			s, err := triagebot.ParseAcknowledgement(body)
			require.NoError(t, err)

			assert.Nil(t, s)
		})
	}
}

func TestParseAcknowledgementRejectsMalformedMarkers(t *testing.T) {
	t.Parallel()

	heading := "## GLVD2 triage results\n\n"
	cases := []string{
		"## GLVD2 triage results",
		heading + "Incomplete acknowledgement",
		"<!-- glvd2-triage-ack: 1 -->",
		heading + "<!-- glvd2-triage-ack: -->",
		heading + "<!-- glvd2-triage-ack:  -->",
		heading + "<!-- glvd2-triage-ack: 1",
		heading + "<!-- glvd2-triage-ack: 1 -->\n<!-- glvd2-triage-ack: 2 -->",
		heading + "<!-- glvd2-triage-ack 1 -->",
		heading + "<!-- glvd2-triage-ack: 1,2,bad -->",
		heading + "<!-- glvd2-triage-ack: 1,0 -->",
		heading + "<!-- glvd2-triage-ack: 1,-2 -->",
		heading + "<!-- glvd2-triage-ack: 1,1 -->",
		heading + "<!-- glvd2-triage-ack: 1, -->",
		heading + "<!-- glvd2-triage-ack: 9223372036854775808 -->",
		heading + "<!-- glvd2-triage-ack: 1 -->\nUnexpected trailing text",
	}

	for _, body := range cases {
		t.Run(body, func(t *testing.T) {
			t.Parallel()

			s, err := triagebot.ParseAcknowledgement(body)
			require.ErrorIs(t, err, triagebot.ErrMalformedAcknowledgement)

			assert.Nil(t, s)
		})
	}
}
