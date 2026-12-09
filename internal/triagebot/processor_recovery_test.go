package triagebot_test

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/gardenlinux/glvd2/internal/assessment"
	"github.com/gardenlinux/glvd2/internal/triagebot"
	gogithub "github.com/google/go-github/v93/github"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestProcessorRescansAfterConflict(t *testing.T) {
	t.Parallel()

	f := newProcessorFixture()
	f.hook = func(w http.ResponseWriter, r *http.Request) bool {
		if r.Method != http.MethodPut || f.requests["PUT "+processorAssessmentPath] != 1 {
			return false
		}

		f.rec.Upstream.Description = "fresh pipeline data"
		f.sha = "fresh-blob-sha"
		f.comments = append(f.comments, humanComment(2, "/not-relevant -- newer command"))
		w.WriteHeader(http.StatusConflict)
		return true
	}
	s := f.processor(t, processorConfig())

	require.NoError(t, s.ProcessIssue(t.Context(), 42))

	f.mu.Lock()
	defer f.mu.Unlock()

	assert.Equal(t, 2, f.requests["GET "+processorCommentsPath])
	assert.Equal(t, 2, f.requests["GET "+processorAssessmentPath])
	assert.Equal(t, 1, f.writes)
	assert.Equal(t, 1, f.posts)
	assert.Equal(t, "fresh pipeline data", f.rec.Upstream.Description)
	assert.Equal(t, "newer command", f.rec.Screening.Manual.Justification)
	assert.Contains(t, f.acknowledgement, "**Superseded.**")
}

func TestProcessorRecoversUnconfirmedWriteFromCurrentState(t *testing.T) {
	t.Parallel()

	keepDefaults := func(*processorFixture) {}
	screeningApplied := func(t *testing.T, rec *assessment.Record) {
		t.Helper()
		assert.Equal(t, assessment.RelevanceRelevant, rec.Screening.Manual.Status)
	}
	cases := []struct {
		name     string
		response string
		setup    func(*processorFixture)
		check    func(*testing.T, *assessment.Record)
	}{
		{"empty response", `{}`, keepDefaults, screeningApplied},
		{"truncated response", `{"commit":`, keepDefaults, screeningApplied},
		{"invalid commit SHA", `{"commit":{"sha":123}}`, keepDefaults, screeningApplied},
		{
			name:     "clear of vanished manual-only package",
			response: `{}`,
			setup: func(f *processorFixture) {
				delete(f.rec.Releases["1592.15"].Auto.Packages, "pkg:deb/debian/linux")
				f.comments = []*gogithub.IssueComment{
					humanComment(1, "/clear release=1592.15 pkg=linux -- obsolete override"),
				}
			},
			check: func(t *testing.T, rec *assessment.Record) {
				t.Helper()
				assert.NotContains(t, rec.Releases["1592.15"].Manual.Packages, "pkg:deb/gardenlinux/linux")
				assert.NotContains(t, rec.Releases["1592.15"].Auto.Packages, "pkg:deb/debian/linux")
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			f := newProcessorFixture()
			tc.setup(f)
			f.writeResponse = tc.response
			s := f.processor(t, processorConfig())

			require.NoError(t, s.ProcessIssue(t.Context(), 42))

			f.mu.Lock()
			defer f.mu.Unlock()

			assert.Equal(t, 1, f.writes)
			assert.Equal(t, 1, f.posts)
			assert.Contains(t, f.acknowledgement, "**Already matching.**")
			assert.NotContains(t, f.acknowledgement, "**Applied.**")
			tc.check(t, f.rec)
		})
	}
}

func TestProcessorRescansAfterUnconfirmedAcknowledgement(t *testing.T) {
	t.Parallel()

	for _, response := range []string{`{}`, `{"id":`, `{"id":"invalid"}`} {
		t.Run(response, func(t *testing.T) {
			t.Parallel()

			f := newProcessorFixture()
			f.postResponse = response
			s := f.processor(t, processorConfig())

			require.NoError(t, s.ProcessIssue(t.Context(), 42))

			f.mu.Lock()
			defer f.mu.Unlock()

			assert.Equal(t, 1, f.writes)
			assert.Equal(t, 1, f.posts)
			assert.Equal(t, 2, f.requests["GET "+processorCommentsPath])
		})
	}
}

func TestProcessorPreservesAcknowledgementDecodingError(t *testing.T) {
	t.Parallel()

	for _, status := range []int{http.StatusOK, http.StatusCreated, http.StatusBadRequest, http.StatusForbidden} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			t.Parallel()

			f := newProcessorFixture()
			f.hook = func(w http.ResponseWriter, r *http.Request) bool {
				if r.Method != http.MethodPost {
					return false
				}

				w.WriteHeader(status)
				writeRepositoryResponse(t, w, `{"id":`)
				return true
			}

			// A single attempt surfaces the first error instead of recovering through a rescan.
			cfg := processorConfig()
			cfg.Attempts = 1
			s := f.processor(t, cfg)

			err := s.ProcessIssue(t.Context(), 42)

			if status == http.StatusOK || status == http.StatusCreated {
				require.ErrorIs(t, err, triagebot.ErrAcknowledgementUnconfirmed)
				var syntaxErr *json.SyntaxError
				require.ErrorAs(t, err, &syntaxErr)
			} else {
				require.Error(t, err)
				require.NotErrorIs(t, err, triagebot.ErrAcknowledgementUnconfirmed)
				var apiErr *gogithub.ErrorResponse
				require.ErrorAs(t, err, &apiErr)
				assert.Equal(t, status, apiErr.Response.StatusCode)
			}
		})
	}
}

func TestProcessorRecoversFailedAcknowledgementWithoutAnotherCommit(t *testing.T) {
	t.Parallel()

	f := newProcessorFixture()
	f.hook = func(w http.ResponseWriter, r *http.Request) bool {
		if r.Method != http.MethodPost || f.requests["POST "+processorCommentsPath] != 1 {
			return false
		}

		w.WriteHeader(http.StatusServiceUnavailable)
		return true
	}
	s := f.processor(t, processorConfig())

	require.NoError(t, s.ProcessIssue(t.Context(), 42))

	f.mu.Lock()
	defer f.mu.Unlock()

	assert.Equal(t, 1, f.writes)
	assert.Equal(t, 2, f.requests["POST "+processorCommentsPath])
	assert.Contains(t, f.acknowledgement, "**Already matching.**")
	assert.NotContains(t, f.acknowledgement, "**Applied.**")
}

func TestProcessorRecoversPartiallyPostedAcknowledgement(t *testing.T) {
	t.Parallel()

	const rejected = 60
	f := newProcessorFixture()
	f.comments = nil
	for id := int64(1); id <= rejected; id++ {
		f.comments = append(f.comments, humanComment(id, "/relevant "+strings.Repeat("y", 1500)))
	}

	f.comments = append(f.comments, humanComment(rejected+1, "/not-relevant -- final"))
	f.hook = func(w http.ResponseWriter, r *http.Request) bool {
		if r.Method != http.MethodPost || f.requests["POST "+processorCommentsPath] != 2 {
			return false
		}

		w.WriteHeader(http.StatusInternalServerError)
		return true
	}
	s := f.processor(t, processorConfig())

	require.NoError(t, s.ProcessIssue(t.Context(), 42))

	f.mu.Lock()
	defer f.mu.Unlock()

	assert.Equal(t, 1, f.writes)
	assert.Equal(t, 2, f.posts)
	assert.Equal(t, assessment.RelevanceNotRelevant, f.rec.Screening.Manual.Status)
	assert.Contains(t, f.acknowledgement, "**Already matching.**")

	acknowledged := make(map[int64]int)
	for _, comment := range f.comments {
		if comment.User.GetType() != "Bot" {
			continue
		}

		ids, parseErr := triagebot.ParseAcknowledgement(comment.GetBody())
		require.NoError(t, parseErr)
		for _, id := range ids {
			acknowledged[id]++
		}
	}

	assert.Len(t, acknowledged, rejected+1)
	for id, count := range acknowledged {
		assert.Equal(t, 1, count, "comment %d acknowledged more than once", id)
	}
}

func TestProcessorAcceptsWhitespaceNormalizedAcknowledgement(t *testing.T) {
	t.Parallel()

	f := newProcessorFixture()
	var posted string
	f.hook = func(w http.ResponseWriter, r *http.Request) bool {
		if r.Method != http.MethodPost || r.URL.Path != processorCommentsPath {
			return false
		}

		var request gogithub.IssueCommentRequest
		assert.NoError(t, json.NewDecoder(r.Body).Decode(&request))
		posted = request.Body
		w.Header().Set("Content-Type", "application/json")
		assert.NoError(t, json.NewEncoder(w).Encode(appComment(1001, strings.TrimSpace(request.Body))))

		return true
	}
	s := f.processor(t, processorConfig())

	require.NoError(t, s.ProcessIssue(t.Context(), 42))

	f.mu.Lock()
	defer f.mu.Unlock()

	assert.Equal(t, 1, f.requests["POST "+processorCommentsPath])
	assert.True(t, strings.HasSuffix(posted, "\n"), "the posted body must differ only by trailing whitespace")
}

func TestProcessorManualRecoverySelectsNewerOutstandingCommand(t *testing.T) {
	t.Parallel()

	f := newProcessorFixture()
	f.hook = func(w http.ResponseWriter, r *http.Request) bool {
		if r.Method != http.MethodPost || f.requests["POST "+processorCommentsPath] != 1 {
			return false
		}

		f.comments = append(f.comments, humanComment(2, "/clear screening -- defer to automatic decision"))
		w.WriteHeader(http.StatusServiceUnavailable)
		return true
	}

	// A single attempt leaves recovery to the second run.
	cfg := processorConfig()
	cfg.Attempts = 1
	s := f.processor(t, cfg)

	require.Error(t, s.ProcessIssue(t.Context(), 42))
	require.NoError(t, s.ProcessIssue(t.Context(), 42))

	f.mu.Lock()
	defer f.mu.Unlock()

	assert.Equal(t, 2, f.writes)
	assert.Equal(t, 1, f.posts)
	assert.Equal(t, assessment.ManualScreening{}, f.rec.Screening.Manual)
	assert.Contains(t, f.acknowledgement, "**Superseded.**")
	assert.Equal(t, 1, strings.Count(f.acknowledgement, "**Applied.**"))
	assert.Contains(t, f.message, "defer to automatic decision")
}
