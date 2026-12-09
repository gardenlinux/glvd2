package triagebot_test

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"sync/atomic"
	"testing"

	"github.com/gardenlinux/glvd2/internal/assessment"
	"github.com/gardenlinux/glvd2/internal/triagebot"
	gogithub "github.com/google/go-github/v93/github"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func issueFixture(number int, title, state string) *gogithub.Issue {
	return &gogithub.Issue{
		Number: new(number),
		Title:  new(title),
		State:  new(state),
		Body: new(
			"User-written issue body",
		),
		HTMLURL: new("https://github.com/org/repo/issues/" + strconv.Itoa(number)),
		Labels:  []*gogithub.Label{{Name: "cve"}},
	}
}

func writeIssueSearchPage(t *testing.T, w http.ResponseWriter, issues []*gogithub.Issue, total int) {
	t.Helper()

	w.Header().Set("Content-Type", "application/json")
	assert.NoError(t, json.NewEncoder(w).Encode(struct {
		Total      int               `json:"total_count"`
		Incomplete bool              `json:"incomplete_results"`
		Issues     []*gogithub.Issue `json:"items"`
	}{Total: total, Issues: issues}))
}

func TestCVEIDFromIssueTitle(t *testing.T) {
	t.Parallel()

	s, err := triagebot.CVEIDFromIssueTitle("CVE-2024-1234")
	require.NoError(t, err)
	assert.Equal(t, "CVE-2024-1234", s)
}

func TestCVEIDFromIssueTitleRejectsInvalidIdentifiers(t *testing.T) {
	t.Parallel()

	for _, title := range []string{
		"", " ", "ordinary issue", "Regarding CVE-2024-1234", "CVE-2024-1234suffix",
		" CVE-2024-1234", "CVE-2024-1234 ", "  CVE-2024-1234  ",
		"\tCVE-2024-1234\n", "\u00a0CVE-2024-1234\u00a0",
		"CVE-2024-1234/other", "CVE-2024-1234-other", "CVE-24-1234", "CVE-2024-0",
		"cve-2024-1234", "CVE-2024-99999999999999999999999999", ":CVE-2024-1234",
		"CVE-2024-1234:", "CVE-2024-1234: description", "CVE-2024-1234:description",
		"CVE-2024-1234 description", "CVE-2024-1234 - description", "  CVE-2024-1234\tcontext  ",
		"CVE-2024-1234: follow-up to CVE-2023-9999", "CVE-2024-1234\u00a0context",
	} {
		t.Run(title, func(t *testing.T) {
			t.Parallel()

			s, err := triagebot.CVEIDFromIssueTitle(title)
			require.Error(t, err)
			assert.Empty(t, s)
		})
	}
}

func TestResolveAssessmentIssueUsesStoredAssociation(t *testing.T) {
	t.Parallel()

	for _, state := range []string{"open", "closed"} {
		t.Run(state, func(t *testing.T) {
			t.Parallel()

			rec := testRecord()
			before := cloneRecord(t, rec)
			want := issueFixture(42, rec.ID, state)
			var requests atomic.Int32
			client := threadTestClient(t, func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				assert.Equal(t, http.MethodGet, r.Method)
				assert.Equal(t, "/repos/org/repo/issues/42", r.URL.Path)
				w.Header().Set("Content-Type", "application/json")
				assert.NoError(t, json.NewEncoder(w).Encode(want))
			})

			s := triagebot.NewIssueService(client, "org", "repo")

			issue, err := s.ResolveAssessmentIssue(t.Context(), rec, nil)
			require.NoError(t, err)

			assert.Equal(t, want, issue)
			assert.EqualValues(t, 1, requests.Load())
			assert.Equal(t, before, rec)
		})
	}
}

func TestResolveAssessmentIssueDiscoversManualIssueAcrossPages(t *testing.T) {
	t.Parallel()

	rec := testRecord()
	rec.Meta.IssueNumber = 0
	before := cloneRecord(t, rec)
	want := issueFixture(9, rec.ID, "closed")
	var requests atomic.Int32
	client := threadTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		assert.Equal(t, http.MethodGet, r.Method)
		assert.Equal(t, "/search/issues", r.URL.Path)
		assert.Equal(t, `repo:org/repo is:issue label:cve in:title "CVE-2024-1234"`, r.URL.Query().Get("q"))
		assert.Empty(t, r.URL.Query().Get("state"))
		assert.Equal(t, "100", r.URL.Query().Get("per_page"))
		assert.Equal(t, "created", r.URL.Query().Get("sort"))
		assert.Equal(t, "asc", r.URL.Query().Get("order"))
		assert.Empty(t, r.URL.Query().Get("labels"))

		switch r.URL.Query().Get("page") {
		case "1":
			unrelated := issueFixture(1, "ordinary issue", "open")
			unrelated.Labels = []*gogithub.Label{{Name: "cve-id:" + rec.ID}}
			pr := issueFixture(2, rec.ID, "open")
			pr.PullRequestLinks = &gogithub.PullRequestLinks{}
			w.Header().Set("Link", "<http://"+r.Host+r.URL.Path+"?page=2>; rel=\"next\"")
			writeIssueSearchPage(t, w, []*gogithub.Issue{
				unrelated, pr,
				issueFixture(3, "CVE-2024-12345", "open"),
				issueFixture(4, "CVE-2024-1234suffix", "open"),
				issueFixture(5, rec.ID+": description", "open"),
				issueFixture(6, rec.ID+" description", "open"),
			}, 7)
		case "2":
			writeIssueSearchPage(t, w, []*gogithub.Issue{want}, 7)
		default:
			t.Errorf("unexpected page %q", r.URL.Query().Get("page"))
			w.WriteHeader(http.StatusNotFound)
		}
	})

	s := triagebot.NewIssueService(client, "org", "repo")

	issue, err := s.ResolveAssessmentIssue(t.Context(), rec, nil)
	require.NoError(t, err)

	assert.Equal(t, want, issue)
	assert.EqualValues(t, 2, requests.Load())
	assert.Equal(t, before, rec)
	assert.Zero(t, rec.Meta.IssueNumber)
}

func TestResolveAssessmentIssueRejectsAmbiguityAcrossPages(t *testing.T) {
	t.Parallel()

	rec := testRecord()
	rec.Meta.IssueNumber = 0
	before := cloneRecord(t, rec)
	client := threadTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, http.MethodGet, r.Method)
		if r.URL.Query().Get("page") == "1" {
			w.Header().Set("Link", "<http://"+r.Host+r.URL.Path+"?page=2>; rel=\"next\"")
			writeIssueSearchPage(t, w, []*gogithub.Issue{issueFixture(1, rec.ID, "open")}, 2)
			return
		}

		writeIssueSearchPage(t, w, []*gogithub.Issue{issueFixture(2, rec.ID, "closed")}, 2)
	})

	s := triagebot.NewIssueService(client, "org", "repo")

	issue, err := s.ResolveAssessmentIssue(t.Context(), rec, nil)
	require.ErrorIs(t, err, triagebot.ErrAmbiguousIssue)

	assert.Nil(t, issue)
	assert.Equal(t, before, rec)
}

func TestResolveAssessmentIssueReturnsDiscoveryMiss(t *testing.T) {
	t.Parallel()

	rec := testRecord()
	rec.Meta.IssueNumber = 0
	client := threadTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, http.MethodGet, r.Method)
		writeIssueSearchPage(t, w, []*gogithub.Issue{}, 0)
	})

	s := triagebot.NewIssueService(client, "org", "repo")

	issue, err := s.ResolveAssessmentIssue(t.Context(), rec, nil)
	require.ErrorIs(t, err, triagebot.ErrIssueNotFound)

	assert.Nil(t, issue)
	assert.Zero(t, rec.Meta.IssueNumber)
}

func TestResolveAssessmentIssueIncludesCallingIssue(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name    string
		indexed []int
		total   int
		wantErr error
	}{
		{"missing from index", nil, 0, nil},
		{"already indexed", []int{42}, 1, nil},
		{"other issue indexed", []int{43}, 1, triagebot.ErrAmbiguousIssue},
		{"incomplete search", nil, 1, triagebot.ErrIssueSearchIncomplete},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			rec := testRecord()
			rec.Meta.IssueNumber = 0
			current := issueFixture(42, rec.ID, "open")
			indexed := []*gogithub.Issue{}
			for _, number := range tc.indexed {
				indexed = append(indexed, issueFixture(number, rec.ID, "open"))
			}

			client := threadTestClient(t, func(w http.ResponseWriter, r *http.Request) {
				assert.Equal(t, "/search/issues", r.URL.Path)
				writeIssueSearchPage(t, w, indexed, tc.total)
			})
			s := triagebot.NewIssueService(client, "org", "repo")

			issue, err := s.ResolveAssessmentIssue(t.Context(), rec, current)
			if tc.wantErr != nil {
				require.ErrorIs(t, err, tc.wantErr)
				assert.Nil(t, issue)

				return
			}

			require.NoError(t, err)
			assert.Equal(t, 42, issue.GetNumber())
			assert.Zero(t, rec.Meta.IssueNumber)
		})
	}
}

func TestResolveAssessmentIssueRejectsInvalidCallingIssue(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		edit func(*gogithub.Issue)
	}{
		{"different CVE", func(i *gogithub.Issue) { i.Title = new("CVE-2024-9999") }},
		{"missing label", func(i *gogithub.Issue) { i.Labels = nil }},
		{"pull request", func(i *gogithub.Issue) { i.PullRequestLinks = &gogithub.PullRequestLinks{} }},
		{"missing URL", func(i *gogithub.Issue) { i.HTMLURL = nil }},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			rec := testRecord()
			rec.Meta.IssueNumber = 0
			current := issueFixture(42, rec.ID, "open")
			tc.edit(current)
			client := threadTestClient(t, func(w http.ResponseWriter, _ *http.Request) {
				t.Error("an invalid calling issue must not make requests")
				w.WriteHeader(http.StatusInternalServerError)
			})
			s := triagebot.NewIssueService(client, "org", "repo")

			issue, err := s.ResolveAssessmentIssue(t.Context(), rec, current)
			require.Error(t, err)
			assert.Nil(t, issue)
		})
	}
}

func TestResolveAssessmentIssueDoesNotReplaceFailedStoredAssociation(t *testing.T) {
	t.Parallel()

	for _, status := range []int{http.StatusNotFound, http.StatusForbidden, http.StatusServiceUnavailable} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			t.Parallel()

			rec := testRecord()
			before := cloneRecord(t, rec)
			var requests atomic.Int32
			client := threadTestClient(t, func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				assert.Equal(t, http.MethodGet, r.Method)
				assert.Equal(t, "/repos/org/repo/issues/42", r.URL.Path)
				w.WriteHeader(status)
			})

			s := triagebot.NewIssueService(client, "org", "repo")

			issue, err := s.ResolveAssessmentIssue(t.Context(), rec, nil)
			require.Error(t, err)
			require.NotErrorIs(t, err, triagebot.ErrIssueNotFound)
			var apiErr *gogithub.ErrorResponse
			require.ErrorAs(t, err, &apiErr)

			assert.Equal(t, status, apiErr.Response.StatusCode)
			assert.EqualValues(t, 1, requests.Load())
			assert.Nil(t, issue)
			assert.Equal(t, before, rec)
		})
	}
}

func TestResolveAssessmentIssueRejectsStoredIssueMismatch(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		edit func(*gogithub.Issue)
	}{
		{"different CVE", func(i *gogithub.Issue) { i.Title = new("CVE-2024-9999") }},
		{"malformed title", func(i *gogithub.Issue) { i.Title = new("CVE-2024-1234suffix") }},
		{"colon suffix", func(i *gogithub.Issue) { i.Title = new("CVE-2024-1234: description") }},
		{"whitespace suffix", func(i *gogithub.Issue) { i.Title = new("CVE-2024-1234 description") }},
		{"different issue number", func(i *gogithub.Issue) { i.Number = new(99) }},
		{"pull request", func(i *gogithub.Issue) { i.PullRequestLinks = &gogithub.PullRequestLinks{} }},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			rec := testRecord()
			before := cloneRecord(t, rec)
			response := issueFixture(42, rec.ID, "open")
			tc.edit(response)
			client := threadTestClient(t, func(w http.ResponseWriter, r *http.Request) {
				assert.Equal(t, http.MethodGet, r.Method)
				assert.NoError(t, json.NewEncoder(w).Encode(response))
			})

			s := triagebot.NewIssueService(client, "org", "repo")

			issue, err := s.ResolveAssessmentIssue(t.Context(), rec, nil)
			require.Error(t, err)
			require.NotErrorIs(t, err, triagebot.ErrIssueNotFound)
			assert.Nil(t, issue)
			assert.Equal(t, before, rec)
		})
	}
}

func TestResolveAssessmentIssueDoesNotReturnPartialDiscovery(t *testing.T) {
	t.Parallel()

	for _, failure := range []string{"HTTP failure", "invalid JSON", "null page", "duplicate issue", "pagination loop"} {
		t.Run(failure, func(t *testing.T) {
			t.Parallel()

			rec := testRecord()
			rec.Meta.IssueNumber = 0
			client := threadTestClient(t, func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Query().Get("page") == "1" {
					w.Header().Set("Link", "<http://"+r.Host+r.URL.Path+"?page=2>; rel=\"next\"")
					writeIssueSearchPage(t, w, []*gogithub.Issue{issueFixture(1, rec.ID, "open")}, 2)
					return
				}

				switch failure {
				case "HTTP failure":
					w.WriteHeader(http.StatusServiceUnavailable)
				case "invalid JSON":
					_, err := w.Write([]byte("invalid JSON"))
					assert.NoError(t, err)
				case "null page":
					writeIssueSearchPage(t, w, nil, 2)
				case "duplicate issue":
					writeIssueSearchPage(t, w, []*gogithub.Issue{issueFixture(1, rec.ID, "open")}, 2)
				case "pagination loop":
					w.Header().Set("Link", "<http://"+r.Host+r.URL.Path+"?page=1>; rel=\"next\"")
					writeIssueSearchPage(t, w, []*gogithub.Issue{}, 2)
				}
			})

			s := triagebot.NewIssueService(client, "org", "repo")

			issue, err := s.ResolveAssessmentIssue(t.Context(), rec, nil)
			require.Error(t, err)
			require.NotErrorIs(t, err, triagebot.ErrIssueNotFound)
			require.NotErrorIs(t, err, triagebot.ErrAmbiguousIssue)
			assert.Nil(t, issue)
			assert.Zero(t, rec.Meta.IssueNumber)
		})
	}
}

func TestResolveAssessmentIssueRejectsIncompleteMetadata(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name  string
		issue *gogithub.Issue
	}{
		{"null issue", nil},
		{
			"missing number",
			&gogithub.Issue{Title: new("CVE-2024-1234"), State: new("open"), HTMLURL: new(testIssueURL)},
		},
		{"missing title", &gogithub.Issue{Number: new(42), State: new("open"), HTMLURL: new(testIssueURL)}},
		{"missing URL", &gogithub.Issue{Number: new(42), Title: new("CVE-2024-1234"), State: new("open")}},
		{"invalid state", issueFixture(42, "CVE-2024-1234", "unknown")},
	}

	for _, tc := range cases {
		for _, mode := range []string{"stored", "discovery"} {
			t.Run(tc.name+"/"+mode, func(t *testing.T) {
				t.Parallel()

				rec := testRecord()
				if mode == "discovery" {
					rec.Meta.IssueNumber = 0
				}

				client := threadTestClient(t, func(w http.ResponseWriter, _ *http.Request) {
					if mode == "discovery" {
						writeIssueSearchPage(t, w, []*gogithub.Issue{tc.issue}, 1)
						return
					}

					assert.NoError(t, json.NewEncoder(w).Encode(tc.issue))
				})

				s := triagebot.NewIssueService(client, "org", "repo")

				issue, err := s.ResolveAssessmentIssue(t.Context(), rec, nil)
				require.Error(t, err)
				require.NotErrorIs(t, err, triagebot.ErrIssueNotFound)
				assert.Nil(t, issue)
			})
		}
	}
}

func TestResolveAssessmentIssueRejectsInvalidRecord(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		rec  *assessment.Record
	}{
		{"nil record", nil},
		{"invalid ID", &assessment.Record{ID: "invalid"}},
		{"negative stored issue", &assessment.Record{ID: "CVE-2024-1234", Meta: assessment.Metadata{IssueNumber: -1}}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			client := threadTestClient(t, func(w http.ResponseWriter, _ *http.Request) {
				t.Error("invalid input must not make requests")
				w.WriteHeader(http.StatusInternalServerError)
			})

			s := triagebot.NewIssueService(client, "org", "repo")

			issue, err := s.ResolveAssessmentIssue(t.Context(), tc.rec, nil)
			require.Error(t, err)
			assert.Nil(t, issue)
		})
	}
}

func TestResolveAssessmentIssueCancellation(t *testing.T) {
	t.Parallel()

	for _, mode := range []string{"stored", "discovery"} {
		for _, timing := range []string{"before request", "during request"} {
			t.Run(mode+"/"+timing, func(t *testing.T) {
				t.Parallel()

				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()

				rec := testRecord()
				if mode == "discovery" {
					rec.Meta.IssueNumber = 0
				}

				var requests atomic.Int32
				client := threadTestClient(t, func(_ http.ResponseWriter, r *http.Request) {
					requests.Add(1)
					cancel()
					<-r.Context().Done()
				})

				s := triagebot.NewIssueService(client, "org", "repo")
				if timing == "before request" {
					cancel()
				}

				issue, err := s.ResolveAssessmentIssue(ctx, rec, nil)
				require.ErrorIs(t, err, context.Canceled)
				assert.Nil(t, issue)
				if timing == "before request" {
					assert.Zero(t, requests.Load())
				} else {
					assert.EqualValues(t, 1, requests.Load())
				}
			})
		}
	}
}
