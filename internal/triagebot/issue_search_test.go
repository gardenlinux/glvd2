package triagebot_test

import (
	"encoding/json"
	"net/http"
	"strconv"
	"sync/atomic"
	"testing"

	"github.com/gardenlinux/glvd2/internal/triagebot"
	gogithub "github.com/google/go-github/v93/github"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestIssueSearchRejectsIncompleteResults(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		edit func(*gogithub.IssuesSearchResult)
	}{
		{"incomplete", func(r *gogithub.IssuesSearchResult) { r.IncompleteResults = new(true) }},
		{"missing completeness", func(r *gogithub.IssuesSearchResult) { r.IncompleteResults = nil }},
		{"missing total", func(r *gogithub.IssuesSearchResult) { r.Total = nil }},
		{"negative total", func(r *gogithub.IssuesSearchResult) { r.Total = new(-1) }},
		{"oversized page", func(r *gogithub.IssuesSearchResult) {
			r.Total = new(101)
			r.Issues = make([]*gogithub.Issue, 101)
		}},
		{"large truncated result", func(r *gogithub.IssuesSearchResult) { r.Total = new(1001) }},
		{"truncated without pagination", func(r *gogithub.IssuesSearchResult) { r.Total = new(2) }},
		{"more items than total", func(r *gogithub.IssuesSearchResult) { r.Total = new(0) }},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			rec := testRecord()
			rec.Meta.IssueNumber = 0
			result := &gogithub.IssuesSearchResult{
				Total: new(1), IncompleteResults: new(false),
				Issues: []*gogithub.Issue{issueFixture(42, rec.ID, "open")},
			}
			tc.edit(result)
			client := threadTestClient(t, func(w http.ResponseWriter, r *http.Request) {
				assert.Equal(t, "/search/issues", r.URL.Path)
				assert.NoError(t, json.NewEncoder(w).Encode(result))
			})
			s := triagebot.NewIssueService(client, "org", "repo")

			issue, err := s.ResolveAssessmentIssue(t.Context(), rec, nil)
			require.ErrorIs(t, err, triagebot.ErrIssueSearchIncomplete)
			assert.Nil(t, issue)
			assert.Zero(t, rec.Meta.IssueNumber)
		})
	}
}

func TestIssueSearchStopsAtEleventhExactMatch(t *testing.T) {
	t.Parallel()

	for _, lastMatchPage := range []int{1, 2} {
		t.Run(strconv.Itoa(lastMatchPage), func(t *testing.T) {
			t.Parallel()

			rec := testRecord()
			rec.Meta.IssueNumber = 0
			var requests atomic.Int32
			client := threadTestClient(t, func(w http.ResponseWriter, r *http.Request) {
				page := int(requests.Add(1))
				assert.Equal(t, strconv.Itoa(page), r.URL.Query().Get("page"))
				assert.Equal(t, "100", r.URL.Query().Get("per_page"))
				if page > lastMatchPage {
					t.Error("search continued after eleven exact matches")
					w.WriteHeader(http.StatusInternalServerError)
					return
				}

				issues := []*gogithub.Issue{}
				if page == 1 {
					for number := 1; number <= 10; number++ {
						issues = append(issues, issueFixture(number, rec.ID, "open"))
					}
				}
				if page == lastMatchPage {
					issues = append(issues, issueFixture(11, rec.ID, "closed"), nil)
				}

				w.Header().Set("Link", "<http://"+r.Host+r.URL.Path+"?page="+strconv.Itoa(page+1)+">; rel=\"next\"")
				writeIssueSearchPage(t, w, issues, 1001)
			})
			s := triagebot.NewIssueService(client, "org", "repo")

			issue, err := s.ResolveAssessmentIssue(t.Context(), rec, nil)
			require.ErrorIs(t, err, triagebot.ErrAmbiguousIssue)

			assert.Contains(t, err.Error(), "found at least 11 issues for "+rec.ID)
			assert.Nil(t, issue)
			assert.EqualValues(t, lastMatchPage, requests.Load())
			assert.Zero(t, rec.Meta.IssueNumber)
		})
	}
}

func TestIssueSearchBoundsDiscoveryToThousandCandidates(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name    string
		total   int
		matches int
		wantErr error
	}{
		{"complete unique", 1000, 1, nil},
		{"complete absent", 1000, 0, triagebot.ErrIssueNotFound},
		{"complete conflict", 1000, 10, triagebot.ErrAmbiguousIssue},
		// Only 1000 of 1001 candidates are reachable, so the unseen one could be a second match.
		{"truncated unique", 1001, 1, triagebot.ErrIssueSearchIncomplete},
		{"truncated absent", 1001, 0, triagebot.ErrIssueSearchIncomplete},
		{"truncated conflict", 1001, 2, triagebot.ErrAmbiguousIssue},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			rec := testRecord()
			rec.Meta.IssueNumber = 0
			var requests atomic.Int32
			client := threadTestClient(t, func(w http.ResponseWriter, r *http.Request) {
				page := int(requests.Add(1))
				assert.Equal(t, strconv.Itoa(page), r.URL.Query().Get("page"))
				assert.Equal(t, "100", r.URL.Query().Get("per_page"))
				if page > 10 {
					t.Error("search exceeded ten pages")
					w.WriteHeader(http.StatusInternalServerError)

					return
				}

				issues := make([]*gogithub.Issue, 0, 100)
				for number := (page-1)*100 + 1; number <= page*100; number++ {
					title := rec.ID + strconv.Itoa(number)
					if number <= tc.matches {
						title = rec.ID
					}

					issues = append(issues, issueFixture(number, title, "open"))
				}

				if page*100 < tc.total {
					w.Header().Set("Link", "<http://"+r.Host+r.URL.Path+"?page="+strconv.Itoa(page+1)+">; rel=\"next\"")
				}

				writeIssueSearchPage(t, w, issues, tc.total)
			})
			s := triagebot.NewIssueService(client, "org", "repo")

			issue, err := s.ResolveAssessmentIssue(t.Context(), rec, nil)
			if tc.wantErr == nil {
				require.NoError(t, err)
				assert.Equal(t, issueFixture(1, rec.ID, "open"), issue)
			} else {
				require.ErrorIs(t, err, tc.wantErr)
				assert.Nil(t, issue)
				if tc.matches > 1 {
					qualifier := ""
					if tc.total > 1000 {
						qualifier = "at least "
					}

					assert.Contains(t, err.Error(), "found "+qualifier+strconv.Itoa(tc.matches)+" issues for "+rec.ID)
				}
			}

			assert.EqualValues(t, 10, requests.Load())
			assert.Zero(t, rec.Meta.IssueNumber)
		})
	}
}

func TestIssueSearchRejectsOverlappingCVEIDs(t *testing.T) {
	t.Parallel()

	for _, cveID := range []string{"CVE-2024-1234", "CVE-2024-12345"} {
		t.Run(cveID, func(t *testing.T) {
			t.Parallel()

			rec := testRecord()
			rec.ID = cveID
			rec.Meta.IssueNumber = 0
			var issues []*gogithub.Issue
			for _, other := range []string{"CVE-2024-1234", "CVE-2024-12345", "CVE-2024-123456"} {
				if other != cveID {
					issues = append(issues, issueFixture(len(issues)+1, other, "open"))
				}
			}

			client := threadTestClient(t, func(w http.ResponseWriter, r *http.Request) {
				assert.Equal(
					t,
					"repo:org/repo is:issue label:cve in:title "+strconv.Quote(cveID),
					r.URL.Query().Get("q"),
				)
				writeIssueSearchPage(t, w, issues, len(issues))
			})
			s := triagebot.NewIssueService(client, "org", "repo")

			issue, err := s.ResolveAssessmentIssue(t.Context(), rec, nil)
			require.ErrorIs(t, err, triagebot.ErrIssueNotFound)

			assert.Nil(t, issue)
			assert.Zero(t, rec.Meta.IssueNumber)
		})
	}
}

func TestIssueSearchRejectsChangingTotals(t *testing.T) {
	t.Parallel()

	rec := testRecord()
	rec.Meta.IssueNumber = 0
	client := threadTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("page") == "1" {
			w.Header().Set("Link", "<http://"+r.Host+r.URL.Path+"?page=2>; rel=\"next\"")
			writeIssueSearchPage(t, w, []*gogithub.Issue{issueFixture(42, rec.ID, "open")}, 2)

			return
		}

		writeIssueSearchPage(t, w, []*gogithub.Issue{issueFixture(43, "unrelated", "open")}, 3)
	})
	s := triagebot.NewIssueService(client, "org", "repo")

	issue, err := s.ResolveAssessmentIssue(t.Context(), rec, nil)
	require.ErrorIs(t, err, triagebot.ErrIssueSearchIncomplete)
	assert.Nil(t, issue)
}
