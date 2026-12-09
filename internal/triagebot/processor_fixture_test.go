package triagebot_test

import (
	"encoding/json"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gardenlinux/glvd2/internal/assessment"
	"github.com/gardenlinux/glvd2/internal/triagebot"
	gogithub "github.com/google/go-github/v93/github"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	processorIssuePath      = "/repos/org/repo/issues/42"
	processorCommentsPath   = processorIssuePath + "/comments"
	processorAssessmentPath = "/repos/org/repo/contents/_data/assessments/2024/1xxx/CVE-2024-1234.json"
	processorTeamPath       = "/orgs/org/teams/security"
)

type processorHook func(http.ResponseWriter, *http.Request) bool

type processorFixture struct {
	mu              sync.Mutex
	rec             *assessment.Record
	sha             string
	comments        []*gogithub.IssueComment
	issue           *gogithub.Issue
	issues          []*gogithub.Issue
	memberships     map[string]string
	requests        map[string]int
	writes          int
	posts           int
	message         string
	acknowledgement string
	hook            processorHook
	writeResponse   string
	postResponse    string
}

func newProcessorFixture() *processorFixture {
	issue := issueFixture(42, "CVE-2024-1234", "closed")
	return &processorFixture{
		rec: testRecord(), sha: "blob-sha", issue: issue, issues: []*gogithub.Issue{issue},
		comments:    []*gogithub.IssueComment{humanComment(1, "/relevant pkg=linux -- confirmed")},
		memberships: map[string]string{"alice": "active"}, requests: make(map[string]int),
	}
}

func processorConfig() triagebot.ProcessorConfig {
	return triagebot.ProcessorConfig{
		IssueOwner: "org", IssueRepository: "repo", Organization: "org", SecurityTeam: "security",
		BotUserID: testBotUserID, Attempts: 3, RetryDelay: time.Nanosecond,
		Assessment: triagebot.AssessmentRepoConfig{
			Owner: "org", Repository: "repo", Branch: "main", BaseDir: "_data/assessments",
		},
	}
}

// respondWith answers requests matching method and path with status and leaves all others to the fixture.
func respondWith(method, path string, status int) processorHook {
	return func(w http.ResponseWriter, r *http.Request) bool {
		if r.Method != method || r.URL.Path != path {
			return false
		}

		w.WriteHeader(status)
		return true
	}
}

func (f *processorFixture) processor(t *testing.T, cfg triagebot.ProcessorConfig) *triagebot.Processor {
	t.Helper()

	s, err := triagebot.NewProcessor(f.client(t), cfg)
	require.NoError(t, err)

	return s
}

func (f *processorFixture) client(t *testing.T) *gogithub.Client {
	t.Helper()

	return threadTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()

		key := r.Method + " " + r.URL.Path
		f.requests[key]++
		if f.hook != nil && f.hook(w, r) {
			return
		}

		w.Header().Set("Content-Type", "application/json")
		switch key {
		case "GET " + processorIssuePath:
			assert.NoError(t, json.NewEncoder(w).Encode(f.issue))
		case "GET /repos/org/repo/issues/43":
			assert.NoError(t, json.NewEncoder(w).Encode(issueFixture(43, f.rec.ID, "open")))
		case "GET /search/issues":
			assert.Equal(t, `repo:org/repo is:issue label:cve in:title "CVE-2024-1234"`, r.URL.Query().Get("q"))
			writeIssueSearchPage(t, w, f.issues, len(f.issues))
		case "GET " + processorCommentsPath:
			writeCommentPage(t, w, f.comments)
		case "GET " + processorAssessmentPath:
			assert.Equal(t, "refs/heads/main", r.URL.Query().Get("ref"))
			data, err := json.Marshal(f.rec)
			assert.NoError(t, err)
			writeRepositoryResponse(t, w, repositoryFileJSON(t, string(data), f.sha))
		case "PUT " + processorAssessmentPath:
			var request gogithub.RepositoryContentFileOptions
			if !assert.NoError(t, json.NewDecoder(r.Body).Decode(&request)) {
				w.WriteHeader(http.StatusBadRequest)
				return
			}

			assert.Equal(t, "main", request.GetBranch())
			assert.Equal(t, f.sha, request.GetSHA())
			var rec assessment.Record
			assert.NoError(t, json.Unmarshal(request.Content, &rec))
			f.rec = &rec
			f.writes++
			f.message = request.GetMessage()

			response := f.writeResponse
			if response == "" {
				response = `{"commit":{"sha":"commit-sha","html_url":"https://github.com/org/repo/commit/commit-sha"}}`
			}

			writeRepositoryResponse(t, w, response)
		case "POST " + processorCommentsPath:
			var request gogithub.IssueCommentRequest
			if !assert.NoError(t, json.NewDecoder(r.Body).Decode(&request)) {
				w.WriteHeader(http.StatusBadRequest)
				return
			}

			f.posts++
			f.acknowledgement = request.Body
			comment := appComment(int64(1000+f.posts), f.acknowledgement)
			f.comments = append(f.comments, comment)
			if f.postResponse != "" {
				writeRepositoryResponse(t, w, f.postResponse)
				return
			}

			assert.NoError(t, json.NewEncoder(w).Encode(comment))
		case "GET " + processorTeamPath:
			writeRepositoryResponse(t, w, `{"id":100,"slug":"security"}`)
		default:
			prefix := processorTeamPath + "/memberships/"
			if r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, prefix) {
				state, exists := f.memberships[strings.TrimPrefix(r.URL.Path, prefix)]
				if !exists {
					w.WriteHeader(http.StatusNotFound)
					return
				}

				assert.NoError(t, json.NewEncoder(w).Encode(&gogithub.Membership{State: new(state)}))
				return
			}

			t.Errorf("unexpected request %s", key)
			w.WriteHeader(http.StatusNotFound)
		}
	})
}
