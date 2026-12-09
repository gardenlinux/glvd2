package triagebot_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/gardenlinux/glvd2/internal/assessment"
	"github.com/gardenlinux/glvd2/internal/config"
	"github.com/gardenlinux/glvd2/internal/triagebot"
	gogithub "github.com/google/go-github/v93/github"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func assessmentRepoConfig() triagebot.AssessmentRepoConfig {
	return triagebot.AssessmentRepoConfig{
		Owner: "org", Repository: "assessments", Branch: "triage/data", BaseDir: "_data/assessments",
	}
}

func repositoryFileJSON(t *testing.T, content, sha string) string {
	t.Helper()

	data, err := json.Marshal(gogithub.RepositoryContent{
		Type: new("file"), SHA: new(sha), Encoding: new("base64"),
		Content: new(base64.StdEncoding.EncodeToString([]byte(content))),
	})
	require.NoError(t, err)

	return string(data)
}

func writeRepositoryResponse(t *testing.T, w http.ResponseWriter, body string) {
	t.Helper()

	w.Header().Set("Content-Type", "application/json")

	_, err := w.Write([]byte(body))
	assert.NoError(t, err)
}

func TestReadAssessmentUsesConfiguredBranchAndAppConfigDirectory(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name    string
		config  string
		wantDir string
	}{
		{"default directory", "{}\n", "_data/assessments"},
		{"custom directory", "assessments_dir: ./sandbox/assessments\n", "sandbox/assessments"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			configDir := t.TempDir()
			require.NoError(t, os.WriteFile(filepath.Join(configDir, "default.yaml"), []byte(tc.config), 0o600))

			appCfg, err := config.LoadAppConfig(configDir)
			require.NoError(t, err)

			want := testRecord()
			data, err := json.Marshal(want)
			require.NoError(t, err)

			response := repositoryFileJSON(t, string(data), "blob-sha")
			var requests atomic.Int32
			client := threadTestClient(t, func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				assert.Equal(t, http.MethodGet, r.Method)
				assert.Equal(
					t,
					"/repos/org/assessments/contents/"+tc.wantDir+"/2024/1xxx/CVE-2024-1234.json",
					r.URL.Path,
				)
				assert.Equal(t, "refs/heads/triage/data", r.URL.Query().Get("ref"))
				writeRepositoryResponse(t, w, response)
			})

			cfg := assessmentRepoConfig()
			cfg.BaseDir = appCfg.AssessmentsDir
			s, err := triagebot.NewAssessmentRepoService(client, cfg)
			require.NoError(t, err)

			rec, sha, err := s.ReadAssessment(t.Context(), want.ID)

			require.NoError(t, err)
			assert.Equal(t, want, rec)
			assert.Equal(t, "blob-sha", sha)
			assert.EqualValues(t, 1, requests.Load())
		})
	}
}

func TestReadAssessmentRejectsInvalidResponse(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		body string
	}{
		{"invalid response JSON", "not JSON"},
		{"null response", "null"},
		{"directory", `[]`},
		{"directory object", `{"type":"dir","sha":"blob-sha"}`},
		{"symlink", `{"type":"symlink","sha":"blob-sha"}`},
		{"missing type", `{"sha":"blob-sha","content":"{}"}`},
		{"missing sha", `{"type":"file","content":"{}"}`},
		{"whitespace sha", `{"type":"file","sha":" ","content":"{}"}`},
		{"missing content", `{"type":"file","sha":"blob-sha","encoding":"base64"}`},
		{"invalid base64", `{"type":"file","sha":"blob-sha","encoding":"base64","content":"%%%"}`},
		{"unsupported encoding", `{"type":"file","sha":"blob-sha","encoding":"none"}`},
		{"invalid record JSON", repositoryFileJSON(t, "not JSON", "blob-sha")},
		{"null record", repositoryFileJSON(t, "null", "blob-sha")},
		{"missing record ID", repositoryFileJSON(t, `{}`, "blob-sha")},
		{"mismatched record ID", repositoryFileJSON(t, `{"id":"CVE-2024-5678"}`, "blob-sha")},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			client := threadTestClient(t, func(w http.ResponseWriter, _ *http.Request) {
				writeRepositoryResponse(t, w, tc.body)
			})

			s, err := triagebot.NewAssessmentRepoService(client, assessmentRepoConfig())
			require.NoError(t, err)

			rec, sha, err := s.ReadAssessment(t.Context(), "CVE-2024-1234")
			require.Error(t, err)

			assert.Nil(t, rec)
			assert.Empty(t, sha)
		})
	}
}

func TestReadAssessmentPreservesAPIErrors(t *testing.T) {
	t.Parallel()

	for _, status := range []int{http.StatusNotFound, http.StatusForbidden, http.StatusServiceUnavailable} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			t.Parallel()

			client := threadTestClient(t, func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(status)
			})

			s, err := triagebot.NewAssessmentRepoService(client, assessmentRepoConfig())
			require.NoError(t, err)

			rec, sha, err := s.ReadAssessment(t.Context(), "CVE-2024-1234")
			require.Error(t, err)
			var apiErr *gogithub.ErrorResponse
			require.ErrorAs(t, err, &apiErr)
			assert.Equal(t, status, apiErr.Response.StatusCode)
			if status == http.StatusNotFound {
				require.ErrorIs(t, err, triagebot.ErrAssessmentNotFound)
			} else {
				require.NotErrorIs(t, err, triagebot.ErrAssessmentNotFound)
			}

			assert.Nil(t, rec)
			assert.Empty(t, sha)
		})
	}
}

func TestWriteAssessmentUsesConditionalUpdate(t *testing.T) {
	t.Parallel()

	rec := testRecord()
	before := cloneRecord(t, rec)
	message := "chore: triage CVE-2024-1234\n\n/clear screening -- Override is obsolete after the upstream correction"
	wantData, err := json.MarshalIndent(rec, "", "  ")
	require.NoError(t, err)
	wantData = append(wantData, '\n')

	var requests atomic.Int32
	client := threadTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		assert.Equal(t, http.MethodPut, r.Method)
		assert.Equal(t, "/repos/org/assessments/contents/_data/assessments/2024/1xxx/CVE-2024-1234.json", r.URL.Path)

		var opts gogithub.RepositoryContentFileOptions
		if !assert.NoError(t, json.NewDecoder(r.Body).Decode(&opts)) {
			w.WriteHeader(http.StatusBadRequest)

			return
		}

		assert.Equal(t, "triage/data", opts.GetBranch())
		assert.Equal(t, "blob-sha", opts.GetSHA())
		assert.Equal(t, message, opts.GetMessage())
		assert.Equal(t, wantData, opts.Content)
		assert.Contains(t, string(opts.Content), `"status": "relevant"`)
		assert.Contains(t, string(opts.Content), `"composite"`)
		writeRepositoryResponse(t, w, `{"commit":{"sha":"abc123","html_url":"`+testCommitURL+`"}}`)
	})

	s, err := triagebot.NewAssessmentRepoService(client, assessmentRepoConfig())
	require.NoError(t, err)

	commit, err := s.WriteAssessment(t.Context(), rec, "blob-sha", message)
	require.NoError(t, err)

	assert.Equal(t, triagebot.AssessmentCommit{SHA: "abc123", URL: testCommitURL}, commit)
	assert.EqualValues(t, 1, requests.Load())
	assert.Equal(t, before, rec)
}

func TestWriteAssessmentPreservesAPIErrorsWithoutRetrying(t *testing.T) {
	t.Parallel()

	for _, status := range []int{
		http.StatusConflict, http.StatusNotFound, http.StatusForbidden,
		http.StatusUnprocessableEntity, http.StatusServiceUnavailable,
	} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			t.Parallel()

			var requests atomic.Int32
			client := threadTestClient(t, func(w http.ResponseWriter, _ *http.Request) {
				requests.Add(1)
				w.WriteHeader(status)
			})

			s, err := triagebot.NewAssessmentRepoService(client, assessmentRepoConfig())
			require.NoError(t, err)

			commit, err := s.WriteAssessment(t.Context(), testRecord(), "stale-sha", "triage reason")
			require.Error(t, err)
			var apiErr *gogithub.ErrorResponse
			require.ErrorAs(t, err, &apiErr)
			assert.Equal(t, status, apiErr.Response.StatusCode)
			if status == http.StatusConflict {
				require.ErrorIs(t, err, triagebot.ErrAssessmentConflict)
			} else {
				require.NotErrorIs(t, err, triagebot.ErrAssessmentConflict)
			}

			assert.Equal(t, triagebot.AssessmentCommit{}, commit)
			assert.EqualValues(t, 1, requests.Load())
		})
	}
}

func TestWriteAssessmentRequiresCommitConfirmation(t *testing.T) {
	t.Parallel()

	cases := []string{
		`null`, `{}`, `{"commit":null}`, `{"commit":{}}`, `{"commit":`, `{"commit":{"sha":123}}`,
		`{"commit":{"sha":"abc123"}}`, `{"commit":{"html_url":"` + testCommitURL + `"}}`,
		`{"commit":{"sha":" ","html_url":"` + testCommitURL + `"}}`,
		`{"commit":{"sha":"abc123","html_url":" "}}`,
	}

	for _, body := range cases {
		t.Run(body, func(t *testing.T) {
			t.Parallel()

			var requests atomic.Int32
			client := threadTestClient(t, func(w http.ResponseWriter, _ *http.Request) {
				requests.Add(1)
				writeRepositoryResponse(t, w, body)
			})

			s, err := triagebot.NewAssessmentRepoService(client, assessmentRepoConfig())
			require.NoError(t, err)

			commit, err := s.WriteAssessment(t.Context(), testRecord(), "blob-sha", "triage reason")
			require.ErrorIs(t, err, triagebot.ErrAssessmentWriteUnconfirmed)

			assert.Equal(t, triagebot.AssessmentCommit{}, commit)
			assert.EqualValues(t, 1, requests.Load())
		})
	}
}

func TestWriteAssessmentPreservesResponseDecodingError(t *testing.T) {
	t.Parallel()

	client := threadTestClient(t, func(w http.ResponseWriter, _ *http.Request) {
		writeRepositoryResponse(t, w, "invalid JSON")
	})

	s, err := triagebot.NewAssessmentRepoService(client, assessmentRepoConfig())
	require.NoError(t, err)

	commit, err := s.WriteAssessment(t.Context(), testRecord(), "blob-sha", "triage reason")
	require.ErrorIs(t, err, triagebot.ErrAssessmentWriteUnconfirmed)
	var syntaxErr *json.SyntaxError
	require.ErrorAs(t, err, &syntaxErr)
	assert.Equal(t, triagebot.AssessmentCommit{}, commit)
}

func TestWriteAssessmentRejectsInvalidInputBeforeRequest(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name    string
		rec     *assessment.Record
		sha     string
		message string
	}{
		{"nil record", nil, "blob-sha", "reason"},
		{"invalid ID", &assessment.Record{ID: "../invalid"}, "blob-sha", "reason"},
		{"missing sha", testRecord(), "", "reason"},
		{"whitespace sha", testRecord(), " \t", "reason"},
		{"missing message", testRecord(), "blob-sha", ""},
		{"whitespace message", testRecord(), "blob-sha", " \n"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			client := threadTestClient(t, func(w http.ResponseWriter, _ *http.Request) {
				t.Error("invalid input must not make requests")
				w.WriteHeader(http.StatusInternalServerError)
			})

			s, err := triagebot.NewAssessmentRepoService(client, assessmentRepoConfig())
			require.NoError(t, err)

			commit, err := s.WriteAssessment(t.Context(), tc.rec, tc.sha, tc.message)
			require.Error(t, err)
			assert.Equal(t, triagebot.AssessmentCommit{}, commit)
		})
	}
}

func TestWriteAssessmentPreservesEncodingError(t *testing.T) {
	t.Parallel()

	rec := testRecord()
	rec.Upstream.CVSSv3.Score = math.NaN()
	client := threadTestClient(t, func(w http.ResponseWriter, _ *http.Request) {
		t.Error("unencodable record must not make requests")
		w.WriteHeader(http.StatusInternalServerError)
	})

	s, err := triagebot.NewAssessmentRepoService(client, assessmentRepoConfig())
	require.NoError(t, err)

	commit, err := s.WriteAssessment(t.Context(), rec, "blob-sha", "triage reason")
	require.Error(t, err)
	var encodingErr *json.UnsupportedValueError
	require.ErrorAs(t, err, &encodingErr)
	assert.Equal(t, triagebot.AssessmentCommit{}, commit)
}

func TestReadAssessmentRejectsInvalidIDBeforeRequest(t *testing.T) {
	t.Parallel()

	client := threadTestClient(t, func(w http.ResponseWriter, _ *http.Request) {
		t.Error("invalid CVE ID must not make requests")
		w.WriteHeader(http.StatusInternalServerError)
	})

	s, err := triagebot.NewAssessmentRepoService(client, assessmentRepoConfig())
	require.NoError(t, err)

	rec, sha, err := s.ReadAssessment(t.Context(), "../invalid")
	require.Error(t, err)
	assert.Nil(t, rec)
	assert.Empty(t, sha)
}

func TestAssessmentRepoRejectsIncompleteConfiguration(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		edit func(*triagebot.AssessmentRepoConfig)
	}{
		{"missing owner", func(cfg *triagebot.AssessmentRepoConfig) { cfg.Owner = "" }},
		{"missing repository", func(cfg *triagebot.AssessmentRepoConfig) { cfg.Repository = "" }},
		{"missing branch", func(cfg *triagebot.AssessmentRepoConfig) { cfg.Branch = "" }},
		{"whitespace branch", func(cfg *triagebot.AssessmentRepoConfig) { cfg.Branch = " \t" }},
		{"missing directory", func(cfg *triagebot.AssessmentRepoConfig) { cfg.BaseDir = "" }},
		{"absolute directory", func(cfg *triagebot.AssessmentRepoConfig) { cfg.BaseDir = "/assessments" }},
		{"parent traversal", func(cfg *triagebot.AssessmentRepoConfig) { cfg.BaseDir = "../assessments" }},
		{"nested traversal", func(cfg *triagebot.AssessmentRepoConfig) { cfg.BaseDir = "data/../assessments" }},
		{"whitespace directory", func(cfg *triagebot.AssessmentRepoConfig) { cfg.BaseDir = " " }},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			cfg := assessmentRepoConfig()
			tc.edit(&cfg)

			client, err := gogithub.NewClient()
			require.NoError(t, err)

			s, err := triagebot.NewAssessmentRepoService(client, cfg)
			require.Error(t, err)
			assert.Nil(t, s)
		})
	}
}

func TestAssessmentRepoRequiresClient(t *testing.T) {
	t.Parallel()

	s, err := triagebot.NewAssessmentRepoService(nil, assessmentRepoConfig())
	require.Error(t, err)
	assert.Nil(t, s)
}

func TestAssessmentRepoCancellation(t *testing.T) {
	t.Parallel()

	for _, operation := range []string{"read", "write"} {
		for _, timing := range []string{"before request", "during request"} {
			t.Run(operation+"/"+timing, func(t *testing.T) {
				t.Parallel()

				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()

				var requests atomic.Int32
				client := threadTestClient(t, func(_ http.ResponseWriter, r *http.Request) {
					requests.Add(1)
					_, readErr := io.Copy(io.Discard, r.Body)
					assert.NoError(t, readErr)

					cancel()
					<-r.Context().Done()
				})

				s, err := triagebot.NewAssessmentRepoService(client, assessmentRepoConfig())
				require.NoError(t, err)
				if timing == "before request" {
					cancel()
				}

				if operation == "read" {
					rec, sha, readErr := s.ReadAssessment(ctx, "CVE-2024-1234")
					require.ErrorIs(t, readErr, context.Canceled)
					assert.Nil(t, rec)
					assert.Empty(t, sha)
				} else {
					commit, writeErr := s.WriteAssessment(ctx, testRecord(), "blob-sha", "triage reason")
					require.ErrorIs(t, writeErr, context.Canceled)
					assert.Equal(t, triagebot.AssessmentCommit{}, commit)
				}

				if timing == "before request" {
					assert.Zero(t, requests.Load())
				} else {
					assert.EqualValues(t, 1, requests.Load())
				}
			})
		}
	}
}
