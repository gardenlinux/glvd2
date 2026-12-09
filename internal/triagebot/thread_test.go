package triagebot_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/gardenlinux/glvd2/internal/triagebot"
	gogithub "github.com/google/go-github/v93/github"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const testBotUserID int64 = 900

func threadTestClient(t *testing.T, handler http.HandlerFunc) *gogithub.Client {
	t.Helper()

	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	client, err := gogithub.NewClient(
		gogithub.WithHTTPClient(server.Client()),
		gogithub.WithURLs(new(server.URL+"/"), nil),
	)
	require.NoError(t, err)

	return client
}

func humanComment(id int64, body string) *gogithub.IssueComment {
	comment := batchComment(id, body)
	return &gogithub.IssueComment{
		ID:        new(id),
		Body:      new(body),
		CreatedAt: &gogithub.Timestamp{Time: comment.CreatedAt},
		User: &gogithub.User{
			ID: new(int64(100)), Login: new(comment.Author), Type: new("User"),
		},
	}
}

func appComment(id int64, body string) *gogithub.IssueComment {
	comment := humanComment(id, body)
	comment.User = &gogithub.User{
		ID: new(testBotUserID), Login: new("triage[bot]"), Type: new("Bot"),
	}

	return comment
}

func writeCommentPage(t *testing.T, w http.ResponseWriter, comments []*gogithub.IssueComment) {
	t.Helper()

	w.Header().Set("Content-Type", "application/json")
	assert.NoError(t, json.NewEncoder(w).Encode(comments))
}

func TestReadOutstandingCommentsPaginatesBeforeFiltering(t *testing.T) {
	t.Parallel()

	acknowledgement := testAcknowledgement(t, 1, 999)
	var requests atomic.Int32

	client := threadTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		assert.Equal(t, http.MethodGet, r.Method)
		assert.Equal(t, "/repos/org/repo/issues/42/comments", r.URL.Path)
		assert.Equal(t, "100", r.URL.Query().Get("per_page"))
		assert.Equal(t, "created", r.URL.Query().Get("sort"))
		assert.Equal(t, "asc", r.URL.Query().Get("direction"))

		switch r.URL.Query().Get("page") {
		case "1":
			w.Header().Set("Link", "<http://"+r.Host+r.URL.Path+"?page=2>; rel=\"next\"")
			writeCommentPage(t, w, []*gogithub.IssueComment{
				humanComment(1, "/relevant pkg=linux -- edited after acknowledgement"),
				humanComment(2, "ordinary discussion"),
			})
		case "2":
			writeCommentPage(t, w, []*gogithub.IssueComment{
				humanComment(3, "/clear screening -- new request"),
				appComment(4, acknowledgement),
				appComment(5, "Operational failure, please retry."),
				appComment(6, acknowledgement),
			})
		default:
			t.Errorf("unexpected page %q", r.URL.Query().Get("page"))
			w.WriteHeader(http.StatusNotFound)
		}
	})

	s := triagebot.NewIssueService(client, "org", "repo")

	comments, err := s.ReadOutstandingComments(t.Context(), 42, testBotUserID)
	require.NoError(t, err)

	assert.EqualValues(t, 2, requests.Load())
	assert.Equal(t, []triagebot.Comment{
		batchComment(2, "ordinary discussion"), batchComment(3, "/clear screening -- new request"),
	}, comments)
}

func TestReadOutstandingCommentsTrustsOnlyConfiguredBotUser(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name        string
		userID      int64
		kind        string
		login       string
		wantHandled bool
	}{
		{"configured bot", testBotUserID, "Bot", "triage[bot]", true},
		{"configured bot renamed", testBotUserID, "Bot", "new-name[bot]", true},
		{"other bot same login", testBotUserID + 1, "Bot", "triage[bot]", false},
		{"human copied marker", 200, "User", "bob", false},
		{"human with matching ID is not a bot", testBotUserID, "User", "bob", false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			copyComment := appComment(2, storedAcknowledgement)
			copyComment.User = &gogithub.User{
				ID: new(tc.userID), Type: new(tc.kind), Login: new(tc.login),
			}

			client := threadTestClient(t, func(w http.ResponseWriter, _ *http.Request) {
				writeCommentPage(
					t,
					w,
					[]*gogithub.IssueComment{
						humanComment(storedAckCommentID, "/clear screening -- reason"),
						copyComment,
					},
				)
			})

			s := triagebot.NewIssueService(client, "org", "repo")

			comments, err := s.ReadOutstandingComments(t.Context(), 42, testBotUserID)
			require.NoError(t, err)

			// A trusted acknowledgement marks the command as handled, so nothing is outstanding.
			if tc.wantHandled {
				assert.Empty(t, comments)

				return
			}
			require.NotEmpty(t, comments)

			// An untrusted marker leaves the command outstanding. Bot comments are never returned,
			// while a human copy of the marker is returned as ordinary discussion.
			assert.Equal(t, storedAckCommentID, comments[0].ID)
			if tc.kind == "User" {
				require.Len(t, comments, 2)
				assert.Equal(t, tc.login, comments[1].Author)
			} else {
				assert.Len(t, comments, 1)
			}
		})
	}
}

func TestReadOutstandingCommentsRejectsMalformedTrustedAcknowledgement(t *testing.T) {
	t.Parallel()

	valid := testAcknowledgement(t, 1)
	malformed := "## GLVD2 triage results\n\n<!-- glvd2-triage-ack: 2,bad -->"
	client := threadTestClient(t, func(w http.ResponseWriter, _ *http.Request) {
		writeCommentPage(t, w, []*gogithub.IssueComment{
			humanComment(1, "/clear screening -- first"), humanComment(2, "/clear screening -- second"),
			appComment(3, valid), appComment(4, malformed),
		})
	})

	s := triagebot.NewIssueService(client, "org", "repo")

	comments, err := s.ReadOutstandingComments(t.Context(), 42, testBotUserID)
	require.ErrorIs(t, err, triagebot.ErrMalformedAcknowledgement)

	assert.Nil(t, comments)
}

func TestReadOutstandingCommentsIgnoresOrdinaryAppReplies(t *testing.T) {
	t.Parallel()

	client := threadTestClient(t, func(w http.ResponseWriter, _ *http.Request) {
		otherBot := appComment(4, "<!-- glvd2-triage-ack: malformed -->")
		otherBot.User.ID = new(testBotUserID + 1)
		writeCommentPage(t, w, []*gogithub.IssueComment{
			humanComment(1, "/clear screening -- reason"),
			appComment(2, "Recorded assessment for CVE-2024-1234."),
			appComment(3, "/relevant pkg=linux -- a bot command must not be executed"),
			otherBot,
		})
	})

	s := triagebot.NewIssueService(client, "org", "repo")

	comments, err := s.ReadOutstandingComments(t.Context(), 42, testBotUserID)
	require.NoError(t, err)

	assert.Equal(t, []triagebot.Comment{batchComment(1, "/clear screening -- reason")}, comments)
}

func TestReadOutstandingCommentsIgnoresUnsupportedAuthorTypes(t *testing.T) {
	t.Parallel()

	client := threadTestClient(t, func(w http.ResponseWriter, _ *http.Request) {
		mannequin := humanComment(2, "/relevant pkg=linux -- imported comment")
		mannequin.User.Type = new("Mannequin")
		organization := humanComment(3, "/not-relevant -- organization comment")
		organization.User.Type = new("Organization")
		writeCommentPage(t, w, []*gogithub.IssueComment{
			humanComment(1, "/clear screening -- reason"), mannequin, organization,
		})
	})

	s := triagebot.NewIssueService(client, "org", "repo")

	comments, err := s.ReadOutstandingComments(t.Context(), 42, testBotUserID)
	require.NoError(t, err)

	assert.Equal(t, []triagebot.Comment{batchComment(1, "/clear screening -- reason")}, comments)
}

func TestReadOutstandingCommentsEmptyThread(t *testing.T) {
	t.Parallel()

	client := threadTestClient(t, func(w http.ResponseWriter, _ *http.Request) {
		writeCommentPage(t, w, []*gogithub.IssueComment{})
	})

	s := triagebot.NewIssueService(client, "org", "repo")

	comments, err := s.ReadOutstandingComments(t.Context(), 42, testBotUserID)
	require.NoError(t, err)

	assert.Empty(t, comments)
}

func TestReadOutstandingCommentsDoesNotReturnPartialReads(t *testing.T) {
	t.Parallel()

	for _, failure := range []string{"HTTP failure", "invalid JSON", "null page", "duplicate comment", "pagination loop"} {
		t.Run(failure, func(t *testing.T) {
			t.Parallel()

			client := threadTestClient(t, func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Query().Get("page") == "1" {
					w.Header().Set("Link", "<http://"+r.Host+r.URL.Path+"?page=2>; rel=\"next\"")
					writeCommentPage(t, w, []*gogithub.IssueComment{humanComment(1, "/clear screening -- reason")})
					return
				}

				switch failure {
				case "HTTP failure":
					w.WriteHeader(http.StatusServiceUnavailable)
				case "invalid JSON":
					_, err := w.Write([]byte("invalid JSON"))
					assert.NoError(t, err)
				case "null page":
					writeCommentPage(t, w, nil)
				case "duplicate comment":
					writeCommentPage(t, w, []*gogithub.IssueComment{humanComment(1, "/clear screening -- reason")})
				case "pagination loop":
					w.Header().Set("Link", "<http://"+r.Host+r.URL.Path+"?page=1>; rel=\"next\"")
					writeCommentPage(t, w, []*gogithub.IssueComment{})
				}
			})

			s := triagebot.NewIssueService(client, "org", "repo")

			comments, err := s.ReadOutstandingComments(t.Context(), 42, testBotUserID)
			require.Error(t, err)

			assert.Nil(t, comments)
		})
	}
}

func TestReadOutstandingCommentsRejectsIncompleteMetadata(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		edit func(*gogithub.IssueComment) *gogithub.IssueComment
	}{
		{"null comment", func(_ *gogithub.IssueComment) *gogithub.IssueComment { return nil }},
		{"missing ID", func(c *gogithub.IssueComment) *gogithub.IssueComment {
			c.ID = nil
			return c
		}},
		{"missing user", func(c *gogithub.IssueComment) *gogithub.IssueComment {
			c.User = nil
			return c
		}},
		{"missing user ID", func(c *gogithub.IssueComment) *gogithub.IssueComment {
			c.User.ID = nil
			return c
		}},
		{"missing login", func(c *gogithub.IssueComment) *gogithub.IssueComment {
			c.User.Login = nil
			return c
		}},
		{"missing timestamp", func(c *gogithub.IssueComment) *gogithub.IssueComment {
			c.CreatedAt = nil
			return c
		}},
		{"missing body", func(c *gogithub.IssueComment) *gogithub.IssueComment {
			c.Body = nil
			return c
		}},
		{"missing author type", func(c *gogithub.IssueComment) *gogithub.IssueComment {
			c.User.Type = nil
			return c
		}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			comment := tc.edit(humanComment(1, "/clear screening -- reason"))
			client := threadTestClient(t, func(w http.ResponseWriter, _ *http.Request) {
				writeCommentPage(t, w, []*gogithub.IssueComment{comment})
			})

			s := triagebot.NewIssueService(client, "org", "repo")

			comments, err := s.ReadOutstandingComments(t.Context(), 42, testBotUserID)
			require.Error(t, err)

			assert.Nil(t, comments)
		})
	}
}

func TestReadOutstandingCommentsRejectsInvalidConfiguration(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name  string
		owner string
		repo  string
		issue int
		botID int64
	}{
		{"missing owner", "", "repo", 42, testBotUserID},
		{"missing repo", "org", "", 42, testBotUserID},
		{"zero issue", "org", "repo", 0, testBotUserID},
		{"negative issue", "org", "repo", -1, testBotUserID},
		{"missing bot ID", "org", "repo", 42, 0},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			client := threadTestClient(t, func(w http.ResponseWriter, _ *http.Request) {
				t.Error("invalid configuration must not make requests")
				w.WriteHeader(http.StatusInternalServerError)
			})

			s := triagebot.NewIssueService(client, tc.owner, tc.repo)

			comments, err := s.ReadOutstandingComments(t.Context(), tc.issue, tc.botID)
			require.Error(t, err)

			assert.Nil(t, comments)
		})
	}
}

func TestReadOutstandingCommentsCancellation(t *testing.T) {
	t.Parallel()

	for _, alreadyCancelled := range []bool{true, false} {
		name := "during request"
		if alreadyCancelled {
			name = "before request"
		}

		t.Run(name, func(t *testing.T) {
			t.Parallel()

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()

			var requests atomic.Int32
			client := threadTestClient(t, func(_ http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				cancel()
				<-r.Context().Done()
			})

			s := triagebot.NewIssueService(client, "org", "repo")
			if alreadyCancelled {
				cancel()
			}

			comments, err := s.ReadOutstandingComments(ctx, 42, testBotUserID)
			require.ErrorIs(t, err, context.Canceled)

			assert.Nil(t, comments)
			if alreadyCancelled {
				assert.Zero(t, requests.Load())
			} else {
				assert.EqualValues(t, 1, requests.Load())
			}
		})
	}
}
