package triagebot_test

import (
	"context"
	"net/http"
	"sync/atomic"
	"testing"

	"github.com/gardenlinux/glvd2/internal/triagebot"
	gogithub "github.com/google/go-github/v93/github"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAuthorizerChecksTeamAndDeduplicatesAuthors(t *testing.T) {
	t.Parallel()

	var teamCalls, membershipCalls atomic.Int32
	client := threadTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, http.MethodGet, r.Method)

		if r.URL.Path == "/orgs/org/teams/security" {
			teamCalls.Add(1)
			writeRepositoryResponse(t, w, `{"id":100,"slug":"security"}`)
			return
		}

		assert.EqualValues(t, 1, teamCalls.Load())
		membershipCalls.Add(1)
		switch r.URL.Path {
		case "/orgs/org/teams/security/memberships/alice":
			writeRepositoryResponse(t, w, `{"state":"active"}`)
		case "/orgs/org/teams/security/memberships/bob":
			writeRepositoryResponse(t, w, `{"state":"pending"}`)
		case "/orgs/org/teams/security/memberships/carol":
			w.WriteHeader(http.StatusNotFound)
		default:
			t.Errorf("unexpected request %s", r.URL.Path)
			w.WriteHeader(http.StatusBadRequest)
		}
	})

	s, err := triagebot.NewAuthorizer(client, "org", "security")
	require.NoError(t, err)

	checks, err := s.Authorize(t.Context(), []string{"alice", "bob", "alice", "carol"})
	require.NoError(t, err)

	assert.EqualValues(t, 1, teamCalls.Load())
	assert.EqualValues(t, 3, membershipCalls.Load())
	assert.Equal(t, checkedAuthors(t,
		triagebot.Authorization{Author: "alice", Decision: triagebot.AuthorizationAllowed},
		triagebot.Authorization{Author: "bob", Decision: triagebot.AuthorizationDenied},
		triagebot.Authorization{Author: "carol", Decision: triagebot.AuthorizationDenied},
	), checks)
}

func TestAuthorizerFailuresReturnNoPartialDecisions(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name             string
		teamStatus       int
		teamBody         string
		membershipStatus int
		membershipBody   string
	}{
		{"missing team", http.StatusNotFound, "", 0, ""},
		{"inaccessible team", http.StatusForbidden, "", 0, ""},
		{"incomplete team", http.StatusOK, `{"slug":"security"}`, 0, ""},
		{"wrong team", http.StatusOK, `{"id":100,"slug":"other"}`, 0, ""},
		{"membership failure", http.StatusOK, `{"id":100,"slug":"security"}`, http.StatusInternalServerError, ""},
		{"incomplete membership", http.StatusOK, `{"id":100,"slug":"security"}`, http.StatusOK, `{}`},
		{"unknown membership", http.StatusOK, `{"id":100,"slug":"security"}`, http.StatusOK, `{"state":"unknown"}`},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var membershipCalls atomic.Int32
			client := threadTestClient(t, func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/orgs/org/teams/security" {
					w.WriteHeader(tc.teamStatus)
					writeRepositoryResponse(t, w, tc.teamBody)

					return
				}

				membershipCalls.Add(1)
				switch r.URL.Path {
				case "/orgs/org/teams/security/memberships/alice":
					writeRepositoryResponse(t, w, `{"state":"active"}`)
				case "/orgs/org/teams/security/memberships/bob":
					w.WriteHeader(tc.membershipStatus)
					writeRepositoryResponse(t, w, tc.membershipBody)
				default:
					t.Errorf("unexpected request %s", r.URL.Path)
					w.WriteHeader(http.StatusBadRequest)
				}
			})

			s, err := triagebot.NewAuthorizer(client, "org", "security")
			require.NoError(t, err)

			checks, err := s.Authorize(t.Context(), []string{"alice", "bob"})

			require.Error(t, err)
			assert.Equal(t, triagebot.Authorizations{}, checks)
			if tc.membershipStatus == 0 {
				assert.Zero(t, membershipCalls.Load())
			} else {
				assert.EqualValues(t, 2, membershipCalls.Load())
			}

			if tc.membershipStatus == http.StatusInternalServerError || tc.teamStatus != http.StatusOK {
				var apiErr *gogithub.ErrorResponse
				require.ErrorAs(t, err, &apiErr)
			}
		})
	}
}

func TestAuthorizerRejectsInvalidAuthorsBeforeRequests(t *testing.T) {
	t.Parallel()

	client := threadTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("unexpected request %s", r.URL.Path)
		w.WriteHeader(http.StatusBadRequest)
	})

	s, err := triagebot.NewAuthorizer(client, "org", "security")
	require.NoError(t, err)

	checks, err := s.Authorize(t.Context(), []string{"alice", " \t"})
	require.Error(t, err)

	assert.Equal(t, triagebot.Authorizations{}, checks)
}

func TestAuthorizerCancellation(t *testing.T) {
	t.Parallel()

	client := threadTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("unexpected request %s", r.URL.Path)
		w.WriteHeader(http.StatusBadRequest)
	})

	s, err := triagebot.NewAuthorizer(client, "org", "security")
	require.NoError(t, err)

	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	checks, err := s.Authorize(ctx, []string{"alice"})

	require.ErrorIs(t, err, context.Canceled)
	assert.Equal(t, triagebot.Authorizations{}, checks)
}

func TestNewAuthorizerRejectsInvalidConfiguration(t *testing.T) {
	t.Parallel()

	client, clientErr := gogithub.NewClient()
	require.NoError(t, clientErr)

	cases := []struct {
		name         string
		client       *gogithub.Client
		organization string
		team         string
	}{
		{"missing client", nil, "org", "security"},
		{"missing organization", client, " \t", "security"},
		{"missing team", client, "org", ""},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			s, err := triagebot.NewAuthorizer(tc.client, tc.organization, tc.team)

			require.Error(t, err)
			assert.Nil(t, s)
		})
	}
}
