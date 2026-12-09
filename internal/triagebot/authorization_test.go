package triagebot_test

import (
	"testing"

	"github.com/gardenlinux/glvd2/internal/triagebot"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func checkedAuthors(t *testing.T, results ...triagebot.Authorization) triagebot.Authorizations {
	t.Helper()

	checks, err := triagebot.NewAuthorizations(results...)
	require.NoError(t, err)

	return checks
}

func allowedAuthors(t *testing.T, authors ...string) triagebot.Authorizations {
	t.Helper()

	results := make([]triagebot.Authorization, 0, len(authors))
	for _, author := range authors {
		results = append(results, triagebot.Authorization{Author: author, Decision: triagebot.AuthorizationAllowed})
	}

	return checkedAuthors(t, results...)
}

func TestAuthorizationsDistinguishAllowedDeniedAndUnresolved(t *testing.T) {
	t.Parallel()

	s := checkedAuthors(t,
		triagebot.Authorization{Author: "alice", Decision: triagebot.AuthorizationAllowed},
		triagebot.Authorization{Author: "bob", Decision: triagebot.AuthorizationDenied},
	)

	allowed, err := s.Decision("alice")
	require.NoError(t, err)
	assert.Equal(t, triagebot.AuthorizationAllowed, allowed)

	denied, err := s.Decision("bob")
	require.NoError(t, err)
	assert.Equal(t, triagebot.AuthorizationDenied, denied)

	unresolved, err := s.Decision("charlie")
	require.ErrorIs(t, err, triagebot.ErrAuthorizationUnresolved)
	assert.Zero(t, unresolved)
}

func TestAuthorizationsZeroValueHasNoDecisions(t *testing.T) {
	t.Parallel()

	var s triagebot.Authorizations

	decision, err := s.Decision("alice")
	require.ErrorIs(t, err, triagebot.ErrAuthorizationUnresolved)

	assert.Zero(t, decision)
}

func TestNewAuthorizationsRejectsInvalidChecks(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name    string
		results []triagebot.Authorization
	}{
		{"empty author", []triagebot.Authorization{{Decision: triagebot.AuthorizationAllowed}}},
		{"blank author", []triagebot.Authorization{{Author: " \t", Decision: triagebot.AuthorizationDenied}}},
		{"unresolved decision", []triagebot.Authorization{{Author: "alice"}}},
		{"unknown decision", []triagebot.Authorization{{Author: "alice", Decision: 99}}},
		{"duplicate check", []triagebot.Authorization{
			{Author: "alice", Decision: triagebot.AuthorizationAllowed},
			{Author: "alice", Decision: triagebot.AuthorizationAllowed},
		}},
		{"conflicting checks", []triagebot.Authorization{
			{Author: "alice", Decision: triagebot.AuthorizationAllowed},
			{Author: "alice", Decision: triagebot.AuthorizationDenied},
		}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			s, err := triagebot.NewAuthorizations(tc.results...)
			require.Error(t, err)

			assert.Equal(t, triagebot.Authorizations{}, s)
		})
	}
}

func TestAuthorizationsOwnTheirDecisions(t *testing.T) {
	t.Parallel()

	results := []triagebot.Authorization{{Author: "alice", Decision: triagebot.AuthorizationAllowed}}
	s := checkedAuthors(t, results...)

	results[0].Decision = triagebot.AuthorizationDenied

	decision, err := s.Decision("alice")
	require.NoError(t, err)

	assert.Equal(t, triagebot.AuthorizationAllowed, decision)
}
