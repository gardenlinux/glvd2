package triagebot

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"

	gogithub "github.com/google/go-github/v93/github"
)

// Authorizer checks active membership in the configured security team.
type Authorizer struct {
	gh           *gogithub.Client
	organization string
	team         string
}

func NewAuthorizer(gh *gogithub.Client, organization, team string) (*Authorizer, error) {
	if gh == nil || strings.TrimSpace(organization) == "" || strings.TrimSpace(team) == "" {
		return nil, errors.New("GitHub client, security organization, and team are required")
	}

	return &Authorizer{gh: gh, organization: organization, team: team}, nil
}

// Authorize checks all authors or returns an error without partial decisions.
// The team is verified before membership checks so configuration failures cannot deny everyone.
func (s *Authorizer) Authorize(ctx context.Context, authors []string) (Authorizations, error) {
	for _, author := range authors {
		if strings.TrimSpace(author) == "" {
			return Authorizations{}, errors.New("authorization author is required")
		}
	}

	team, _, err := s.gh.Teams.GetTeamBySlug(ctx, s.organization, s.team)
	if err != nil {
		return Authorizations{}, fmt.Errorf("reading security team: %w", err)
	}
	if team.GetID() <= 0 || !strings.EqualFold(team.GetSlug(), s.team) {
		return Authorizations{}, errors.New("incomplete security team response")
	}

	checks := Authorizations{decisions: make(map[string]AuthorizationDecision, len(authors))}
	for _, author := range authors {
		if _, checked := checks.decisions[author]; checked {
			continue
		}

		decision, decisionErr := s.authorizeAuthor(ctx, author)
		if decisionErr != nil {
			return Authorizations{}, decisionErr
		}

		checks.decisions[author] = decision
	}

	return checks, nil
}

func (s *Authorizer) authorizeAuthor(ctx context.Context, author string) (AuthorizationDecision, error) {
	membership, resp, err := s.gh.Teams.GetTeamMembershipBySlug(ctx, s.organization, s.team, author)
	if err != nil {
		if resp != nil && resp.StatusCode == http.StatusNotFound {
			return AuthorizationDenied, nil
		}

		return 0, fmt.Errorf("checking team membership for %s: %w", author, err)
	}

	switch strings.ToLower(membership.GetState()) {
	case "active":
		return AuthorizationAllowed, nil
	case "pending":
		return AuthorizationDenied, nil
	default:
		return 0, fmt.Errorf("incomplete membership response for %s", author)
	}
}
