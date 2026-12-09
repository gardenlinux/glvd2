package triagebot

import (
	"errors"
	"fmt"
	"strings"
)

// AuthorizationDecision distinguishes a checked denial from an unresolved author.
// The zero value is not a decision.
type AuthorizationDecision uint8

const (
	AuthorizationAllowed AuthorizationDecision = iota + 1
	AuthorizationDenied
)

// Authorization is a completed authorization check for one author.
type Authorization struct {
	Author   string
	Decision AuthorizationDecision
}

// Authorizations holds completed checks. Its zero value contains no checked authors.
// Missing decisions are errors, never implicit denials.
type Authorizations struct {
	decisions map[string]AuthorizationDecision
}

// ErrAuthorizationUnresolved indicates an author whose authorization was not checked.
var ErrAuthorizationUnresolved = errors.New("author authorization is unresolved")

// NewAuthorizations records completed checks without performing authorization itself.
// Duplicate authors and invalid decisions are rejected.
func NewAuthorizations(results ...Authorization) (Authorizations, error) {
	decisions := make(map[string]AuthorizationDecision, len(results))

	for _, result := range results {
		if strings.TrimSpace(result.Author) == "" {
			return Authorizations{}, errors.New("authorization author is required")
		}

		if result.Decision != AuthorizationAllowed && result.Decision != AuthorizationDenied {
			return Authorizations{}, fmt.Errorf("invalid authorization decision for @%s", result.Author)
		}

		if _, exists := decisions[result.Author]; exists {
			return Authorizations{}, fmt.Errorf("duplicate authorization for @%s", result.Author)
		}

		decisions[result.Author] = result.Decision
	}

	return Authorizations{decisions: decisions}, nil
}

func (a Authorizations) Decision(author string) (AuthorizationDecision, error) {
	decision, checked := a.decisions[author]
	if !checked {
		return 0, fmt.Errorf("%w for @%s", ErrAuthorizationUnresolved, author)
	}

	return decision, nil
}
