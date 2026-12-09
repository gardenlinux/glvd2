package triagebot

import (
	"cmp"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/gardenlinux/glvd2/internal/assessment"
)

// Comment is an outstanding issue comment fetched by the caller.
type Comment struct {
	ID        int64
	Author    string
	CreatedAt time.Time
	Body      string
}

// BatchOutcome describes a proposed result, not a persisted or acknowledged decision.
type BatchOutcome string

const (
	OutcomeSelected        BatchOutcome = "selected"
	OutcomeAlreadyMatching BatchOutcome = "already-matching"
	OutcomeSuperseded      BatchOutcome = "superseded"
	OutcomeRejected        BatchOutcome = "rejected"
)

// CommentResult describes one command comment in a prepared batch.
type CommentResult struct {
	Comment      Comment
	CommandLine  string
	Outcome      BatchOutcome
	Err          error
	SupersededBy int64
}

// Batch contains proposed manual state and results ordered by submission time and ID.
// Changed reports whether an accepted command modified the triage content.
type Batch struct {
	Record  assessment.Record
	Results []CommentResult
	Changed bool
}

type batchCandidate struct {
	resultIndex     int
	change          operation
	alreadyMatching bool
}

// PrepareAuthorizedBatch selects the latest valid, authorized command for each scope without
// modifying the assessment or comments. The caller must exclude acknowledged comments beforehand.
// Unresolved authorizations abort the batch rather than rejecting unchecked authors.
func PrepareAuthorizedBatch(rec *assessment.Record, comments []Comment, checks Authorizations) (Batch, error) {
	if err := validateRecord(rec); err != nil {
		return Batch{}, err
	}

	if err := validateComments(comments); err != nil {
		return Batch{}, err
	}

	ordered := slices.Clone(comments)
	slices.SortFunc(ordered, func(a, b Comment) int {
		if order := a.CreatedAt.Compare(b.CreatedAt); order != 0 {
			return order
		}

		return cmp.Compare(a.ID, b.ID)
	})

	batch := Batch{Record: cloneForManualChanges(rec)}
	var candidates []batchCandidate

	for _, comment := range ordered {
		cmd, commandLine, parseErr := parseCommand(comment.Body)
		if errors.Is(parseErr, ErrNotACommand) {
			continue
		}

		// Authorization takes precedence over syntax errors for command comments.
		decision, authErr := checks.Decision(comment.Author)
		if authErr != nil {
			return Batch{}, authErr
		}
		index := len(batch.Results)
		batch.Results = append(batch.Results, CommentResult{Comment: comment, Outcome: OutcomeRejected})
		result := &batch.Results[index]
		if decision == AuthorizationDenied {
			result.Err = fmt.Errorf("@%s is not authorized to triage", comment.Author)

			continue
		}

		if parseErr != nil {
			result.Err = parseErr

			continue
		}

		change, err := cmd.prepare(rec)
		if err != nil {
			result.Err = err

			continue
		}

		result.CommandLine = commandLine
		candidates = append(candidates, batchCandidate{
			resultIndex: index, change: change, alreadyMatching: change.matches(rec),
		})
	}

	applyWinners(&batch, candidates)

	return batch, nil
}

func applyWinners(batch *Batch, candidates []batchCandidate) {
	latest := make(map[decisionScope]int)
	for _, candidate := range candidates {
		latest[candidate.change.scope()] = candidate.resultIndex
	}

	for _, candidate := range candidates {
		result := &batch.Results[candidate.resultIndex]

		if selected := latest[candidate.change.scope()]; selected != candidate.resultIndex {
			result.Outcome = OutcomeSuperseded
			result.SupersededBy = batch.Results[selected].Comment.ID

			continue
		}

		if candidate.alreadyMatching {
			result.Outcome = OutcomeAlreadyMatching

			continue
		}

		candidate.change.apply(&batch.Record)

		result.Outcome = OutcomeSelected
		batch.Changed = true
	}
}

func validateComments(comments []Comment) error {
	seen := make(map[int64]struct{}, len(comments))

	for _, comment := range comments {
		if comment.ID <= 0 || strings.TrimSpace(comment.Author) == "" || comment.CreatedAt.IsZero() {
			return fmt.Errorf("comment %d requires a positive ID, author, and creation time", comment.ID)
		}
		if _, exists := seen[comment.ID]; exists {
			return fmt.Errorf("duplicate comment ID %d", comment.ID)
		}

		seen[comment.ID] = struct{}{}
	}

	return nil
}

func cloneForManualChanges(rec *assessment.Record) assessment.Record {
	cloned := *rec
	cloned.Releases = maps.Clone(rec.Releases)

	for release, decision := range cloned.Releases {
		decision.Manual.Packages = maps.Clone(decision.Manual.Packages)
		cloned.Releases[release] = decision
	}

	return cloned
}
