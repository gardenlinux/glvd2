package triagebot

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	gogithub "github.com/google/go-github/v93/github"
)

const (
	defaultAttempts   = 3
	defaultRetryDelay = 5 * time.Second
)

// ProcessorConfig identifies the issue repository, security team, and assessment branch.
// BotUserID is the App's numeric GitHub user ID, not its App ID.
// Attempts defaults to three and RetryDelay defaults to five seconds.
type ProcessorConfig struct {
	IssueOwner      string
	IssueRepository string
	Organization    string
	SecurityTeam    string
	BotUserID       int64
	Assessment      AssessmentRepoConfig
	Attempts        int
	RetryDelay      time.Duration
}

// Processor handles outstanding commands in one issue. Callers must serialize calls for the same repository and issue,
// including automatic and manual invocations.
type Processor struct {
	gh          *gogithub.Client
	cfg         ProcessorConfig
	issues      *IssueService
	assessments *AssessmentRepoService
	authorizer  *Authorizer
}

func NewProcessor(gh *gogithub.Client, cfg ProcessorConfig) (*Processor, error) {
	if strings.TrimSpace(cfg.IssueOwner) == "" || strings.TrimSpace(cfg.IssueRepository) == "" || cfg.BotUserID <= 0 {
		return nil, errors.New("issue repository and positive App bot-user ID are required")
	}

	if cfg.Attempts < 0 || cfg.RetryDelay < 0 {
		return nil, errors.New("retry settings must not be negative")
	}
	if cfg.Attempts == 0 {
		cfg.Attempts = defaultAttempts
	}

	if cfg.RetryDelay == 0 {
		cfg.RetryDelay = defaultRetryDelay
	}

	assessments, err := NewAssessmentRepoService(gh, cfg.Assessment)
	if err != nil {
		return nil, err
	}

	authorizer, err := NewAuthorizer(gh, cfg.Organization, cfg.SecurityTeam)
	if err != nil {
		return nil, err
	}

	return &Processor{
		gh: gh, cfg: cfg,
		issues:      NewIssueService(gh, cfg.IssueOwner, cfg.IssueRepository),
		assessments: assessments,
		authorizer:  authorizer,
	}, nil
}

// ProcessIssue rescans the issue and assessment on every attempt. Issues without a cve label are ignored.
// A failed write or acknowledgement is never blindly repeated.
// Unacknowledged batches remain eligible for recovery from current state.
func (s *Processor) ProcessIssue(ctx context.Context, issueNumber int) error {
	if issueNumber <= 0 {
		return errors.New("issue number must be positive")
	}

	var lastErr error
	for attempt := 1; attempt <= s.cfg.Attempts; attempt++ {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ctxErr
		}

		if attempt > 1 {
			slog.WarnContext(ctx, "triage attempt failed, will rescan",
				slog.Int("issue", issueNumber), slog.Int("attempt", attempt-1), slog.Any("error", lastErr))
			timer := time.NewTimer(s.cfg.RetryDelay)
			select {
			case <-ctx.Done():
				timer.Stop()
				return ctx.Err()
			case <-timer.C:
			}
		}

		// Re-read current state because a previous write or acknowledgement may have succeeded.
		lastErr = s.reconcileIssue(ctx, issueNumber)
		if lastErr == nil {
			return nil
		}

		if !retryableFailure(lastErr) || ctx.Err() != nil {
			return lastErr
		}
	}

	return lastErr
}

func (s *Processor) reconcileIssue(ctx context.Context, issueNumber int) error {
	issue, _, err := s.gh.Issues.Get(ctx, s.cfg.IssueOwner, s.cfg.IssueRepository, issueNumber)
	if err != nil {
		return fmt.Errorf("reading issue #%d: %w", issueNumber, err)
	}

	if err = validateResolvedIssue(issue); err != nil {
		return err
	}

	if issue.IsPullRequest() || issue.GetNumber() != issueNumber {
		return errors.New("triage requires an issue, not a pull request or redirected issue")
	}
	if !hasCVELabel(issue) {
		return nil
	}

	cveID, err := CVEIDFromIssueTitle(issue.GetTitle())
	if err != nil {
		return err
	}

	if _, err = acknowledgementURL(issue.GetHTMLURL()); err != nil {
		return fmt.Errorf("invalid issue URL: %w", err)
	}

	comments, err := s.issues.ReadOutstandingComments(ctx, issueNumber, s.cfg.BotUserID)
	if err != nil {
		return err
	}

	authors := commandAuthors(comments)
	if len(authors) == 0 {
		return nil
	}

	rec, sha, err := s.assessments.ReadAssessment(ctx, cveID)
	if errors.Is(err, ErrAssessmentNotFound) {
		return s.rejectMissingAssessment(ctx, issue, comments, cveID)
	}
	if err != nil {
		return err
	}

	assessmentIssue, err := s.issues.ResolveAssessmentIssue(ctx, rec, issue)
	if err != nil {
		if _, conflict := errors.AsType[*issueResolutionError](err); conflict {
			return s.rejectIssueAssociation(ctx, issue, comments, err)
		}

		return err
	}

	if assessmentIssue.GetNumber() != issueNumber {
		return s.rejectIssueAssociation(ctx, issue, comments, &issueResolutionError{
			cause: fmt.Errorf(
				"%w for %s; use the linked issue instead of #%d",
				ErrIssueAssociationConflict,
				cveID,
				issueNumber,
			),
			links: []string{assessmentIssue.GetHTMLURL()},
		})
	}

	checks, err := s.authorizer.Authorize(ctx, authors)
	if err != nil {
		return err
	}

	batch, err := PrepareAuthorizedBatch(rec, comments, checks)
	if err != nil {
		return err
	}

	bindIssue := batch.Record.Meta.IssueNumber == 0 && hasAuthorizedAuthor(checks)
	if bindIssue {
		batch.Record.Meta.IssueNumber = issueNumber
	}

	// If an earlier attempt committed but failed to acknowledge, this rescan finds the state already
	// applied and reports those commands as already matching without another commit.
	commitURL := ""
	if batch.Changed || bindIssue {
		commit, writeErr := s.assessments.WriteAssessment(
			ctx,
			&batch.Record,
			sha,
			batchCommitMessage(cveID, issueNumber, batch.Results),
		)
		if writeErr != nil {
			return writeErr
		}

		commitURL = commit.URL
		slog.InfoContext(ctx, "updated assessment", slog.String("cve_id", cveID),
			slog.Int("issue", issueNumber), slog.String("commit", commit.SHA))
	}

	bodies, err := FormatAcknowledgement(issue.GetHTMLURL(), commitURL, batch.Results)
	if err != nil {
		return err
	}

	return s.postAcknowledgements(ctx, issueNumber, bodies)
}

func (s *Processor) rejectIssueAssociation(
	ctx context.Context,
	issue *gogithub.Issue,
	comments []Comment,
	cause error,
) error {
	var links []string
	if resolutionErr, ok := errors.AsType[*issueResolutionError](cause); ok {
		links = resolutionErr.links
	}

	if err := s.rejectCommands(ctx, issue, comments, cause, links); err != nil {
		return errors.Join(cause, err)
	}

	return cause
}

// rejectMissingAssessment reports the missing record in the issue and completes the run,
// because retrying cannot help until the pipeline creates the assessment.
func (s *Processor) rejectMissingAssessment(
	ctx context.Context,
	issue *gogithub.Issue,
	comments []Comment,
	cveID string,
) error {
	cause := fmt.Errorf("no assessment exists for %s on branch %s, resubmit the command once it exists",
		cveID, s.cfg.Assessment.Branch)
	if err := s.rejectCommands(ctx, issue, comments, cause, nil); err != nil {
		return err
	}

	slog.WarnContext(ctx, "rejected commands for missing assessment",
		slog.String("cve_id", cveID), slog.Int("issue", issue.GetNumber()))

	return nil
}

func (s *Processor) rejectCommands(
	ctx context.Context,
	issue *gogithub.Issue,
	comments []Comment,
	cause error,
	links []string,
) error {
	var results []CommentResult
	for _, comment := range comments {
		if _, err := ParseComment(comment.Body); errors.Is(err, ErrNotACommand) {
			continue
		}

		results = append(results, CommentResult{Comment: comment, Outcome: OutcomeRejected, Err: cause})
	}

	bodies, err := formatAcknowledgement(issue.GetHTMLURL(), "", results, links)
	if err != nil {
		return err
	}

	return s.postAcknowledgements(ctx, issue.GetNumber(), bodies)
}

func hasAuthorizedAuthor(checks Authorizations) bool {
	for _, decision := range checks.decisions {
		if decision == AuthorizationAllowed {
			return true
		}
	}

	return false
}

func commandAuthors(comments []Comment) []string {
	seen := make(map[string]struct{})
	var authors []string

	for _, comment := range comments {
		if _, err := ParseComment(comment.Body); errors.Is(err, ErrNotACommand) {
			continue
		}

		if _, exists := seen[comment.Author]; exists {
			continue
		}

		seen[comment.Author] = struct{}{}
		authors = append(authors, comment.Author)
	}

	return authors
}

func batchCommitMessage(cveID string, issueNumber int, results []CommentResult) string {
	var message strings.Builder

	fmt.Fprintf(&message, "triage(%s): update\n\nIssue #%d.\n", cveID, issueNumber)
	for _, result := range results {
		if result.Outcome != OutcomeSelected && result.Outcome != OutcomeAlreadyMatching {
			continue
		}

		fmt.Fprintf(&message, "\nRequested by @%s in comment %d.\n\n%s\n",
			result.Comment.Author, result.Comment.ID, result.CommandLine)
	}

	return message.String()
}

// ErrAcknowledgementUnconfirmed means a comment may have been posted without a complete response.
// Recovery must rescan trusted markers before another POST.
var ErrAcknowledgementUnconfirmed = errors.New("acknowledgement could not be confirmed")

// postAcknowledgements stops at the first failure. Parts that were not posted leave their
// comments outstanding for the next rescan.
func (s *Processor) postAcknowledgements(ctx context.Context, issueNumber int, bodies []string) error {
	for _, body := range bodies {
		if err := ctx.Err(); err != nil {
			return err
		}

		if err := s.postAcknowledgement(ctx, issueNumber, body); err != nil {
			return err
		}
	}

	return nil
}

func (s *Processor) postAcknowledgement(ctx context.Context, issueNumber int, body string) error {
	comment, resp, err := s.gh.Issues.CreateComment(ctx, s.cfg.IssueOwner, s.cfg.IssueRepository, issueNumber,
		gogithub.IssueCommentRequest{Body: body})
	if err != nil {
		if responseDecodingFailed(resp, err) {
			return fmt.Errorf("posting batch acknowledgement: %w: %w", ErrAcknowledgementUnconfirmed, err)
		}

		return fmt.Errorf("posting batch acknowledgement: %w", err)
	}

	if err = validateThreadComment(comment); err != nil {
		return fmt.Errorf("%w: %w", ErrAcknowledgementUnconfirmed, err)
	}

	if comment.User.GetID() != s.cfg.BotUserID || comment.User.GetType() != botUserType {
		return errors.New("acknowledgement author does not match the configured App bot-user ID")
	}

	// GitHub may normalize surrounding whitespace, which does not affect the marker.
	if strings.TrimSpace(comment.GetBody()) != strings.TrimSpace(body) {
		return ErrAcknowledgementUnconfirmed
	}

	return nil
}
