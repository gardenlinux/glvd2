package triagebot

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/gardenlinux/glvd2/internal/assessment"
	gogithub "github.com/google/go-github/v93/github"
)

const (
	issueStateOpen   = "open"
	issueStateClosed = "closed"
)

// IssueService resolves CVE issues and reads their command threads.
type IssueService struct {
	gh        *gogithub.Client
	repoOwner string
	repoName  string
}

func NewIssueService(gh *gogithub.Client, repoOwner, repoName string) *IssueService {
	return &IssueService{gh: gh, repoOwner: repoOwner, repoName: repoName}
}

// ErrAmbiguousIssue indicates that an unbound assessment has multiple matching issues.
var ErrAmbiguousIssue = errors.New("multiple issues match the CVE")

// ErrIssueAssociationConflict indicates that the calling issue differs from the assessment's issue.
var ErrIssueAssociationConflict = errors.New("assessment already has another issue")

// ErrIssueSearchIncomplete indicates that search could not establish a unique association.
var ErrIssueSearchIncomplete = errors.New("issue search results are incomplete")

type issueResolutionError struct {
	cause error
	links []string
}

func (e *issueResolutionError) Error() string { return e.cause.Error() }

func (e *issueResolutionError) Unwrap() error { return e.cause }

// CVEIDFromIssueTitle validates that the entire title is a CVE identifier.
func CVEIDFromIssueTitle(title string) (string, error) {
	if err := assessment.ValidateCVEID(title); err != nil {
		return "", fmt.Errorf("issue title must be a valid CVE ID: %w", err)
	}

	return title, nil
}

// ResolveAssessmentIssue uses the stored association or discovers a unique cve-labeled issue.
// When current is set, it is the validated calling issue and counts as a discovery candidate
// even if the search index does not contain it yet. It changes neither the assessment nor
// GitHub issues. Stored associations are never replaced on lookup failure, and closed issues
// are returned without reopening them.
func (s *IssueService) ResolveAssessmentIssue(
	ctx context.Context,
	rec *assessment.Record,
	current *gogithub.Issue,
) (*gogithub.Issue, error) {
	if err := validateRecord(rec); err != nil {
		return nil, err
	}

	if rec.Meta.IssueNumber < 0 {
		return nil, errors.New("stored issue number must not be negative")
	}

	if current != nil {
		if err := validateCandidateIssue(current, rec.ID); err != nil {
			return nil, fmt.Errorf("validating calling issue: %w", err)
		}
	}

	if s.gh == nil || strings.TrimSpace(s.repoOwner) == "" || strings.TrimSpace(s.repoName) == "" {
		return nil, errors.New("GitHub client and issue repository are required")
	}

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	if rec.Meta.IssueNumber == 0 {
		return s.discoverIssue(ctx, rec.ID, current)
	}

	issue, _, err := s.gh.Issues.Get(ctx, s.repoOwner, s.repoName, rec.Meta.IssueNumber)
	if err != nil {
		return nil, fmt.Errorf("fetching assessment issue #%d: %w", rec.Meta.IssueNumber, err)
	}

	if err = validateResolvedIssue(issue); err != nil {
		return nil, err
	}

	if issue.GetNumber() != rec.Meta.IssueNumber || issue.IsPullRequest() {
		return nil, fmt.Errorf("stored issue #%d did not resolve to that issue", rec.Meta.IssueNumber)
	}

	cveID, err := CVEIDFromIssueTitle(issue.GetTitle())
	if err != nil {
		return nil, fmt.Errorf("validating assessment issue #%d: %w", issue.GetNumber(), err)
	}

	if cveID != rec.ID {
		return nil, fmt.Errorf("assessment issue #%d identifies %s, not %s", issue.GetNumber(), cveID, rec.ID)
	}

	if err = ctx.Err(); err != nil {
		return nil, err
	}

	return issue, nil
}

func (s *IssueService) discoverIssue(
	ctx context.Context,
	cveID string,
	current *gogithub.Issue,
) (*gogithub.Issue, error) {
	const (
		issuesPerPage       = 100
		maxSearchCandidates = 1000
		maxSearchPages      = maxSearchCandidates / issuesPerPage
		maxConflictMatches  = 11
	)

	query := fmt.Sprintf("repo:%s/%s is:issue label:cve in:title %q", s.repoOwner, s.repoName, cveID)
	opts := &gogithub.SearchOptions{
		Sort: "created", Order: "asc",
		ListOptions: gogithub.ListOptions{Page: 1, PerPage: issuesPerPage},
	}

	seen := make(map[int]struct{})
	var matches []*gogithub.Issue
	total := -1
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		result, resp, err := s.gh.Search.Issues(ctx, query, opts)
		if err != nil {
			return nil, fmt.Errorf("discovering issue for %s on page %d: %w", cveID, opts.Page, err)
		}
		if result == nil || resp == nil || result.Total == nil || result.IncompleteResults == nil ||
			result.GetIncompleteResults() || result.Issues == nil || result.GetTotal() < 0 ||
			len(result.Issues) > issuesPerPage {
			return nil, ErrIssueSearchIncomplete
		}
		if total >= 0 && total != result.GetTotal() {
			return nil, ErrIssueSearchIncomplete
		}

		total = result.GetTotal()
		for _, issue := range result.Issues {
			if err = ctx.Err(); err != nil {
				return nil, err
			}

			if err = validateResolvedIssue(issue); err != nil {
				return nil, err
			}

			if _, exists := seen[issue.GetNumber()]; exists {
				return nil, fmt.Errorf("duplicate issue #%d in discovery response", issue.GetNumber())
			}

			seen[issue.GetNumber()] = struct{}{}
			if issue.IsPullRequest() || !hasCVELabel(issue) {
				continue
			}

			id, titleErr := CVEIDFromIssueTitle(issue.GetTitle())
			if titleErr != nil || id != cveID {
				continue
			}

			matches = append(matches, issue)
			if len(matches) == maxConflictMatches {
				return resolveIssueMatches(cveID, matches, false)
			}
		}

		if resp.NextPage == 0 {
			break
		}
		if opts.Page >= maxSearchPages {
			return resolveIssueMatches(cveID, matches, false)
		}
		if resp.NextPage != opts.Page+1 || len(result.Issues) == 0 || len(seen) >= total {
			return nil, ErrIssueSearchIncomplete
		}

		opts.Page = resp.NextPage
	}

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	// The search index can lag behind newly created issues, so the calling issue is added when missing.
	if current != nil && !slices.ContainsFunc(matches, func(issue *gogithub.Issue) bool {
		return issue.GetNumber() == current.GetNumber()
	}) {
		matches = append(matches, current)
	}

	return resolveIssueMatches(cveID, matches, len(seen) == total)
}

func resolveIssueMatches(cveID string, matches []*gogithub.Issue, complete bool) (*gogithub.Issue, error) {
	if len(matches) > 1 {
		qualifier := ""
		if !complete {
			qualifier = "at least "
		}

		links := make([]string, 0, len(matches))
		for _, issue := range matches {
			links = append(links, issue.GetHTMLURL())
		}

		return nil, &issueResolutionError{
			cause: fmt.Errorf("%w: found %s%d issues for %s", ErrAmbiguousIssue, qualifier, len(matches), cveID),
			links: links,
		}
	}
	if !complete {
		return nil, ErrIssueSearchIncomplete
	}
	if len(matches) == 0 {
		return nil, fmt.Errorf("discovering issue for %s: %w", cveID, ErrIssueNotFound)
	}

	return matches[0], nil
}

func hasCVELabel(issue *gogithub.Issue) bool {
	for _, label := range issue.Labels {
		if strings.EqualFold(label.GetName(), "cve") {
			return true
		}
	}

	return false
}

func validateCandidateIssue(issue *gogithub.Issue, cveID string) error {
	if err := validateResolvedIssue(issue); err != nil {
		return err
	}

	if issue.IsPullRequest() || !hasCVELabel(issue) {
		return fmt.Errorf("issue #%d must be a cve-labeled issue", issue.GetNumber())
	}

	id, err := CVEIDFromIssueTitle(issue.GetTitle())
	if err != nil {
		return err
	}

	if id != cveID {
		return fmt.Errorf("issue #%d identifies %s, not %s", issue.GetNumber(), id, cveID)
	}

	return nil
}

func validateResolvedIssue(issue *gogithub.Issue) error {
	if issue == nil || issue.GetNumber() <= 0 || strings.TrimSpace(issue.GetTitle()) == "" ||
		strings.TrimSpace(issue.GetHTMLURL()) == "" {
		return errors.New("incomplete issue metadata")
	}

	if state := issue.GetState(); state != issueStateOpen && state != issueStateClosed {
		return fmt.Errorf("invalid state %q for issue #%d", state, issue.GetNumber())
	}

	return nil
}

// ErrIssueNotFound indicates that discovery found no matching issue.
var ErrIssueNotFound = errors.New("issue not found")
