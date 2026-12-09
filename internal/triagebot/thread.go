package triagebot

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"

	gogithub "github.com/google/go-github/v93/github"
)

const (
	commentsPerPage = 100
	botUserType     = "Bot"
	humanUserType   = "User"
)

// ReadOutstandingComments fetches the complete thread and excludes handled comments
// and bot-authored messages. botUserID is the App's numeric user ID, not its App ID.
// Ordinary human discussion is retained for the batch parser to ignore.
func (s *IssueService) ReadOutstandingComments(
	ctx context.Context,
	issueNumber int,
	botUserID int64,
) ([]Comment, error) {
	if issueNumber <= 0 || botUserID <= 0 {
		return nil, errors.New("a positive issue number and App bot-user ID are required")
	}

	if s.gh == nil || strings.TrimSpace(s.repoOwner) == "" || strings.TrimSpace(s.repoName) == "" {
		return nil, errors.New("GitHub client and issue repository are required")
	}

	opts := &gogithub.IssueListCommentsOptions{
		Sort:        new("created"),
		Direction:   new("asc"),
		ListOptions: gogithub.ListOptions{Page: 1, PerPage: commentsPerPage},
	}
	handled := make(map[int64]struct{})
	seen := make(map[int64]struct{})
	var humanComments []Comment

	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		comments, resp, err := s.gh.Issues.ListComments(ctx, s.repoOwner, s.repoName, issueNumber, opts)
		if err != nil {
			return nil, fmt.Errorf("reading issue %d comments on page %d: %w", issueNumber, opts.Page, err)
		}
		if comments == nil || resp == nil {
			return nil, fmt.Errorf("incomplete comment response for issue %d on page %d", issueNumber, opts.Page)
		}

		for _, comment := range comments {
			if err = ctx.Err(); err != nil {
				return nil, err
			}

			if err = validateThreadComment(comment); err != nil {
				return nil, err
			}

			if _, exists := seen[comment.GetID()]; exists {
				return nil, fmt.Errorf("duplicate comment ID %d in issue thread", comment.GetID())
			}

			seen[comment.GetID()] = struct{}{}
			switch comment.User.GetType() {
			case botUserType:
				ids, ackErr := trustedAcknowledgementIDs(comment, botUserID)
				if ackErr != nil {
					return nil, ackErr
				}

				for _, id := range ids {
					handled[id] = struct{}{}
				}

				continue
			case humanUserType:
			default:
				// Mannequins and other author types cannot be authorized, so they never issue commands.
				slog.DebugContext(ctx, "ignoring comment from unsupported author type",
					slog.Int64("comment", comment.GetID()), slog.String("type", comment.User.GetType()))

				continue
			}

			humanComments = append(humanComments, Comment{
				ID:        comment.GetID(),
				Author:    comment.User.GetLogin(),
				CreatedAt: comment.CreatedAt.Time,
				Body:      comment.GetBody(),
			})
		}

		if resp.NextPage == 0 {
			break
		}
		if resp.NextPage <= opts.Page {
			return nil, fmt.Errorf("comment pagination did not advance beyond page %d", opts.Page)
		}

		opts.Page = resp.NextPage
	}

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	var outstanding []Comment

	for _, comment := range humanComments {
		if _, acknowledged := handled[comment.ID]; !acknowledged {
			outstanding = append(outstanding, comment)
		}
	}

	return outstanding, nil
}

func trustedAcknowledgementIDs(comment *gogithub.IssueComment, botUserID int64) ([]int64, error) {
	if comment.User.GetType() != botUserType || comment.User.GetID() != botUserID {
		return nil, nil
	}

	ids, err := ParseAcknowledgement(comment.GetBody())
	if err != nil {
		return nil, fmt.Errorf("reading App acknowledgement in comment %d: %w", comment.GetID(), err)
	}

	return ids, nil
}

func validateThreadComment(comment *gogithub.IssueComment) error {
	if comment == nil {
		return errors.New("null comment in issue thread")
	}

	if comment.GetID() <= 0 || comment.User == nil || comment.User.GetID() <= 0 ||
		strings.TrimSpace(comment.User.GetLogin()) == "" || comment.CreatedAt == nil ||
		comment.CreatedAt.IsZero() || comment.Body == nil {
		return fmt.Errorf("incomplete comment metadata for comment %d", comment.GetID())
	}

	if strings.TrimSpace(comment.User.GetType()) == "" {
		return fmt.Errorf("missing author type for comment %d", comment.GetID())
	}

	return nil
}
