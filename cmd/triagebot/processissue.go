package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/gardenlinux/glvd2/internal/config"
	"github.com/gardenlinux/glvd2/internal/triagebot"
	"github.com/spf13/cobra"
)

func newProcessIssueCmd() *cobra.Command {
	var issueNumber int

	cmd := &cobra.Command{
		Use:   "process-issue",
		Short: "Process triage commands on a GitHub issue",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if issueNumber <= 0 {
				return errors.New("a positive --issue-number is required")
			}

			return runProcessIssue(cmd.Context(), issueNumber)
		},
	}
	cmd.Flags().IntVar(&issueNumber, "issue-number", 0, "GitHub issue for the CVE")

	return cmd
}

func runProcessIssue(ctx context.Context, issueNumber int) error {
	botUserID, err := strconv.ParseInt(os.Getenv("TRIAGE_BOT_USER_ID"), 10, 64)
	if err != nil || botUserID <= 0 {
		return errors.New("TRIAGE_BOT_USER_ID must be the App's positive numeric GitHub user ID")
	}

	gh, err := newGitHubClient()
	if err != nil {
		return err
	}

	owner, repository, ok := strings.Cut(os.Getenv("GITHUB_REPOSITORY"), "/")
	if !ok || strings.TrimSpace(owner) == "" || strings.TrimSpace(repository) == "" ||
		strings.Contains(repository, "/") {
		return errors.New("GITHUB_REPOSITORY must identify the workflow repository as owner/repo")
	}

	cfg, err := config.LoadAppConfig("config")
	if err != nil {
		return fmt.Errorf("loading triage configuration: %w", err)
	}

	s, err := triagebot.NewProcessor(gh, triagebot.ProcessorConfig{
		IssueOwner: owner, IssueRepository: repository,
		Organization: owner, SecurityTeam: os.Getenv("SECURITY_TEAM_SLUG"),
		BotUserID: botUserID,
		Assessment: triagebot.AssessmentRepoConfig{
			Owner: owner, Repository: repository, Branch: cfg.Push.Branch, BaseDir: cfg.AssessmentsDir,
		},
	})
	if err != nil {
		return fmt.Errorf("configuring triage processor: %w", err)
	}

	const processingTimeout = 10 * time.Minute
	ctx, cancel := context.WithTimeout(ctx, processingTimeout)
	defer cancel()

	return s.ProcessIssue(ctx, issueNumber)
}
