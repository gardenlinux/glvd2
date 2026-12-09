package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	gogithub "github.com/google/go-github/v93/github"
	"github.com/spf13/cobra"
)

func newGitHubClient() (*gogithub.Client, error) {
	token := strings.TrimSpace(os.Getenv("GH_TOKEN"))
	if token == "" {
		return nil, errors.New("GH_TOKEN must contain the workflow's GitHub App installation token")
	}

	const requestTimeout = 30 * time.Second
	client, err := gogithub.NewClient(
		gogithub.WithHTTPClient(&http.Client{Timeout: requestTimeout}),
		gogithub.WithAuthToken(token),
	)
	if err != nil {
		return nil, fmt.Errorf("creating GitHub client: %w", err)
	}

	return client, nil
}

func newRootCmd() *cobra.Command {
	root := &cobra.Command{
		Use:           "glvd2-triagebot",
		Short:         "Process Garden Linux vulnerability triage issues",
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	root.AddCommand(newProcessIssueCmd())

	return root
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)

	err := newRootCmd().ExecuteContext(ctx)
	stop()
	if err != nil {
		slog.Error("triagebot failed", slog.Any("error", err))
		os.Exit(1)
	}
}
