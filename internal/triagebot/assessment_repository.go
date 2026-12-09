package triagebot

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"path"
	"strings"

	"github.com/gardenlinux/glvd2/internal/assessment"
	gogithub "github.com/google/go-github/v93/github"
)

// ErrAssessmentNotFound indicates that the configured assessment path or ref was not found.
var ErrAssessmentNotFound = errors.New("assessment file not found")

// ErrAssessmentConflict indicates that a conditional update must be recomputed from fresh data.
var ErrAssessmentConflict = errors.New("assessment update conflict")

// ErrAssessmentWriteUnconfirmed indicates a successful HTTP response without commit information.
// The write may have succeeded. Re-read state before confirming or retrying the operation.
var ErrAssessmentWriteUnconfirmed = errors.New("assessment write could not be confirmed")

// AssessmentRepoConfig identifies the repository branch and assessment directory.
type AssessmentRepoConfig struct {
	Owner      string
	Repository string
	Branch     string
	BaseDir    string
}

// AssessmentCommit identifies the commit returned by a successful assessment update.
type AssessmentCommit struct {
	SHA string
	URL string
}

// AssessmentRepoService reads and updates existing assessments on one configured branch.
type AssessmentRepoService struct {
	gh        *gogithub.Client
	repoOwner string
	repoName  string
	branch    string
	baseDir   string
}

func NewAssessmentRepoService(gh *gogithub.Client, cfg AssessmentRepoConfig) (*AssessmentRepoService, error) {
	if gh == nil {
		return nil, errors.New("GitHub client is required")
	}

	if strings.TrimSpace(cfg.Owner) == "" || strings.TrimSpace(cfg.Repository) == "" ||
		strings.TrimSpace(cfg.Branch) == "" {
		return nil, errors.New("assessment repository owner, name, and explicit branch are required")
	}

	if strings.TrimSpace(cfg.BaseDir) == "" || path.IsAbs(cfg.BaseDir) {
		return nil, errors.New("assessment base directory must be non-empty and repository-relative")
	}

	for segment := range strings.SplitSeq(cfg.BaseDir, "/") {
		if segment == ".." {
			return nil, errors.New("assessment base directory must not contain parent traversal")
		}
	}

	return &AssessmentRepoService{
		gh: gh, repoOwner: cfg.Owner, repoName: cfg.Repository,
		branch: cfg.Branch, baseDir: path.Clean(cfg.BaseDir),
	}, nil
}

// ReadAssessment fetches an existing assessment and its blob SHA from the configured branch.
func (s *AssessmentRepoService) ReadAssessment(ctx context.Context, cveID string) (*assessment.Record, string, error) {
	filePath, err := assessment.Path(s.baseDir, cveID)
	if err != nil {
		return nil, "", fmt.Errorf("resolving assessment path: %w", err)
	}

	file, _, resp, err := s.gh.Repositories.GetContents(ctx, s.repoOwner, s.repoName, filePath,
		&gogithub.RepositoryContentGetOptions{Ref: "refs/heads/" + s.branch})
	if err != nil {
		if resp != nil && resp.StatusCode == http.StatusNotFound {
			return nil, "", fmt.Errorf("fetching assessment %s: %w: %w", cveID, ErrAssessmentNotFound, err)
		}

		return nil, "", fmt.Errorf("fetching assessment %s: %w", cveID, err)
	}
	if file == nil || file.GetType() != "file" || strings.TrimSpace(file.GetSHA()) == "" {
		return nil, "", fmt.Errorf("assessment %s must be a file with a blob SHA", cveID)
	}

	content, err := file.GetContent()
	if err != nil {
		return nil, "", fmt.Errorf("decoding assessment %s: %w", cveID, err)
	}

	var rec assessment.Record
	if err = json.Unmarshal([]byte(content), &rec); err != nil {
		return nil, "", fmt.Errorf("parsing assessment %s: %w", cveID, err)
	}

	if rec.ID != cveID {
		return nil, "", fmt.Errorf("assessment ID %q does not match requested CVE %q", rec.ID, cveID)
	}

	return &rec, file.GetSHA(), nil
}

// WriteAssessment conditionally updates an existing file using the previously read blob SHA.
// The caller supplies the commit message and must avoid calling this for unchanged state.
// Conflicts and uncertain outcomes are returned without retrying the write.
func (s *AssessmentRepoService) WriteAssessment(
	ctx context.Context, rec *assessment.Record, sha, message string,
) (AssessmentCommit, error) {
	if err := validateRecord(rec); err != nil {
		return AssessmentCommit{}, err
	}

	if strings.TrimSpace(sha) == "" || strings.TrimSpace(message) == "" {
		return AssessmentCommit{}, errors.New("an existing blob SHA and commit message are required")
	}

	filePath, err := assessment.Path(s.baseDir, rec.ID)
	if err != nil {
		return AssessmentCommit{}, fmt.Errorf("resolving assessment path: %w", err)
	}

	data, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return AssessmentCommit{}, fmt.Errorf("encoding assessment %s: %w", rec.ID, err)
	}

	data = append(data, '\n')
	result, resp, err := s.gh.Repositories.UpdateFile(ctx, s.repoOwner, s.repoName, filePath,
		&gogithub.RepositoryContentFileOptions{
			Message: &message, Content: data, SHA: &sha, Branch: &s.branch,
		})
	if err != nil {
		if resp != nil && resp.StatusCode == http.StatusConflict {
			return AssessmentCommit{}, fmt.Errorf("updating assessment %s: %w: %w", rec.ID, ErrAssessmentConflict, err)
		}

		if responseDecodingFailed(resp, err) {
			return AssessmentCommit{}, fmt.Errorf(
				"updating assessment %s: %w: %w",
				rec.ID,
				ErrAssessmentWriteUnconfirmed,
				err,
			)
		}

		return AssessmentCommit{}, fmt.Errorf("updating assessment %s: %w", rec.ID, err)
	}
	if result == nil || strings.TrimSpace(result.GetSHA()) == "" ||
		strings.TrimSpace(result.GetHTMLURL()) == "" {
		return AssessmentCommit{}, fmt.Errorf("updating assessment %s: %w", rec.ID, ErrAssessmentWriteUnconfirmed)
	}

	return AssessmentCommit{SHA: result.GetSHA(), URL: result.GetHTMLURL()}, nil
}
