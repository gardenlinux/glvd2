package config

import (
	"errors"
	"fmt"
	"net/url"
	"regexp"
)

// issueRepositoryPattern matches a GitHub "owner/repo" name.
var issueRepositoryPattern = regexp.MustCompile(`^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$`)

// Validate checks that all required fields are non-empty.
func Validate(cfg *AppConfig) error {
	required := []struct{ value, name string }{
		{cfg.CVEListV5SubRepoPath, "cve_list_v5_sub_repo_path"},
		{cfg.DebSecTrackerSubRepoPath, "deb_sec_tracker_sub_repo_path"},
		{cfg.InternalSqliteDBPath, "internal_sqlite_db_path"},
		{cfg.PkgBuildStoreDir, "pkgbuild_store_dir"},
		{cfg.SBOMAnalysisDir, "sbom_analysis_dir"},
		{cfg.AuditDir, "audit_dir"},
		{cfg.AssessmentsDir, "assessments_dir"},
		{cfg.BaselineCommitAnchor, "baseline_commit_anchor"},
		{cfg.LastCommitOfRunAnchor, "last_commit_of_run_anchor"},
		{cfg.GLRDReleasesURL, "glrd_releases_url"},
	}
	var errs []error
	for _, f := range required {
		if f.value == "" {
			errs = append(errs, fmt.Errorf("%s is required", f.name))
		}
	}

	if cfg.Screening.EscalationWindow <= 0 {
		errs = append(
			errs,
			fmt.Errorf("screening.escalation_window must be positive, got %s", cfg.Screening.EscalationWindow),
		)
	}

	for _, threshold := range []struct {
		name  string
		value int
	}{
		{"min_flavors", cfg.SBOMSanityChecks.MinFlavors},
		{"min_source_packages_per_flavor", cfg.SBOMSanityChecks.MinSourcePackagesPerFlavor},
		{"min_source_packages_per_release", cfg.SBOMSanityChecks.MinSourcePackagesPerRelease},
	} {
		if threshold.value <= 0 {
			errs = append(errs, fmt.Errorf("sbom_sanity_checks.%s must be positive", threshold.name))
		}
	}

	// The site base URL is optional. If set, it must be usable as a prefix for links.
	if cfg.SiteBaseURL != "" {
		if err := validateSiteBaseURL(cfg.SiteBaseURL); err != nil {
			errs = append(errs, err)
		}
	}

	// The issue repository is optional. If set, it must be a GitHub "owner/repo" name.
	if cfg.IssueRepository != "" && !issueRepositoryPattern.MatchString(cfg.IssueRepository) {
		errs = append(errs, fmt.Errorf("issue_repository must be of the form owner/repo, got %q", cfg.IssueRepository))
	}

	return errors.Join(errs...)
}

func validateSiteBaseURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("site_base_url is not a valid URL: %w", err)
	}
	if (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("site_base_url must be an absolute http(s) URL, got %q", raw)
	}

	return nil
}
