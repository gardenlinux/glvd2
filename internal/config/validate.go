package config

import (
	"errors"
	"fmt"
)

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

	return errors.Join(errs...)
}
