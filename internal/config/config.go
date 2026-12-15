package config

import (
	"fmt"
	"time"

	"github.com/spf13/viper"
)

// Committer holds optional git identity fields used when creating commits.
type Committer struct {
	Name  string `mapstructure:"name"`
	Email string `mapstructure:"email"`
}

// Push holds the git remote and branch used by publisher.
type Push struct {
	Remote string `mapstructure:"remote"`
	Branch string `mapstructure:"branch"`
}

// Screening holds tunables for the CVE relevance screening stage.
type Screening struct {
	// EscalationWindow is how long an undecided CVE waits before it escalates to human triage.
	EscalationWindow time.Duration `mapstructure:"escalation_window"`
}

// defaultEscalationWindow is the wait before an undecided CVE escalates to human triage.
const defaultEscalationWindow = 24 * time.Hour

const (
	defaultMinSBOMFlavors                  = 50
	defaultMinSBOMSourcePackagesPerFlavor  = 50
	defaultMinSBOMSourcePackagesPerRelease = 100
)

// SBOMSanityChecks holds plausibility floors for releases with published SBOMs.
type SBOMSanityChecks struct {
	MinFlavors                  int `mapstructure:"min_flavors"`
	MinSourcePackagesPerFlavor  int `mapstructure:"min_source_packages_per_flavor"`
	MinSourcePackagesPerRelease int `mapstructure:"min_source_packages_per_release"`
}

type AppConfig struct {
	CVEListV5SubRepoPath     string           `mapstructure:"cve_list_v5_sub_repo_path"`
	DebSecTrackerSubRepoPath string           `mapstructure:"deb_sec_tracker_sub_repo_path"`
	InternalSqliteDBPath     string           `mapstructure:"internal_sqlite_db_path"`
	PkgBuildStoreDir         string           `mapstructure:"pkgbuild_store_dir"`
	SBOMAnalysisDir          string           `mapstructure:"sbom_analysis_dir"`
	SBOMSanityChecks         SBOMSanityChecks `mapstructure:"sbom_sanity_checks"`
	AuditDir                 string           `mapstructure:"audit_dir"`
	AssessmentsDir           string           `mapstructure:"assessments_dir"`
	BaselineCommitAnchor     string           `mapstructure:"baseline_commit_anchor"`
	LastCommitOfRunAnchor    string           `mapstructure:"last_commit_of_run_anchor"`
	GLRDReleasesURL          string           `mapstructure:"glrd_releases_url"`
	SiteOutDir               string           `mapstructure:"site_out_dir"`
	SiteBaseURL              string           `mapstructure:"site_base_url"`
	IssueRepository          string           `mapstructure:"issue_repository"`
	Screening                Screening        `mapstructure:"screening"`
	Push                     Push             `mapstructure:"push"`
	Committer                Committer        `mapstructure:"committer"`
}

// LoadAppConfig loads the configuration from the given directory.
func LoadAppConfig(configDir string) (*AppConfig, error) {
	v := viper.New()
	v.AddConfigPath(configDir)
	v.SetConfigName("default")
	v.SetConfigType("yaml")

	v.SetDefault("cve_list_v5_sub_repo_path", "./_submodules/cvelistV5")
	v.SetDefault("deb_sec_tracker_sub_repo_path", "./_submodules/debian-security-tracker")
	v.SetDefault("internal_sqlite_db_path", "./_data/tmp/internal.sqlite")
	v.SetDefault("pkgbuild_store_dir", "./_data/pkg-build")
	v.SetDefault("sbom_analysis_dir", "./_data/sbom-analysis")
	v.SetDefault("sbom_sanity_checks.min_flavors", defaultMinSBOMFlavors)
	v.SetDefault("sbom_sanity_checks.min_source_packages_per_flavor", defaultMinSBOMSourcePackagesPerFlavor)
	v.SetDefault("sbom_sanity_checks.min_source_packages_per_release", defaultMinSBOMSourcePackagesPerRelease)
	v.SetDefault("audit_dir", "./_data/audit")
	v.SetDefault("assessments_dir", "./_data/assessments")
	v.SetDefault("baseline_commit_anchor", "GLVD2-Baseline: true")
	v.SetDefault("last_commit_of_run_anchor", "GLVD2-Last-Commit-Of-Run: true")
	v.SetDefault("glrd_releases_url", "https://gardenlinux-glrd.s3.eu-central-1.amazonaws.com/releases-minor.json")
	v.SetDefault("site_out_dir", "./_data/site")
	v.SetDefault("site_base_url", "")
	v.SetDefault("issue_repository", "gardenlinux/glvd2")
	v.SetDefault("screening.escalation_window", defaultEscalationWindow.String())
	v.SetDefault("push.remote", "origin")
	v.SetDefault("push.branch", "main")
	v.SetDefault("committer.name", "")
	v.SetDefault("committer.email", "")

	if err := v.ReadInConfig(); err != nil {
		return nil, fmt.Errorf("reading config: %w", err)
	}

	var cfg AppConfig
	if err := v.Unmarshal(&cfg); err != nil {
		return nil, fmt.Errorf("unmarshalling config: %w", err)
	}

	if err := Validate(&cfg); err != nil {
		return nil, fmt.Errorf("invalid config: %w", err)
	}

	return &cfg, nil
}
