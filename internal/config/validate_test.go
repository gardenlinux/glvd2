package config_test

import (
	"testing"
	"time"

	"github.com/gardenlinux/glvd2/internal/config"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestValidate_AcceptsValidConfig(t *testing.T) {
	t.Parallel()

	cfg := &config.AppConfig{
		SBOMAnalysisDir: "./_data/sbom-analysis",
		SBOMSanityChecks: config.SBOMSanityChecks{
			MinFlavors:                  50,
			MinSourcePackagesPerFlavor:  50,
			MinSourcePackagesPerRelease: 100,
		},
		CVEListV5SubRepoPath:     "./_submodules/cvelistV5",
		DebSecTrackerSubRepoPath: "./_submodules/debian-security-tracker",
		InternalSqliteDBPath:     "./_data/tmp/internal.sqlite",
		PkgBuildStoreDir:         "./_data/pkg-build",
		AuditDir:                 "./_data/audit",
		AssessmentsDir:           "./_data/assessments",
		BaselineCommitAnchor:     "GLVD2-Baseline: true",
		LastCommitOfRunAnchor:    "GLVD2-Last-Commit-Of-Run: true",
		GLRDReleasesURL:          "https://example.com/releases-minor.json",
		Screening:                config.Screening{EscalationWindow: 24 * time.Hour},
	}
	require.NoError(t, config.Validate(cfg))
}

func TestValidate_ValidationErrors(t *testing.T) {
	t.Parallel()

	full := config.AppConfig{
		SBOMAnalysisDir: "./_data/sbom-analysis",
		SBOMSanityChecks: config.SBOMSanityChecks{
			MinFlavors:                  50,
			MinSourcePackagesPerFlavor:  50,
			MinSourcePackagesPerRelease: 100,
		},
		CVEListV5SubRepoPath:     "./_submodules/cvelistV5",
		DebSecTrackerSubRepoPath: "./_submodules/debian-security-tracker",
		InternalSqliteDBPath:     "./_data/tmp/internal.sqlite",
		PkgBuildStoreDir:         "./_data/pkg-build",
		AuditDir:                 "./_data/audit",
		AssessmentsDir:           "./_data/assessments",
		BaselineCommitAnchor:     "GLVD2-Baseline: true",
		LastCommitOfRunAnchor:    "GLVD2-Last-Commit-Of-Run: true",
		GLRDReleasesURL:          "https://example.com/releases-minor.json",
		Screening:                config.Screening{EscalationWindow: 24 * time.Hour},
	}

	cases := []struct {
		name  string
		unset func(*config.AppConfig)
	}{
		{"missing CVEListV5SubRepoPath", func(c *config.AppConfig) { c.CVEListV5SubRepoPath = "" }},
		{"missing DebSecTrackerSubRepoPath", func(c *config.AppConfig) { c.DebSecTrackerSubRepoPath = "" }},
		{"missing InternalSqliteDBPath", func(c *config.AppConfig) { c.InternalSqliteDBPath = "" }},
		{"missing PkgBuildStoreDir", func(c *config.AppConfig) { c.PkgBuildStoreDir = "" }},
		{"missing AuditDir", func(c *config.AppConfig) { c.AuditDir = "" }},
		{"missing SBOMAnalysisDir", func(c *config.AppConfig) { c.SBOMAnalysisDir = "" }},
		{"zero flavor threshold", func(c *config.AppConfig) { c.SBOMSanityChecks.MinFlavors = 0 }},
		{
			"negative flavor source package threshold",
			func(c *config.AppConfig) { c.SBOMSanityChecks.MinSourcePackagesPerFlavor = -1 },
		},
		{
			"zero release source package threshold",
			func(c *config.AppConfig) { c.SBOMSanityChecks.MinSourcePackagesPerRelease = 0 },
		},
		{"missing AssessmentDataDir", func(c *config.AppConfig) { c.AssessmentsDir = "" }},
		{"missing BaselineCommitAnchor", func(c *config.AppConfig) { c.BaselineCommitAnchor = "" }},
		{"missing LastCommitOfRunAnchor", func(c *config.AppConfig) { c.LastCommitOfRunAnchor = "" }},
		{"missing GLRDReleasesURL", func(c *config.AppConfig) { c.GLRDReleasesURL = "" }},
		{"non-positive EscalationWindow", func(c *config.AppConfig) { c.Screening.EscalationWindow = 0 }},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			cfg := full // copy
			tc.unset(&cfg)
			assert.Error(t, config.Validate(&cfg))
		})
	}
}
