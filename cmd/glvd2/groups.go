package main

import (
	"fmt"

	"github.com/gardenlinux/glvd2/internal/config"
	"github.com/gardenlinux/glvd2/internal/publish"
)

// commitGroupName enumerates the commit groups for the artifacts we store inside the
// repository.
type commitGroupName string

const (
	commitGroupCVEList       commitGroupName = "submodule-cvelistv5"
	commitGroupDebSecTracker commitGroupName = "submodule-debian-security-tracker"
	commitGroupAssessments   commitGroupName = "assessments"
	commitGroupPkgBuild      commitGroupName = "pkgbuild"
	commitGroupSBOMAnalysis  commitGroupName = "sbom-analysis"
	commitGroupAudit         commitGroupName = "audit"
)

// createCommitGroups returns the commit groups for the artifacts, we store inside
// the repository like the assessments or audit files.
// Commit messages are not set here; they are supplied at publish time via commitMessageForGroup.
func createCommitGroups(cfg *config.AppConfig) []publish.CommitGroup {
	return []publish.CommitGroup{
		{Name: string(commitGroupCVEList), Paths: []string{cfg.CVEListV5SubRepoPath}},
		{Name: string(commitGroupDebSecTracker), Paths: []string{cfg.DebSecTrackerSubRepoPath}},
		{Name: string(commitGroupAssessments), Paths: []string{cfg.AssessmentsDir}},
		{Name: string(commitGroupPkgBuild), Paths: []string{cfg.PkgBuildStoreDir}},
		{Name: string(commitGroupSBOMAnalysis), Paths: []string{cfg.SBOMAnalysisDir}},
		{Name: string(commitGroupAudit), Paths: []string{cfg.AuditDir}},
	}
}

// commitMessageForGroup builds the commit message for a commit group by its name,
// using post-run summary counts where relevant. isLastCommit marks the last group that will
// actually commit, so the pipeline-completion marker is attached to that commit's message.
func commitMessageForGroup(name string, cfg *config.AppConfig, summary runSummary, isLastCommit bool) string {
	message := messageForGroup(name, cfg, summary)
	if isLastCommit {
		message = appendTrailer(message, cfg.LastCommitOfRunAnchor)
	}

	return message
}

func messageForGroup(name string, cfg *config.AppConfig, summary runSummary) string {
	switch commitGroupName(name) {
	case commitGroupCVEList:
		return buildSubmoduleUpdateMessage("cvelistv5")
	case commitGroupDebSecTracker:
		return buildSubmoduleUpdateMessage("debsectracker")
	case commitGroupAssessments:
		return buildAssessmentsUpdateMessage(
			summary.Created,
			summary.Updated,
			summary.Unchanged,
			cfg.BaselineCommitAnchor,
		)
	case commitGroupPkgBuild:
		return buildPkgBuildUpdateMessage()
	case commitGroupSBOMAnalysis:
		return "chore: update published SBOM analyses"
	case commitGroupAudit:
		return buildAuditUpdateMessage([]string{
			"deb_mapping_result.json",
			"deb_package_identifiers.json",
			"gl_specific_mapping.json",
			"gl_package_inventory.json",
			"vendored_inclusion.json",
			"shipped_versions_index.json",
			"flavor_inventory.json",
		})
	default:
		panic(fmt.Sprintf("no commit message builder for group %q", name))
	}
}
