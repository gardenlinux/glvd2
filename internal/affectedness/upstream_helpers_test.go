package affectedness_test

import (
	"testing"

	"github.com/gardenlinux/glvd2/internal/affectedness"
	"github.com/gardenlinux/glvd2/internal/debsectracker"
	"github.com/gardenlinux/glvd2/internal/gardenlinux/pkgbuild"
	"github.com/gardenlinux/glvd2/internal/model/cve_v5"
	"github.com/stretchr/testify/require"
)

// cpeApplicabilityCVE builds a CVE with a single OR node bounding one vulnerable cpeMatch.
// An empty bound is omitted (start absent -> unbounded below, end absent -> unbounded above).
func cpeApplicabilityCVE(startExcluding, endExcluding string) *cve_v5.CVEV5 {
	match := cve_v5.CPEMatch{Vulnerable: true}
	match.VersionStartExcluding = startExcluding
	match.VersionEndExcluding = endExcluding

	cve := &cve_v5.CVEV5{}
	cve.Containers.CNAContainer.CPEApplicability = []cve_v5.CPEApplicabilityStatement{
		{Nodes: []cve_v5.LogicalNode{{Operator: cve_v5.OperatorOr, CPEMatch: []cve_v5.CPEMatch{match}}}},
	}

	return cve
}

// affectedCVE builds a CVE whose single affected entry carries the given default status and version items.
func affectedCVE(def cve_v5.VersionStatusType, versions ...cve_v5.Version) *cve_v5.CVEV5 {
	cve := &cve_v5.CVEV5{}
	cve.Containers.CNAContainer.Affected = []cve_v5.Affected{
		{DefaultStatus: def, Versions: versions},
	}

	return cve
}

// resolveUpstream drives the resolver down the upstream authority: Debian returns
// no entry and the source is deb-comparable, so resolution falls through.
func resolveUpstream(t *testing.T, cve *cve_v5.CVEV5) affectedness.Result {
	t.Helper()

	a := analysis(pkgbuild.ProvenanceTakenFromTesting)
	builds := fakeBuilds{analyses: map[string]pkgbuild.Analysis{"openssl\x00" + testVersion: a}}
	r := affectedness.NewResolver(
		builds,
		fakeVerdicts{verdict: debsectracker.Verdict{Reason: debsectracker.ReasonNoEntry}},
	)

	res, err := r.Resolve(t.Context(), affectedness.Request{
		CVEID:          testCVE,
		SourcePURL:     testSource,
		ShippedVersion: testVersion,
		CVE:            cve,
	})
	require.NoError(t, err)

	return res
}

// kernelForestCVE builds a bippy-shaped kernel record: an OR of overlapping
// cpeApplicability matches (shared 4.17 lower bound, staggered per-branch upper
// bounds) plus the affected.versions branch map that encodes the per-branch fixes.
func kernelForestCVE() *cve_v5.CVEV5 {
	node := cve_v5.LogicalNode{Operator: cve_v5.OperatorOr}
	for _, end := range []string{"5.15.197", "6.1.94", "6.6.34"} {
		node.CPEMatch = append(node.CPEMatch, cve_v5.CPEMatch{
			Vulnerable: true, VersionStartIncluding: "4.17", VersionEndExcluding: end,
		})
	}

	cve := &cve_v5.CVEV5{}
	cve.Containers.CNAContainer.CPEApplicability = []cve_v5.CPEApplicabilityStatement{
		{Nodes: []cve_v5.LogicalNode{node}},
	}
	cve.Containers.CNAContainer.Affected = []cve_v5.Affected{
		// A git-hash commit entry that must be dropped, not escalated.
		{DefaultStatus: cve_v5.StatusUnaffected, Versions: []cve_v5.Version{
			{Version: "a043fbab", LessThan: "92deed4a", Status: cve_v5.StatusAffected, VersionType: "git"},
		}},
		{DefaultStatus: cve_v5.StatusAffected, Versions: []cve_v5.Version{
			{Version: "4.17", Status: cve_v5.StatusAffected},
			{Version: "0", LessThan: "4.17", Status: cve_v5.StatusUnaffected, VersionType: "semver"},
			{Version: "5.15.197", LessThanOrEqual: "5.15.*", Status: cve_v5.StatusUnaffected, VersionType: "semver"},
			{Version: "6.1.94", LessThanOrEqual: "6.1.*", Status: cve_v5.StatusUnaffected, VersionType: "semver"},
			{Version: "6.6.34", LessThanOrEqual: "6.6.*", Status: cve_v5.StatusUnaffected, VersionType: "semver"},
			{
				Version:         "6.10",
				LessThanOrEqual: "*",
				Status:          cve_v5.StatusUnaffected,
				VersionType:     "original_commit_for_fix",
			},
		}},
	}

	return cve
}

// resolveKernel drives the resolver down the upstream authority for a self-built kernel:
// Debian has no entry and the built upstream version is upstreamVersion.
func resolveKernel(t *testing.T, cve *cve_v5.CVEV5, upstreamVersion string) affectedness.Result {
	t.Helper()

	const shipped = "6.6.30-1"
	a := pkgbuild.Analysis{
		PkgName:    "linux",
		Version:    shipped,
		Provenance: pkgbuild.ProvenanceBuiltFromUpstream,
		Signals:    pkgbuild.BuildSignals{UpstreamVersion: upstreamVersion},
	}
	builds := fakeBuilds{analyses: map[string]pkgbuild.Analysis{"linux\x00" + shipped: a}}
	r := affectedness.NewResolver(
		builds,
		fakeVerdicts{verdict: debsectracker.Verdict{Reason: debsectracker.ReasonNoEntry}},
	)

	res, err := r.Resolve(t.Context(), affectedness.Request{
		CVEID:          testCVE,
		SourcePURL:     "pkg:deb/debian/linux",
		ShippedVersion: shipped,
		CVE:            cve,
	})
	require.NoError(t, err)

	return res
}

// overlapBaselineUnaffectedCVE has overlapping cpeApplicability intervals and a single
// baseline-unaffected affected block with explicit affected exceptions.
// There is no baseline-affected block, so no branch-map is needed or available.
func overlapBaselineUnaffectedCVE() *cve_v5.CVEV5 {
	cve := &cve_v5.CVEV5{}
	cve.Containers.CNAContainer.Affected = []cve_v5.Affected{
		{
			DefaultStatus: cve_v5.StatusUnaffected,
			Versions: []cve_v5.Version{
				{Version: "6.6.32", LessThan: "6.6.142", Status: cve_v5.StatusAffected, VersionType: "semver"},
			},
		},
	}

	node := cve_v5.LogicalNode{Operator: cve_v5.OperatorOr, CPEMatch: []cve_v5.CPEMatch{
		{Vulnerable: true, VersionStartIncluding: "6.6.32", VersionEndExcluding: "6.6.142"},
		{Vulnerable: true, VersionStartIncluding: "6.6.32", VersionEndExcluding: "6.6.200"},
	}}

	cve.Containers.CNAContainer.CPEApplicability = []cve_v5.CPEApplicabilityStatement{
		{Nodes: []cve_v5.LogicalNode{node}},
	}

	return cve
}

// mixedBlockCVE models the two-block structure of CVE-2026-64141:
//
//	backport:  6.6.32 <= v < 6.6.142
//	mainline:  6.9 <= v, fixed at 6.6.142 (6.6), 6.12.92 (6.12), 6.18.34 (6.18), 7.1 (catch-all)
func mixedBlockCVE() *cve_v5.CVEV5 {
	cve := forestCVE(
		cve_v5.Affected{
			Vendor: "linux", Product: "linux", DefaultStatus: cve_v5.StatusUnaffected,
			Versions: []cve_v5.Version{
				{Version: "8df4bcdb0a42", LessThan: "e43cb36d4d78", Status: cve_v5.StatusAffected, VersionType: "git"},
				{Version: "6.6.32", LessThan: "6.6.142", Status: cve_v5.StatusAffected, VersionType: "semver"},
			},
		},
		cve_v5.Affected{
			Vendor: "linux", Product: "linux", DefaultStatus: cve_v5.StatusAffected,
			Versions: []cve_v5.Version{
				{Version: "6.9", Status: cve_v5.StatusAffected},
				{Version: "0", LessThan: "6.9", Status: cve_v5.StatusUnaffected, VersionType: "semver"},
				{Version: "6.6.142", LessThanOrEqual: "6.6.*", Status: cve_v5.StatusUnaffected, VersionType: "semver"},
				{Version: "6.12.92", LessThanOrEqual: "6.12.*", Status: cve_v5.StatusUnaffected, VersionType: "semver"},
				{Version: "6.18.34", LessThanOrEqual: "6.18.*", Status: cve_v5.StatusUnaffected, VersionType: "semver"},
				{
					Version:         "7.1",
					LessThanOrEqual: "*",
					Status:          cve_v5.StatusUnaffected,
					VersionType:     "original_commit_for_fix",
				},
			},
		},
	)

	node := cve_v5.LogicalNode{Operator: cve_v5.OperatorOr}
	for _, bounds := range [][2]string{
		{"6.6.32", "6.6.142"},
		{"6.9", "6.12.92"},
		{"6.9", "6.18.34"},
		{"6.9", "7.1"},
	} {
		node.CPEMatch = append(node.CPEMatch, cve_v5.CPEMatch{
			Vulnerable: true, Criteria: "cpe:2.3:o:linux:linux_kernel:*:*:*:*:*:*:*:*",
			VersionStartIncluding: bounds[0], VersionEndExcluding: bounds[1],
		})
	}
	cve.Containers.CNAContainer.CPEApplicability = []cve_v5.CPEApplicabilityStatement{
		{Nodes: []cve_v5.LogicalNode{node}},
	}

	return cve
}

// forestBlock wraps a set of versions in a defaultStatus:affected branch-map object.
func forestBlock(versions ...cve_v5.Version) cve_v5.Affected {
	return cve_v5.Affected{DefaultStatus: cve_v5.StatusAffected, Versions: versions}
}

// forestCVE builds a CVE carrying the given affected objects in the CNA container.
func forestCVE(blocks ...cve_v5.Affected) *cve_v5.CVEV5 {
	cve := &cve_v5.CVEV5{}
	cve.Containers.CNAContainer.Affected = blocks

	return cve
}

func orderedOpenBranchCVE(t *testing.T, openFirst bool) *cve_v5.CVEV5 {
	t.Helper()

	cve := openBranchCVE()
	statements := cve.Containers.CNAContainer.CPEApplicability
	require.Len(t, statements, 1)
	require.Len(t, statements[0].Nodes, 1)
	matches := statements[0].Nodes[0].CPEMatch

	// Find the open interval by its bounds rather than its fixture position.
	var openIndices []int
	for i, match := range matches {
		if match.VersionEndIncluding == "" && match.VersionEndExcluding == "" {
			openIndices = append(openIndices, i)
		}
	}
	require.Len(t, openIndices, 1, "expected exactly one open-ended CPE match")
	require.Greater(t, len(matches), 1, "expected bounded matches alongside the open-ended match")

	target := len(matches) - 1
	if openFirst {
		target = 0
	}
	openIndex := openIndices[0]
	matches[target], matches[openIndex] = matches[openIndex], matches[target]

	return cve
}

// openBranchCVE models the bounded fixes and open-ended CPE in CVE-2026-64147.
func openBranchCVE() *cve_v5.CVEV5 {
	cve := forestCVE(
		cve_v5.Affected{
			DefaultStatus: cve_v5.StatusUnaffected,
			Versions: []cve_v5.Version{
				{Version: "8df4bcdb0a42", LessThan: "e43cb36d4d78", Status: cve_v5.StatusAffected, VersionType: "git"},
				{Version: "6.6.16", LessThan: "6.6.142", Status: cve_v5.StatusAffected, VersionType: "semver"},
				{Version: "6.7.4", LessThan: "6.8", Status: cve_v5.StatusAffected, VersionType: "semver"},
			},
		},
		forestBlock(
			cve_v5.Version{Version: "6.8", Status: cve_v5.StatusAffected},
			cve_v5.Version{Version: "0", LessThan: "6.8", Status: cve_v5.StatusUnaffected, VersionType: "semver"},
			cve_v5.Version{
				Version:         "6.6.142",
				LessThanOrEqual: "6.6.*",
				Status:          cve_v5.StatusUnaffected,
				VersionType:     "semver",
			},
			cve_v5.Version{
				Version:         "6.12.92",
				LessThanOrEqual: "6.12.*",
				Status:          cve_v5.StatusUnaffected,
				VersionType:     "semver",
			},
			cve_v5.Version{
				Version:         "6.18.34",
				LessThanOrEqual: "6.18.*",
				Status:          cve_v5.StatusUnaffected,
				VersionType:     "semver",
			},
			cve_v5.Version{
				Version:         "7.0.11",
				LessThanOrEqual: "7.0.*",
				Status:          cve_v5.StatusUnaffected,
				VersionType:     "semver",
			},
			cve_v5.Version{
				Version:         "7.1",
				LessThanOrEqual: "*",
				Status:          cve_v5.StatusUnaffected,
				VersionType:     "original_commit_for_fix",
			},
		),
	)

	node := cve_v5.LogicalNode{Operator: cve_v5.OperatorOr}
	for _, bounds := range [][2]string{
		{"6.6.16", "6.6.142"},
		{"6.8", "6.12.92"},
		{"6.8", "6.18.34"},
		{"6.8", "7.0.11"},
		{"6.8", "7.1"},
		{"6.7.4", ""},
	} {
		node.CPEMatch = append(node.CPEMatch, cve_v5.CPEMatch{
			Vulnerable: true, VersionStartIncluding: bounds[0], VersionEndExcluding: bounds[1],
		})
	}
	cve.Containers.CNAContainer.CPEApplicability = []cve_v5.CPEApplicabilityStatement{
		{Nodes: []cve_v5.LogicalNode{node}},
	}

	return cve
}
