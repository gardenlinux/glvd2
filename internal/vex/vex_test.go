package vex_test

import (
	"bytes"
	"context"
	"testing"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/gardenlinux/glvd2/internal/assessment"
	"github.com/gardenlinux/glvd2/internal/gardenlinux/sbomanalysis"
	"github.com/gardenlinux/glvd2/internal/purl"
	"github.com/gardenlinux/glvd2/internal/vex"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	release = "2150.17.0"
	flavor  = "aws-gardener_prod-amd64-2150.17.0"
)

type sliceSource []assessment.Record

func (s sliceSource) Walk(_ context.Context, fn func(assessment.Record) error) error {
	for _, rec := range s {
		if err := fn(rec); err != nil {
			return err
		}
	}

	return nil
}

func analysis(flavorName string, names ...string) sbomanalysis.Analysis {
	a := sbomanalysis.Analysis{Release: release, Flavor: flavorName}
	for _, n := range names {
		a.SourcePackages = append(a.SourcePackages,
			sbomanalysis.SourcePackage{Name: n, Namespace: purl.NamespaceGardenLinux, Version: "1.0"})
	}

	return a
}

// pkgs builds a single-package decision map, keeping the test tables short.
func pkgs(name string, reason assessment.ReleaseStatusReason) map[string]assessment.ReleaseStatusReason {
	return map[string]assessment.ReleaseStatusReason{name: reason}
}

func record(id string, pkgs map[string]assessment.ReleaseStatusReason) assessment.Record {
	auto := make(map[string]assessment.PackageStatus)
	for name, reason := range pkgs {
		auto["pkg:deb/debian/"+name] = assessment.PackageStatus{Reason: reason}
	}

	return assessment.Record{
		ID: id,
		Releases: map[string]assessment.ReleaseDecision{
			release: {Auto: assessment.AutoReleaseStatus{Packages: auto}},
		},
	}
}

// Binary packages as they appear in the SBOM: libssl3 and openssl are both built from the source package openssl.
const (
	opensslPURL = "pkg:deb/gardenlinux/openssl@1.0?arch=amd64&distro=gardenlinux"
	libsslPURL  = "pkg:deb/gardenlinux/libssl3@1.0?arch=amd64&distro=gardenlinux&upstream=openssl"
	glibcPURL   = "pkg:deb/gardenlinux/libc6@1.0?arch=amd64&distro=gardenlinux&upstream=glibc"
)

func sbom() *cdx.BOM {
	deb := func(name, purlStr string) cdx.Component {
		return cdx.Component{
			Type: cdx.ComponentTypeLibrary, BOMRef: purlStr, Name: name, Version: "1.0", PackageURL: purlStr,
		}
	}

	return &cdx.BOM{Components: &[]cdx.Component{
		deb("openssl", opensslPURL), deb("libssl3", libsslPURL), deb("libc6", glibcPURL),
	}}
}

func build(t *testing.T, recs ...assessment.Record) *cdx.BOM {
	t.Helper()

	return buildWith(t, vex.Options{}, recs...)
}

func buildWith(t *testing.T, opts vex.Options, recs ...assessment.Record) *cdx.BOM {
	t.Helper()

	opts.Timestamp = "2026-01-01T00:00:00Z"
	opts.SerialNumber = "urn:uuid:test"
	bom, err := vex.Build(t.Context(), sliceSource(recs), analysis(flavor, "openssl", "glibc"), sbom(), opts)
	require.NoError(t, err)

	return bom
}

func TestBuildMapsStatusToAnalysisState(t *testing.T) {
	t.Parallel()

	bom := build(t,
		record("CVE-2024-0001", pkgs("openssl", assessment.ReleaseReasonVersionVulnerable)),
		record("CVE-2024-0002", pkgs("openssl", assessment.ReleaseReasonVersionFixed)),
		record("CVE-2024-0003", pkgs("openssl", assessment.ReleaseReasonDeclaredNotAffected)),
		record("CVE-2024-0004", pkgs("openssl", assessment.ReleaseReasonUnknownEscalated)),
	)

	got := map[string]cdx.ImpactAnalysisState{}
	for _, v := range *bom.Vulnerabilities {
		got[v.ID] = v.Analysis.State
	}
	assert.Equal(t, map[string]cdx.ImpactAnalysisState{
		"CVE-2024-0001": cdx.IASExploitable,
		"CVE-2024-0002": cdx.IASResolved,
		"CVE-2024-0003": cdx.IASNotAffected,
		"CVE-2024-0004": cdx.IASInTriage,
	}, got)
}

func TestBuildSkipsCVEsOutsideFlavor(t *testing.T) {
	t.Parallel()

	notInFlavor := record("CVE-2024-0001", pkgs("curl", assessment.ReleaseReasonVersionVulnerable))
	notShipped := record("CVE-2024-0002", pkgs("openssl", assessment.ReleaseReasonPackageNotShipped))
	otherRelease := record("CVE-2024-0003", pkgs("openssl", assessment.ReleaseReasonVersionVulnerable))
	otherRelease.Releases = map[string]assessment.ReleaseDecision{"1877.30": otherRelease.Releases[release]}
	inFlavor := record("CVE-2024-0004", pkgs("openssl", assessment.ReleaseReasonVersionVulnerable))

	bom := build(t, notInFlavor, notShipped, otherRelease, inFlavor)

	require.Len(t, *bom.Vulnerabilities, 1)
	assert.Equal(t, "CVE-2024-0004", (*bom.Vulnerabilities)[0].ID)
}

func TestBuildSortsNumericallyAndReferencesComponents(t *testing.T) {
	t.Parallel()

	vulnerable := pkgs("openssl", assessment.ReleaseReasonVersionVulnerable)
	bom := build(t, record("CVE-2024-10000", vulnerable), record("CVE-2024-999", vulnerable))

	vulns := *bom.Vulnerabilities
	require.Len(t, vulns, 2)
	assert.Equal(t, "CVE-2024-999", vulns[0].ID)
	assert.Equal(t, "CVE-2024-10000", vulns[1].ID)

	refs := map[string]bool{}
	for _, c := range *bom.Components {
		refs[c.BOMRef] = true
	}
	for _, affected := range *vulns[0].Affects {
		assert.True(t, refs[affected.Ref], "affects ref %q must be a component", affected.Ref)
		assert.Equal(t, cdx.VulnerabilityStatusAffected, (*affected.Range)[0].Status)
	}
}

func TestBuildUsesSBOMPURLsForAllBinaryPackagesOfASource(t *testing.T) {
	t.Parallel()

	bom := build(t, record("CVE-2024-0001", pkgs("openssl", assessment.ReleaseReasonVersionVulnerable)))

	components := make([]string, 0, len(*bom.Components))
	for _, c := range *bom.Components {
		components = append(components, c.PackageURL)
	}
	assert.ElementsMatch(t, []string{opensslPURL, libsslPURL, glibcPURL}, components)

	affected := make([]string, 0, 2)
	for _, a := range *(*bom.Vulnerabilities)[0].Affects {
		affected = append(affected, a.Ref)
	}
	assert.ElementsMatch(t, []string{opensslPURL, libsslPURL}, affected)
}

func TestWriteProducesSpec16JSON(t *testing.T) {
	t.Parallel()

	var buf bytes.Buffer
	require.NoError(t, vex.Write(&buf, build(t)))
	assert.Contains(t, buf.String(), `"specVersion": "1.6"`)
}

func TestFlavorCollector(t *testing.T) {
	t.Parallel()

	c := vex.NewFlavorCollector("b")
	require.NoError(t, c.AddAnalysis(analysis("a")))
	_, err := c.Analysis()
	require.ErrorContains(t, err, "available flavors: a")

	require.NoError(t, c.AddAnalysis(analysis("b")))
	got, err := c.Analysis()
	require.NoError(t, err)
	assert.Equal(t, "b", got.Flavor)

	require.Error(t, c.MissingSBOMSet(t.Context(), release))
}

func TestBuildWritesPropertiesOnlyWhenDataIsPresent(t *testing.T) {
	t.Parallel()

	vulnerable := pkgs("openssl", assessment.ReleaseReasonVersionVulnerable)
	withIssue := record("CVE-2024-0001", vulnerable)
	withIssue.Meta.IssueNumber = 42
	withoutIssue := record("CVE-2024-0002", vulnerable)

	tests := []struct {
		name string
		opts vex.Options
		rec  assessment.Record
		want []cdx.Property
	}{
		{"nothing configured, no issue", vex.Options{}, withoutIssue, nil},
		{
			"issue but no repository configured",
			vex.Options{},
			withIssue,
			nil,
		},
		{
			"issue with custom repository",
			vex.Options{IssueRepository: "acme/triage"},
			withIssue,
			[]cdx.Property{{Name: "github-issue-url", Value: "https://github.com/acme/triage/issues/42"}},
		},
		{
			"issue only",
			vex.Options{IssueRepository: "gardenlinux/glvd2"},
			withIssue,
			[]cdx.Property{{Name: "github-issue-url", Value: "https://github.com/gardenlinux/glvd2/issues/42"}},
		},
		{
			"base url only",
			vex.Options{SiteBaseURL: "https://glvd.example.org"},
			withoutIssue,
			[]cdx.Property{{Name: "glvd2-backlink", Value: "https://glvd.example.org/cves/CVE-2024-0002/index.html"}},
		},
		{
			"trailing slash is not doubled",
			vex.Options{SiteBaseURL: "https://glvd.example.org/glvd/"},
			withoutIssue,
			[]cdx.Property{
				{Name: "glvd2-backlink", Value: "https://glvd.example.org/glvd/cves/CVE-2024-0002/index.html"},
			},
		},
		{
			"both",
			vex.Options{SiteBaseURL: "https://glvd.example.org", IssueRepository: "gardenlinux/glvd2"},
			withIssue,
			[]cdx.Property{
				{Name: "github-issue-url", Value: "https://github.com/gardenlinux/glvd2/issues/42"},
				{Name: "glvd2-backlink", Value: "https://glvd.example.org/cves/CVE-2024-0001/index.html"},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			bom := buildWith(t, tt.opts, tt.rec)
			require.Len(t, *bom.Vulnerabilities, 1)

			got := (*bom.Vulnerabilities)[0].Properties
			if tt.want == nil {
				assert.Nil(t, got, "no properties must be written without data")

				return
			}
			require.NotNil(t, got)
			assert.Equal(t, tt.want, *got)
		})
	}
}
