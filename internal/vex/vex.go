package vex

import (
	"context"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/gardenlinux/glvd2/internal/assessment"
	"github.com/gardenlinux/glvd2/internal/gardenlinux/flavorinventory"
	"github.com/gardenlinux/glvd2/internal/gardenlinux/packages"
	"github.com/gardenlinux/glvd2/internal/gardenlinux/sbomanalysis"
	"github.com/gardenlinux/glvd2/internal/presentation"
	"github.com/gardenlinux/glvd2/internal/purl"
)

// Options carries the values that differ per run, so Build itself stays deterministic.
type Options struct {
	// Timestamp is the BOM creation time in RFC 3339 format.
	Timestamp string
	// SerialNumber is the BOM serial number, e.g. "urn:uuid:...".
	SerialNumber string
	// SiteBaseURL is the public base URL of the rendered site. Without it, no backlinks are written.
	SiteBaseURL string
	// IssueRepository is the GitHub "owner/repo" CVE issues are filed in. Without it, no issue links are written.
	IssueRepository string
}

// Build creates the VEX document for the flavor of the given analysis.
// sbom is the flavor's published SBOM: components are identified by the PURLs found there.
// Only CVEs that have at least one contributing source package in the flavor are listed.
func Build(
	ctx context.Context,
	src presentation.RecordWalker,
	analysis sbomanalysis.Analysis,
	sbom *cdx.BOM,
	opts Options,
) (*cdx.BOM, error) {
	// The inventory provides the same flavor membership logic the site uses.
	acc := flavorinventory.NewAccumulator()
	if err := acc.AddAnalysis(analysis); err != nil {
		return nil, fmt.Errorf("building flavor inventory: %w", err)
	}
	inv := acc.Result()

	components, refs, err := buildComponents(sbom)
	if err != nil {
		return nil, err
	}

	var vulns []cdx.Vulnerability
	err = src.Walk(ctx, func(rec assessment.Record) error {
		vuln, ok, vulnErr := buildVulnerability(
			rec,
			analysis.Release,
			analysis.Flavor,
			inv,
			refs,
			opts.SiteBaseURL,
			opts.IssueRepository,
		)
		if vulnErr != nil {
			return fmt.Errorf("%s: %w", rec.ID, vulnErr)
		}
		if ok {
			vulns = append(vulns, vuln)
		}

		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("walking assessments: %w", err)
	}

	// The store walks in path order, which is not numeric CVE order.
	slices.SortFunc(vulns, func(a, b cdx.Vulnerability) int { return compareCVEIDs(a.ID, b.ID) })

	bom := cdx.NewBOM()
	bom.SerialNumber = opts.SerialNumber
	bom.Metadata = &cdx.Metadata{
		Timestamp: opts.Timestamp,
		Component: &cdx.Component{
			Type:    cdx.ComponentTypeOS,
			BOMRef:  analysis.Flavor,
			Name:    analysis.Flavor,
			Version: analysis.Release,
		},
	}
	bom.Components = &components
	bom.Vulnerabilities = &vulns

	return bom, nil
}

// Write encodes the document as indented CycloneDX 1.6 JSON.
func Write(w io.Writer, bom *cdx.BOM) error {
	enc := cdx.NewBOMEncoder(w, cdx.BOMFileFormatJSON)
	enc.SetPretty(true)

	return enc.EncodeVersion(bom, cdx.SpecVersion1_6)
}

// componentRef is how an SBOM component is referenced from a vulnerability.
type componentRef struct {
	ref     string
	version string
}

// buildComponents lists the deb components of the flavor's SBOM with their SBOM PURLs and
// indexes them by the identity PURL of their source package, because assessments are per source package.
// The index tolerates the debian/gardenlinux namespace variants used in assessment keys.
func buildComponents(sbom *cdx.BOM) ([]cdx.Component, purl.VariantMap[[]componentRef], error) {
	debs, err := packages.DebComponentsFromSBOM(sbom)
	if err != nil {
		return nil, nil, fmt.Errorf("reading SBOM components: %w", err)
	}

	components := make([]cdx.Component, 0, len(debs))
	refs := make(purl.VariantMap[[]componentRef])
	seen := make(map[string]bool, len(debs))

	for _, deb := range debs {
		// The PURL is the component's identity, so a repeated PURL is the same component.
		if seen[deb.Component.PackageURL] {
			continue
		}
		seen[deb.Component.PackageURL] = true

		identity, identityErr := deb.Package.IdentityPURL()
		if identityErr != nil {
			return nil, nil, identityErr
		}

		components = append(components, cdx.Component{
			Type:       cdx.ComponentTypeLibrary,
			BOMRef:     deb.Component.PackageURL,
			Name:       deb.Component.Name,
			Version:    deb.Component.Version,
			PackageURL: deb.Component.PackageURL,
		})
		refs[identity] = append(
			refs[identity],
			componentRef{ref: deb.Component.PackageURL, version: deb.Component.Version},
		)
	}

	slices.SortFunc(components, func(a, b cdx.Component) int { return strings.Compare(a.BOMRef, b.BOMRef) })

	return components, refs, nil
}

// buildVulnerability projects one record into the flavor. It reports false if the CVE does not concern the flavor.
func buildVulnerability(
	rec assessment.Record,
	release, flavor string,
	inv flavorinventory.Inventory,
	refs purl.VariantMap[[]componentRef],
	siteBaseURL, issueRepository string,
) (cdx.Vulnerability, bool, error) {
	if rec.Upstream.State == assessment.CVEStateRejected {
		return cdx.Vulnerability{}, false, nil
	}

	rd, ok := rec.Releases[release]
	if !ok {
		return cdx.Vulnerability{}, false, nil
	}

	scoped, err := presentation.ScopeDecisionToFlavor(rd, release, flavor, inv)
	if err != nil {
		return cdx.Vulnerability{}, false, err
	}

	keys := presentation.ContributingSourcePackages(scoped)
	if len(keys) == 0 {
		return cdx.Vulnerability{}, false, nil
	}

	reasons := scoped.EffectiveReasons()
	affects := make([]cdx.Affects, 0, len(keys))
	details := make([]string, 0, len(keys))
	for _, key := range keys {
		comps, found, getErr := refs.Get(key)
		if getErr != nil {
			return cdx.Vulnerability{}, false, getErr
		}
		if !found {
			return cdx.Vulnerability{}, false, fmt.Errorf("package %s is not a component of flavor %s", key, flavor)
		}

		// A source package can be built into several binary packages; each one is affected.
		reason := reasons[key]
		for _, comp := range comps {
			affects = append(affects, cdx.Affects{
				Ref: comp.ref,
				Range: &[]cdx.AffectedVersions{
					{Version: comp.version, Status: versionStatus(reason.Status())},
				},
			})
		}
		details = append(details, packageDetail(key, reason, scoped))
	}

	vuln := cdx.Vulnerability{
		ID: rec.ID,
		Source: &cdx.Source{
			Name: "CVE.org",
			URL:  "https://www.cve.org/CVERecord?id=" + rec.ID,
		},
		Description: rec.Upstream.Description,
		Ratings:     ratings(rec.Upstream),
		Analysis: &cdx.VulnerabilityAnalysis{
			State:  analysisState(scoped.CompositeStatus()),
			Detail: strings.Join(details, "\n"),
		},
		Affects:    &affects,
		Properties: properties(rec, siteBaseURL, issueRepository),
	}
	if !rec.Upstream.PublishedAt.IsZero() {
		vuln.Published = rec.Upstream.PublishedAt.UTC().Format("2006-01-02T15:04:05Z")
	}

	return vuln, true, nil
}

// Property names, see examples/vex-example.jsonc.
const (
	propertyIssueURL = "github-issue-url"
	propertyBacklink = "glvd2-backlink"
)

// properties returns the optional links of a record. A property is only written if its data is present,
// and nil is returned if there is none.
func properties(rec assessment.Record, siteBaseURL, issueRepository string) *[]cdx.Property {
	var props []cdx.Property

	if rec.Meta.IssueNumber > 0 && issueRepository != "" {
		props = append(props, cdx.Property{
			Name:  propertyIssueURL,
			Value: "https://github.com/" + issueRepository + "/issues/" + strconv.Itoa(rec.Meta.IssueNumber),
		})
	}

	if link := backlink(siteBaseURL, presentation.SiteURLs{}.CVE, rec.ID); link != "" {
		props = append(props, cdx.Property{Name: propertyBacklink, Value: link})
	}

	if len(props) == 0 {
		return nil
	}

	return &props
}

// backlink joins the site base URL and the site-relative path of a page.
// It returns "" if there is no base URL or no path, so no empty or partial link is written.
func backlink(siteBaseURL string, path func(string) (string, error), id string) string {
	relative, err := path(id)
	if err != nil || relative == "" || siteBaseURL == "" {
		return ""
	}

	return strings.TrimRight(siteBaseURL, "/") + "/" + strings.TrimLeft(relative, "/")
}

// analysisState maps the composite release status to the CycloneDX analysis state.
// not_affected carries no justification, because the CycloneDX enum has no equivalent
// for "declared not vulnerable by the authority"; the detail explains it instead.
func analysisState(s assessment.ReleaseStatus) cdx.ImpactAnalysisState {
	switch s {
	case assessment.ReleaseStatusAffected:
		return cdx.IASExploitable
	case assessment.ReleaseStatusFixed:
		return cdx.IASResolved
	case assessment.ReleaseStatusNotAffected:
		return cdx.IASNotAffected
	case assessment.ReleaseStatusUnknown:
		return cdx.IASInTriage
	}

	return cdx.IASInTriage
}

// versionStatus maps a per-package status to the status of the shipped version.
func versionStatus(s assessment.ReleaseStatus) cdx.VulnerabilityStatus {
	switch s {
	case assessment.ReleaseStatusAffected:
		return cdx.VulnerabilityStatusAffected
	case assessment.ReleaseStatusFixed, assessment.ReleaseStatusNotAffected:
		return cdx.VulnerabilityStatusNotAffected
	case assessment.ReleaseStatusUnknown:
		return cdx.VulnerabilityStatusUnknown
	}

	return cdx.VulnerabilityStatusUnknown
}

// packageDetail explains one package's decision in a single line.
func packageDetail(key string, reason assessment.ReleaseStatusReason, rd assessment.ReleaseDecision) string {
	line := key + ": " + string(reason)

	if override, ok := rd.ActiveOverrides()[key]; ok {
		line += " (manual decision"
		if override.Justification != "" {
			line += ": " + override.Justification
		}

		return line + ")"
	}

	status := rd.Auto.Packages[key]
	if status.Authority != "" {
		line += " (" + status.Authority + ")"
	}
	if status.BasisWhy != "" {
		line += ": " + status.BasisWhy
	}

	return line
}

// ratings converts the CVSS scores of the record.
func ratings(up assessment.UpstreamData) *[]cdx.VulnerabilityRating {
	var out []cdx.VulnerabilityRating

	if up.CVSSv3 != nil {
		method := cdx.ScoringMethodCVSSv3
		if strings.HasPrefix(up.CVSSv3.Vector, "CVSS:3.1") {
			method = cdx.ScoringMethodCVSSv31
		}
		out = append(out, rating(*up.CVSSv3, method))
	}
	if up.CVSSv4 != nil {
		out = append(out, rating(*up.CVSSv4, cdx.ScoringMethodCVSSv4))
	}

	if len(out) == 0 {
		return nil
	}

	return &out
}

func rating(score assessment.CVSSScore, method cdx.ScoringMethod) cdx.VulnerabilityRating {
	return cdx.VulnerabilityRating{
		Source:   &cdx.Source{Name: "CVEListV5"},
		Score:    &score.Score,
		Severity: severity(score.Score),
		Method:   method,
		Vector:   score.Vector,
	}
}

// CVSS v3 and v4 qualitative severity thresholds.
const (
	thresholdCritical = 9.0
	thresholdHigh     = 7.0
	thresholdMedium   = 4.0
)

// cveIDParts is the number of dash separated parts of a CVE ID: CVE, year, number.
const cveIDParts = 3

// severity uses the qualitative rating scale shared by CVSS v3 and v4.
func severity(score float64) cdx.Severity {
	switch {
	case score >= thresholdCritical:
		return cdx.SeverityCritical
	case score >= thresholdHigh:
		return cdx.SeverityHigh
	case score >= thresholdMedium:
		return cdx.SeverityMedium
	case score > 0:
		return cdx.SeverityLow
	default:
		return cdx.SeverityNone
	}
}

// compareCVEIDs orders CVE-<year>-<number> identifiers numerically, falling back to string order.
func compareCVEIDs(a, b string) int {
	ay, an, okA := splitCVEID(a)
	by, bn, okB := splitCVEID(b)
	if !okA || !okB {
		return strings.Compare(a, b)
	}
	if ay != by {
		return ay - by
	}

	return an - bn
}

func splitCVEID(id string) (int, int, bool) {
	parts := strings.Split(id, "-")
	if len(parts) != cveIDParts {
		return 0, 0, false
	}

	year, errY := strconv.Atoi(parts[1])
	number, errN := strconv.Atoi(parts[2])

	return year, number, errY == nil && errN == nil
}
