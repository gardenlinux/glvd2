package presentation

import (
	"fmt"
	"maps"
	"slices"

	"github.com/gardenlinux/glvd2/internal/assessment"
)

type cvePageData struct {
	commonData

	ID                   string
	State                string
	Rejected             bool
	PublishedAt          string
	FirstSeenAt          string
	Description          string
	CVSSv3               string
	CVSSv4               string
	CWEs                 []string
	References           []string
	RelevanceExplanation string
	Screening            cveScreening
	Releases             []cveReleaseRow
	AffectednessSummary  cveAffectednessSummary
	ExternalSources      []externalLink
}

// cveScreening shows the automated, manual, and effective screening decisions separately.
type cveScreening struct {
	AutoStatus          string
	AutoReason          string
	AutoMatched         []packageLink
	DebianNotForUs      bool
	DebianPackages      []packageLink
	ManualStatus        string
	ManualJustification string
	ManualPackages      []packageLink
	EffectiveStatus     string
	EffectiveSource     string
	EffectiveTargets    []packageLink
	Superseded          []packageLink
	// Disagreement means the manual decision contradicts the automated evidence.
	Disagreement          bool
	RelevanceDisagreement bool
	PackageDisagreement   bool
	DismissedDisagreement bool
	// ReviewOpen means evidence changed under the manual decision and awaits human review.
	ReviewOpen bool
}

type cveReleaseRow struct {
	Version          string
	ReleaseURL       string
	Historical       bool
	Affectedness     string
	Explanation      string
	NeedsReview      bool
	Sources          []packageLink
	FlavorsAvailable bool
	Flavors          []cveFlavorRow
	Packages         []packageRow
	// InactiveOverrides are preserved manual decisions that do not contribute to the result.
	InactiveOverrides []packageRow
}

type cveFlavorRow struct {
	Name         string
	URL          string
	ScopeStatus  string
	Affectedness string
}

type packageRow struct {
	Source          string
	Name            string
	URL             string
	IsManual        bool
	Status          string
	Reason          string
	Basis           string
	BasisWhy        string
	ShippedVersion  string
	VulnerableRange string
	Authority       string
	Provenance      provenanceView
	Vendored        bool
	Component       string
	Justification   string
}

func (rr *renderRun) writeCVEPage(rec assessment.Record) error {
	cveURL, err := rr.r.urls.CVE(rec.ID)
	if err != nil {
		return err
	}

	packageURLs, err := rr.cvePackageURLs(rec)
	if err != nil {
		return err
	}

	releases, err := rr.buildCVEReleaseRows(rec, packageURLs)
	if err != nil {
		return err
	}

	screening, err := buildCVEScreening(rec.Screening, rec.Meta.ScreeningReview, packageURLs)
	if err != nil {
		return err
	}

	data := cvePageData{
		commonData: commonData{
			Title:   rec.ID,
			Section: cvesSection,
			Breadcrumbs: []breadcrumb{
				{Label: cvesLabel, URL: rr.r.urls.CVEs()},
				{Label: rec.ID, URL: cveURL},
			},
		},
		ID:                   rec.ID,
		State:                string(rec.Upstream.State),
		Rejected:             rec.Upstream.State == assessment.CVEStateRejected,
		Description:          rec.Upstream.Description,
		CWEs:                 rec.Upstream.CWEs,
		References:           rec.Upstream.References,
		RelevanceExplanation: relevanceExplanation(rec),
		Screening:            screening,
		Releases:             releases,
		AffectednessSummary:  buildCVEAffectednessSummary(releases),
		ExternalSources:      cveExternalSources(rec.ID),
	}

	if !rec.Upstream.PublishedAt.IsZero() {
		data.PublishedAt = rec.Upstream.PublishedAt.Format(dateFormat)
	}

	data.FirstSeenAt = formatDate(rec.Meta.FirstSeenAt)

	if v := rec.Upstream.CVSSv3; v != nil {
		data.CVSSv3 = fmt.Sprintf("%.1f %s", v.Score, v.Vector)
	}

	if v := rec.Upstream.CVSSv4; v != nil {
		data.CVSSv4 = fmt.Sprintf("%.1f %s", v.Score, v.Vector)
	}

	return rr.writePage(cveURL, "cve", &data)
}

func buildCVEScreening(
	sc assessment.Screening,
	review assessment.ScreeningReviewMark,
	urls map[string]string,
) (cveScreening, error) {
	effective, err := sc.Effective()
	if err != nil {
		return cveScreening{}, err
	}

	disagreements, err := sc.Disagreements()
	if err != nil {
		return cveScreening{}, err
	}

	// A status disagreement reads differently depending on which way the manual decision went.
	statusDisagreement := slices.Contains(disagreements, assessment.DisagreementStatus)

	out := cveScreening{
		AutoStatus:            relevanceText(sc.Auto.Status()),
		AutoReason:            string(sc.Auto.Reason),
		DebianNotForUs:        sc.Auto.Debian.NotForUs,
		ManualStatus:          string(sc.Manual.Status),
		ManualJustification:   sc.Manual.Justification,
		EffectiveStatus:       relevanceText(effective.Status),
		EffectiveSource:       string(effective.Source),
		Disagreement:          len(disagreements) > 0,
		RelevanceDisagreement: statusDisagreement && sc.Manual.Status == assessment.RelevanceRelevant,
		PackageDisagreement:   slices.Contains(disagreements, assessment.DisagreementPackages),
		DismissedDisagreement: statusDisagreement && sc.Manual.Status == assessment.RelevanceNotRelevant,
		ReviewOpen:            len(disagreements) > 0 && review.ReviewOpen(),
	}

	if out.AutoMatched, err = packageLinks(sc.Auto.Matched, urls); err != nil {
		return cveScreening{}, err
	}
	if out.DebianPackages, err = packageLinks(sc.Auto.Debian.Packages, urls); err != nil {
		return cveScreening{}, err
	}
	if out.EffectiveTargets, err = packageLinks(effective.Targets, urls); err != nil {
		return cveScreening{}, err
	}
	if out.Superseded, err = packageLinks(effective.Superseded, urls); err != nil {
		return cveScreening{}, err
	}

	// Manual targets are exactly the assigned packages.
	if effective.Source == assessment.ScreeningSourceManual {
		out.ManualPackages = out.EffectiveTargets
	}

	return out, nil
}

func (rr *renderRun) buildCVEReleaseRows(
	rec assessment.Record,
	packageURLs map[string]string,
) ([]cveReleaseRow, error) {
	versions := slices.Collect(maps.Keys(rec.Releases))
	slices.SortFunc(versions, compareReleaseVersionsDesc)

	rows := make([]cveReleaseRow, 0, len(versions))

	for _, version := range versions {
		if err := validatePathSegment(version); err != nil {
			return nil, fmt.Errorf("release version %q: %w", version, err)
		}

		rd := rec.Releases[version]
		_, maintained := rr.agg.maintainedSet[version]
		sc := projectCVEToRelease(rec, version)
		sources, srcErr := packageLinks(sc.SourcePackages, packageURLs)
		if srcErr != nil {
			return nil, srcErr
		}

		row := cveReleaseRow{
			Version:      version,
			Historical:   !maintained,
			Affectedness: string(sc.Affectedness),
			Explanation:  releaseExplanation(rd),
			NeedsReview:  sc.NeedsReview,
			Sources:      sources,
			Packages:     buildPackageRows(rd),

			InactiveOverrides: buildInactiveOverrideRows(rd),
		}

		if err := nameRows(row.Packages, packageURLs); err != nil {
			return nil, err
		}
		if err := nameRows(row.InactiveOverrides, packageURLs); err != nil {
			return nil, err
		}

		if maintained {
			relURL, err := rr.r.urls.Release(version)
			if err != nil {
				return nil, err
			}

			row.ReleaseURL = relURL
		}

		row.FlavorsAvailable = maintained && rr.inv.HasFlavors(version)
		if row.FlavorsAvailable {
			for _, fl := range rr.inv.Flavors(version) {
				flURL, err := rr.r.urls.Flavor(version, fl)
				if err != nil {
					return nil, err
				}

				fsc, err := projectCVEToFlavor(rec, version, fl, rr.inv)
				if err != nil {
					return nil, err
				}

				row.Flavors = append(row.Flavors, cveFlavorRow{
					Name:         fl,
					URL:          flURL,
					ScopeStatus:  string(fsc.Status),
					Affectedness: string(fsc.Affectedness),
				})
			}
		}

		rows = append(rows, row)
	}

	return rows, nil
}

func nameRows(rows []packageRow, urls map[string]string) error {
	for i := range rows {
		name, _, err := packageNameNamespace(rows[i].Source)
		if err != nil {
			return err
		}

		rows[i].Name = name
		rows[i].URL = urls[name]
	}

	return nil
}

func buildPackageRows(rd assessment.ReleaseDecision) []packageRow {
	var rows []packageRow

	active := rd.ActiveOverrides()

	for _, key := range slices.Sorted(maps.Keys(rd.Auto.Packages)) {
		// A manual decision replaces the automated finding for the same package.
		if _, ok := active[key]; ok {
			continue
		}

		ps := rd.Auto.Packages[key]

		rows = append(rows, packageRow{
			Source:          key,
			Status:          string(ps.Reason.Status()),
			Reason:          string(ps.Reason),
			Basis:           ps.Basis,
			BasisWhy:        ps.BasisWhy,
			ShippedVersion:  ps.ShippedVersion,
			VulnerableRange: ps.VulnerableRange,
			Authority:       ps.Authority,
			Provenance:      buildProvenanceView(ps),
			Vendored:        ps.Vendored,
			Component:       ps.Component,
		})
	}

	return append(rows, overrideRows(active)...)
}

func buildInactiveOverrideRows(rd assessment.ReleaseDecision) []packageRow {
	return overrideRows(rd.InactiveOverrides())
}

func overrideRows(overrides map[string]assessment.PackageOverride) []packageRow {
	rows := make([]packageRow, 0, len(overrides))
	for _, key := range slices.Sorted(maps.Keys(overrides)) {
		ov := overrides[key]
		rows = append(rows, packageRow{
			Source:        key,
			IsManual:      true,
			Status:        string(ov.Status),
			Justification: ov.Justification,
		})
	}

	return rows
}
