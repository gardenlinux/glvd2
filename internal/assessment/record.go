package assessment

import (
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/gardenlinux/glvd2/internal/purl"
)

// Record represents our knowledge and decisions about a CVE.
type Record struct {
	ID        string                     `json:"id"                 merge:"key"`
	Upstream  UpstreamData               `json:"upstream,omitzero"  merge:"overwrite"`
	Screening Screening                  `json:"screening,omitzero" merge:"struct"`
	Meta      Metadata                   `json:"meta,omitzero"      merge:"preserve"`
	Releases  map[string]ReleaseDecision `json:"releases,omitempty" merge:"map,preserve"`
}

// CVEState is the global lifecycle state of a CVE record.
type CVEState string

const (
	CVEStatePublished CVEState = "PUBLISHED"
	CVEStateRejected  CVEState = "REJECTED"
)

// UpstreamData is ingested from CVEListV5 - purely derived from external sources.
type UpstreamData struct {
	Description string     `json:"description,omitempty"`
	CVSSv3      *CVSSScore `json:"cvss_v3,omitzero"`
	CVSSv4      *CVSSScore `json:"cvss_v4,omitzero"`
	CWEs        []string   `json:"cwes,omitempty"`
	PublishedAt time.Time  `json:"published_at,omitzero"`
	References  []string   `json:"references,omitempty"`
	State       CVEState   `json:"state,omitempty"`
}

// CVSSScore holds a CVSS score and its vector string.
type CVSSScore struct {
	Score  float64 `json:"score"`
	Vector string  `json:"vector,omitempty"`
}

// Metadata is set once as a side effect and preserved across runs.
type Metadata struct {
	IssueNumber     int                 `json:"issue_number,omitempty"`
	FirstSeenAt     time.Time           `json:"first_seen_at,omitzero"`
	ScreeningReview ScreeningReviewMark `json:"screening_review,omitzero"`
}

// ScreeningReviewMark tracks which screening evidence a manual decision was made against,
// so only evidence changing under an existing decision is escalated for human review.
type ScreeningReviewMark struct {
	// Manual fingerprints the manual decision last acknowledged.
	Manual string `json:"manual,omitempty"`
	// Acknowledged fingerprints the evidence that decision was made against. Empty means no evidence.
	Acknowledged string `json:"acknowledged,omitempty"`
	// Escalated fingerprints the evidence of the open escalation. Empty means none is open.
	Escalated string `json:"escalated,omitempty"`
}

// ReviewOpen reports whether a screening disagreement is escalated and awaits human review.
func (m ScreeningReviewMark) ReviewOpen() bool { return m.Escalated != "" }

// ReleaseStatus is the per-release affectedness of a CVE.
type ReleaseStatus string

const (
	// ReleaseStatusUnknown means we could not determine the status.
	ReleaseStatusUnknown ReleaseStatus = "unknown"
	// ReleaseStatusAffected means this release ships a vulnerable package.
	ReleaseStatusAffected ReleaseStatus = "affected"
	// ReleaseStatusNotAffected means this release is not impacted.
	ReleaseStatusNotAffected ReleaseStatus = "not-affected"
	// ReleaseStatusFixed means this release ships the fix.
	ReleaseStatusFixed ReleaseStatus = "fixed"
)

// ReleaseStatusReason is the encoded per-package decision and the single source of truth
// from which the [ReleaseStatus] and the escalation flag are derived.
type ReleaseStatusReason string

const (
	// ReleaseReasonPackageNotShipped means the package is not shipped in the release.
	ReleaseReasonPackageNotShipped ReleaseStatusReason = "package-not-shipped"
	// ReleaseReasonDeclaredNotAffected means an authority declared the package not vulnerable.
	ReleaseReasonDeclaredNotAffected ReleaseStatusReason = "declared-not-affected"
	// ReleaseReasonVersionFixed means the shipped version is at or above the fix.
	ReleaseReasonVersionFixed ReleaseStatusReason = "version-fixed"
	// ReleaseReasonVersionVulnerable means the shipped version falls in the vulnerable range.
	ReleaseReasonVersionVulnerable ReleaseStatusReason = "version-vulnerable"
	// ReleaseReasonAffectedEscalated means the package is presumed affected with no fix to bound
	// against and needs human confirmation.
	ReleaseReasonAffectedEscalated ReleaseStatusReason = "affected-escalated"
	// ReleaseReasonUnknownEscalated means no authority could decide and a human must look.
	ReleaseReasonUnknownEscalated ReleaseStatusReason = "unknown-escalated"
)

// Status returns the derived [ReleaseStatus] for the reason.
func (r ReleaseStatusReason) Status() ReleaseStatus {
	switch r {
	case ReleaseReasonPackageNotShipped, ReleaseReasonDeclaredNotAffected:
		return ReleaseStatusNotAffected
	case ReleaseReasonVersionFixed:
		return ReleaseStatusFixed
	case ReleaseReasonVersionVulnerable, ReleaseReasonAffectedEscalated:
		return ReleaseStatusAffected
	case ReleaseReasonUnknownEscalated:
		return ReleaseStatusUnknown
	}

	return ""
}

// NeedsEscalation reports whether the reason warrants a human escalation.
func (r ReleaseStatusReason) NeedsEscalation() bool {
	return r == ReleaseReasonAffectedEscalated || r == ReleaseReasonUnknownEscalated
}

// ProvenanceOverride records the automatic classification and the applied rule.
type ProvenanceOverride struct {
	Automatic  AutomaticProvenanceDecision  `json:"automatic"`
	Configured ConfiguredProvenanceOverride `json:"configured"`
}

// AutomaticProvenanceDecision is the recipe analyzer's classification.
type AutomaticProvenanceDecision struct {
	Provenance string `json:"provenance"`
}

// ConfiguredProvenanceOverride is the provenance selected by a configuration rule.
type ConfiguredProvenanceOverride struct {
	Provenance string `json:"provenance"`
	// Reason is the configured justification for selecting this provenance.
	Reason string `json:"reason"`
}

// PackageStatus is the per-package release decision for one shipped matched package.
// The package is a source package name: the map key is its source identity PURL and
// ShippedVersion is the source version compared against the vulnerable range.
type PackageStatus struct {
	Reason          ReleaseStatusReason `json:"reason,omitempty"`
	ShippedVersion  string              `json:"shipped_version,omitempty"`
	VulnerableRange string              `json:"vulnerable_range,omitempty"`
	Authority       string              `json:"authority,omitempty"`
	// Provenance is the effective classification used by the resolver.
	Provenance string `json:"provenance,omitempty"`
	// ProvenanceOverride is nil when no configuration rule was applied.
	ProvenanceOverride *ProvenanceOverride `json:"provenance_override,omitempty"`
	Basis              string              `json:"basis,omitempty"`
	BasisWhy           string              `json:"basis_why,omitempty"`
	// Vendored flags that the CVE concerns a component embedded in this package, not the package itself.
	// Component and ComponentVersion name that dependency.
	Vendored         bool   `json:"vendored,omitempty"`
	Component        string `json:"component,omitempty"`
	ComponentVersion string `json:"component_version,omitempty"`
}

// Status returns the derived [ReleaseStatus] for the package's reason.
func (s PackageStatus) Status() ReleaseStatus { return s.Reason.Status() }

// MarshalJSON emits the per-package reason plus the derived, output-only status.
// UnmarshalJSON is not overridden so the output-only status is ignored on read.
func (s PackageStatus) MarshalJSON() ([]byte, error) {
	type alias PackageStatus
	return json.Marshal(struct {
		alias

		Status ReleaseStatus `json:"status,omitempty"`
	}{alias: alias(s), Status: s.Reason.Status()})
}

// PackageOverride is the current human-owned per-package release override.
type PackageOverride struct {
	Status        ReleaseStatus `json:"status,omitempty"`
	Justification string        `json:"justification,omitempty"`
}

// IsEmpty returns true if the override has no status set.
func (o PackageOverride) IsEmpty() bool { return o.Status == "" }

// AutoReleaseStatus is the program-computed per-package breakdown for a release,
// keyed by the shipped source package's identity PURL. Only shipped packages appear.
type AutoReleaseStatus struct {
	Packages map[string]PackageStatus `json:"packages,omitempty"`
}

// ManualReleaseStatus holds human per-package overrides for a release, keyed like the auto breakdown.
type ManualReleaseStatus struct {
	Packages map[string]PackageOverride `json:"packages,omitempty"`
}

// ReleaseDecision holds the auto and manual per-package decisions for a GL release.
// The release-level composite is derived on read from the effective per-package set (manual over auto).
type ReleaseDecision struct {
	Auto   AutoReleaseStatus   `json:"auto,omitzero"   merge:"overwrite"`
	Manual ManualReleaseStatus `json:"manual,omitzero" merge:"preserve"`
}

// Rank order reasons from strongest (0) to weakest for the release roll-up.
const (
	rankVersionVulnerable = iota
	rankAffectedEscalated
	rankUnknownEscalated
	rankVersionFixed
	rankDeclaredNotAffected
)

// rankUnranked drops package-not-shipped and unset reasons as N/A.
const rankUnranked = -1

// compositeRank returns the precedence rank of a reason, or rankUnranked when it is dropped.
func compositeRank(r ReleaseStatusReason) int {
	switch r {
	case ReleaseReasonVersionVulnerable:
		return rankVersionVulnerable
	case ReleaseReasonAffectedEscalated:
		return rankAffectedEscalated
	case ReleaseReasonUnknownEscalated:
		return rankUnknownEscalated
	case ReleaseReasonVersionFixed:
		return rankVersionFixed
	case ReleaseReasonDeclaredNotAffected:
		return rankDeclaredNotAffected
	case ReleaseReasonPackageNotShipped:
		return rankUnranked
	}

	return rankUnranked
}

// EffectiveReasons returns each assessed package's reason, taking an active manual override when set
// and the auto reason otherwise. The result is a fresh map that does not alias the decision's own maps.
func (d ReleaseDecision) EffectiveReasons() map[string]ReleaseStatusReason {
	out := make(map[string]ReleaseStatusReason, len(d.Auto.Packages))

	for key, ps := range d.Auto.Packages {
		out[key] = ps.Reason
	}

	for key, override := range d.ActiveOverrides() {
		out[key] = reasonForOverride(override.Status)
	}

	return out
}

// ManualPackageKey returns the key a manual affectedness decision for a source package is stored under.
// It applies to the auto entry of that package in either deb namespace.
func ManualPackageKey(name string) string {
	return purl.GardenLinuxIdentity(name)
}

// ValidateManual reports whether the human-owned fields are well formed. Only validated input is ever written,
// so a failure indicates a bug.
func (r Record) ValidateManual() error {
	if err := r.Screening.Manual.Validate(); err != nil {
		return fmt.Errorf("manual screening: %w", err)
	}

	for _, release := range slices.Sorted(maps.Keys(r.Releases)) {
		if err := r.Releases[release].Manual.Validate(); err != nil {
			return fmt.Errorf("manual affectedness for release %s: %w", release, err)
		}
	}

	return nil
}

// Validate reports whether every package key is the ManualPackageKey of a valid source package name.
func (m ManualReleaseStatus) Validate() error {
	for _, key := range slices.Sorted(maps.Keys(m.Packages)) {
		name, err := purl.NameOf(key)
		if err != nil {
			return fmt.Errorf("invalid package key %q: %w", key, err)
		}

		if err = ValidateSourcePackageName(name); err != nil {
			return err
		}

		if key != ManualPackageKey(name) {
			return fmt.Errorf("package key %q is not the gardenlinux identity %q", key, ManualPackageKey(name))
		}
	}

	return nil
}

// ActiveOverrides returns the non-empty manual overrides of packages with an auto entry, keyed by that auto entry.
// Auto entries exist only for shipped assessment targets, so a manual override can never introduce shipment
// or revive a package that is no longer assessed.
func (d ReleaseDecision) ActiveOverrides() map[string]PackageOverride {
	active, _ := d.partitionOverrides()

	return active
}

// InactiveOverrides returns the non-empty manual overrides that apply to no auto entry, keyed as
// stored. They are preserved human input but do not contribute to any result.
func (d ReleaseDecision) InactiveOverrides() map[string]PackageOverride {
	_, inactive := d.partitionOverrides()

	return inactive
}

// partitionOverrides matches each manual key to an auto key in either deb namespace.
func (d ReleaseDecision) partitionOverrides() (map[string]PackageOverride, map[string]PackageOverride) {
	active := make(map[string]PackageOverride)
	inactive := make(map[string]PackageOverride)

	for key, override := range d.Manual.Packages {
		if override.IsEmpty() {
			continue
		}

		if autoKey, ok := d.autoKeyFor(key); ok {
			active[autoKey] = override
		} else {
			inactive[key] = override
		}
	}

	return active, inactive
}

func (d ReleaseDecision) autoKeyFor(manualKey string) (string, bool) {
	if _, ok := d.Auto.Packages[manualKey]; ok {
		return manualKey, true
	}

	// Validation rejects malformed keys before they are stored, so one only matches nothing here.
	variants, err := purl.NamespaceVariants(manualKey)
	if err != nil {
		return "", false
	}

	for _, variant := range variants {
		if _, ok := d.Auto.Packages[variant]; ok {
			return variant, true
		}
	}

	return "", false
}

// reasonForOverride maps a human-asserted status to a representative reason for ranking.
// A manual decision is final, so an affected override maps to non-escalating version-vulnerable.
func reasonForOverride(s ReleaseStatus) ReleaseStatusReason {
	switch s {
	case ReleaseStatusAffected:
		return ReleaseReasonVersionVulnerable
	case ReleaseStatusFixed:
		return ReleaseReasonVersionFixed
	case ReleaseStatusNotAffected:
		return ReleaseReasonDeclaredNotAffected
	case ReleaseStatusUnknown:
		return ReleaseReasonUnknownEscalated
	}

	return ReleaseReasonUnknownEscalated
}

// CompositeReason derives the release-headline reason: the highest-precedence effective reason wins,
// so one vulnerable package keeps the release affected.
// package-not-shipped packages are dropped (mapped to rankUnranked). If none remain,
// the release is package-not-shipped.
func (d ReleaseDecision) CompositeReason() ReleaseStatusReason {
	best := ReleaseStatusReason("")
	bestRank := rankUnranked
	for _, reason := range d.EffectiveReasons() {
		rank := compositeRank(reason)
		if rank == rankUnranked {
			continue
		}
		if bestRank == rankUnranked || rank < bestRank {
			bestRank = rank
			best = reason
		}
	}
	if best == "" {
		return ReleaseReasonPackageNotShipped
	}

	return best
}

// CompositeStatus derives the release-headline status.
func (d ReleaseDecision) CompositeStatus() ReleaseStatus { return d.CompositeReason().Status() }

// NeedsEscalation reports whether the composite reason warrants a human escalation.
func (d ReleaseDecision) NeedsEscalation() bool { return d.CompositeReason().NeedsEscalation() }

// MarshalJSON emits the auto/manual blocks plus the derived, output-only composite.
// UnmarshalJSON is not overridden so the composite is ignored on read.
func (d ReleaseDecision) MarshalJSON() ([]byte, error) {
	type alias ReleaseDecision
	type composite struct {
		Status    ReleaseStatus       `json:"status,omitempty"`
		Reason    ReleaseStatusReason `json:"reason,omitempty"`
		Escalates bool                `json:"escalates,omitempty"`
	}
	reason := d.CompositeReason()

	return json.Marshal(struct {
		alias

		Composite composite `json:"composite"`
	}{
		alias:     alias(d),
		Composite: composite{Status: reason.Status(), Reason: reason, Escalates: reason.NeedsEscalation()},
	})
}

// GetGlobalStatus returns the effective relevance status (manual overrides auto).
func (r Record) GetGlobalStatus() RelevanceStatus {
	return r.Screening.Status()
}

// GetReleaseStatus returns the effective composite status for a release (manual over auto,
// rolled up), or [ReleaseStatusUnknown] when the release has no decision.
func (r Record) GetReleaseStatus(release string) ReleaseStatus {
	rd, ok := r.Releases[release]
	if !ok {
		return ReleaseStatusUnknown
	}

	return rd.CompositeStatus()
}
