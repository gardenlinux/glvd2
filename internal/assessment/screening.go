package assessment

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/gardenlinux/glvd2/internal/purl"
)

// Screening holds the automatic and manual relevance decisions for a CVE.
// The effective decision is derived on read, manual over auto.
type Screening struct {
	Auto   AutoScreening   `json:"auto,omitzero"   merge:"overwrite"`
	Manual ManualScreening `json:"manual,omitzero" merge:"preserve"`
}

// diffTransparent opts Screening out of opaque-leaf diffing so diffs report the
// stored auto and manual fields instead of the marshaled blob.
func (Screening) diffTransparent() {}

// MarshalJSON emits the auto and manual blocks plus the derived, output-only effective block and disagreements.
// UnmarshalJSON is not overridden so the derived fields are ignored on read.
func (s Screening) MarshalJSON() ([]byte, error) {
	effective, err := s.Effective()
	if err != nil {
		return nil, err
	}

	disagreements, err := s.Disagreements()
	if err != nil {
		return nil, err
	}

	type alias Screening

	return json.Marshal(struct {
		alias

		Effective     EffectiveScreening `json:"effective,omitzero"`
		Disagreements []Disagreement     `json:"disagreements,omitempty"`
	}{alias: alias(s), Effective: effective, Disagreements: disagreements})
}

// RelevanceStatus represents the global screening decision for a CVE's relevance to Garden Linux.
type RelevanceStatus string

const (
	// RelevanceUndecided means no decision has been made yet.
	RelevanceUndecided RelevanceStatus = ""
	// RelevanceRelevant means the CVE affects Garden Linux and needs attention.
	RelevanceRelevant RelevanceStatus = "relevant"
	// RelevanceNotRelevant means the CVE does not affect Garden Linux.
	RelevanceNotRelevant RelevanceStatus = "not-relevant"
)

// ScreeningReason is the encoded decision the automatic screening made with the current data.
// The relevance status (undecided, relevant, or not-relevant) is derived from this reason.
type ScreeningReason string

const (
	// ScreeningReasonAffectsDebianPackage means the CVE affects a Debian package. Status: relevant.
	ScreeningReasonAffectsDebianPackage ScreeningReason = "affects-debian-package"
	// ScreeningReasonAffectsGardenLinuxPackage means the CVE affects a Garden Linux package. Status: relevant.
	ScreeningReasonAffectsGardenLinuxPackage ScreeningReason = "affects-gardenlinux-package"
	// ScreeningReasonAffectsVendoredDependency means the CVE affects a non-deb component vendored
	// into a Garden Linux package. Status: relevant.
	ScreeningReasonAffectsVendoredDependency ScreeningReason = "affects-vendored-dependency"
	// ScreeningReasonRejectedUpstream means the CVE was rejected upstream. Status: not-relevant.
	ScreeningReasonRejectedUpstream ScreeningReason = "rejected-upstream"
	// ScreeningReasonDebianNotForUs means the Debian Security Tracker marks the package as not-for-us.
	// Status: not-relevant.
	ScreeningReasonDebianNotForUs ScreeningReason = "debian-not-for-us"
	// ScreeningReasonDebianPackageNotShipped means the Debian package is not shipped by Garden Linux.
	// Status: not-relevant.
	ScreeningReasonDebianPackageNotShipped ScreeningReason = "debian-package-not-shipped"
	// ScreeningReasonAwaitingDebian means the CVE is pending a Debian decision. Status: undecided.
	ScreeningReasonAwaitingDebian ScreeningReason = "awaiting-debian"
)

// AutoScreening is the program-owned screening result. It stores only the reason, the
// matched source identity PURLs, and the Debian evidence. The relevance status is derived
// and emitted in JSON for human readability, but is never stored as a field.
type AutoScreening struct {
	Reason  ScreeningReason `json:"reason,omitempty"`
	Matched []string        `json:"matched,omitempty"`
	// Debian is recorded whenever Debian has a verdict, even when another screening path wins.
	Debian DebianEvidence `json:"debian,omitzero"`
}

// DebianEvidence is Debian's verdict for a CVE, independent of the Garden Linux inventory.
type DebianEvidence struct {
	NotForUs bool `json:"not_for_us,omitempty"`
	// Packages are all Debian-assigned source identity PURLs, sorted and deduplicated.
	Packages []string `json:"packages,omitempty"`
}

// diffTransparent opts AutoScreening out of opaque-leaf diffing so the diff walker
// recurses into its exported fields instead of comparing the marshaled JSON blob.
func (AutoScreening) diffTransparent() {}

// Status returns the derived RelevanceStatus for the reason.
func (a AutoScreening) Status() RelevanceStatus {
	switch a.Reason {
	case ScreeningReasonAffectsDebianPackage,
		ScreeningReasonAffectsGardenLinuxPackage,
		ScreeningReasonAffectsVendoredDependency:
		return RelevanceRelevant
	case ScreeningReasonRejectedUpstream, ScreeningReasonDebianNotForUs, ScreeningReasonDebianPackageNotShipped:
		return RelevanceNotRelevant
	case ScreeningReasonAwaitingDebian, "":
		return RelevanceUndecided
	}

	return RelevanceUndecided
}

// IsEmpty returns true if the AutoScreening has no reason set.
func (a AutoScreening) IsEmpty() bool {
	return a.Reason == ""
}

// MarshalJSON emits the stored fields plus the derived, output-only status.
// UnmarshalJSON is not overridden so the output-only status is ignored on read.
func (a AutoScreening) MarshalJSON() ([]byte, error) {
	type alias AutoScreening

	return json.Marshal(struct {
		alias

		Status RelevanceStatus `json:"status,omitempty"`
	}{alias: alias(a), Status: a.Status()})
}

// sourcePackageName follows the Debian policy for source package names.
var sourcePackageName = regexp.MustCompile(`^[a-z0-9][a-z0-9+.-]+$`)

// ValidateSourcePackageName reports whether name is a valid Debian source package name.
func ValidateSourcePackageName(name string) error {
	if !sourcePackageName.MatchString(name) {
		return fmt.Errorf("invalid source package name %q", name)
	}

	return nil
}

// ManualScreening is the current human-owned screening decision.
// Packages are the source package names a relevant decision assigns for assessment.
// They replace the automatic matches and are kept sorted and deduplicated.
type ManualScreening struct {
	Status        RelevanceStatus `json:"status,omitempty"`
	Packages      []string        `json:"packages,omitempty"`
	Justification string          `json:"justification,omitempty"`
}

// IsEmpty returns true if the ManualScreening has no status set.
func (m ManualScreening) IsEmpty() bool {
	return m.Status == RelevanceUndecided
}

// Equal reports whether both decisions have the same status, packages, and justification.
func (m ManualScreening) Equal(other ManualScreening) bool {
	return m.Status == other.Status &&
		m.Justification == other.Justification &&
		slices.Equal(m.Packages, other.Packages)
}

// Validate reports whether the decision is well formed. A cleared decision is the zero value.
// A relevant decision assigns at least one valid source package and a not-relevant decision none.
// Set decisions require a justification.
func (m ManualScreening) Validate() error {
	switch m.Status {
	case RelevanceUndecided:
		if len(m.Packages) > 0 || m.Justification != "" {
			return errors.New("a cleared manual screening decision must not carry packages or a justification")
		}

		return nil
	case RelevanceRelevant:
		if err := validateAssignedPackages(m.Packages); err != nil {
			return err
		}
	case RelevanceNotRelevant:
		if len(m.Packages) > 0 {
			return errors.New("a not-relevant decision cannot assign packages")
		}
	default:
		return fmt.Errorf("invalid relevance status %q", m.Status)
	}

	if strings.TrimSpace(m.Justification) == "" {
		return errors.New("a manual screening decision requires a justification")
	}

	return nil
}

func validateAssignedPackages(packages []string) error {
	if len(packages) == 0 {
		return errors.New("a relevant decision must assign at least one source package")
	}

	for _, name := range packages {
		if err := ValidateSourcePackageName(name); err != nil {
			return err
		}
	}

	if !slices.IsSorted(packages) || len(slices.Compact(slices.Clone(packages))) != len(packages) {
		return errors.New("assigned source packages must be sorted and unique")
	}

	return nil
}

// targets returns the assigned packages as Garden Linux source identity PURLs.
func (m ManualScreening) targets() []string {
	out := make([]string, 0, len(m.Packages))

	for _, name := range m.Packages {
		out = append(out, purl.GardenLinuxIdentity(name))
	}

	return out
}

// ScreeningSource names the decision the effective screening is taken from.
type ScreeningSource string

const (
	ScreeningSourceAuto   ScreeningSource = "auto"
	ScreeningSourceManual ScreeningSource = "manual"
)

// Route selects how the assessor treats the effective targets.
type Route string

const (
	// RouteDirect assesses the targets as the source packages the CVE concerns.
	RouteDirect Route = "direct"
	// RouteVendored treats the targets as parents embedding the affected component.
	RouteVendored Route = "vendored"
)

// EffectiveScreening is the derived screening result the pipeline acts on. It is never stored.
type EffectiveScreening struct {
	Status RelevanceStatus `json:"status,omitempty"`
	Source ScreeningSource `json:"source,omitempty"`
	// Targets are the source identity PURLs to assess, set only for a relevant CVE.
	Targets []string `json:"targets,omitempty"`
	Route   Route    `json:"route,omitempty"`
	// Superseded are automatic matches a manual decision replaced. They remain evidence only.
	Superseded []string `json:"superseded,omitempty"`
}

// Status returns the effective relevance status (manual over auto).
func (s Screening) Status() RelevanceStatus {
	if !s.Manual.IsEmpty() {
		return s.Manual.Status
	}

	return s.Auto.Status()
}

// Effective derives the screening result the pipeline acts on. A manual decision replaces
// the automatic relevance and matches, so the automatic matches become superseded evidence.
func (s Screening) Effective() (EffectiveScreening, error) {
	if s.Manual.IsEmpty() {
		eff := EffectiveScreening{Status: s.Auto.Status(), Source: ScreeningSourceAuto}
		if eff.Status == RelevanceRelevant && len(s.Auto.Matched) > 0 {
			eff.Targets = s.Auto.Matched
			eff.Route = RouteDirect
			if s.Auto.Reason == ScreeningReasonAffectsVendoredDependency {
				eff.Route = RouteVendored
			}
		}

		return eff, nil
	}

	eff := EffectiveScreening{Status: s.Manual.Status, Source: ScreeningSourceManual}
	if s.Manual.Status == RelevanceRelevant {
		// Manually assigned packages are direct source packages, never vendored parents.
		eff.Targets = s.Manual.targets()
		eff.Route = RouteDirect
	}

	superseded, err := supersededMatches(s.Auto.Matched, s.Manual.Packages)
	if err != nil {
		return EffectiveScreening{}, err
	}
	eff.Superseded = superseded

	return eff, nil
}

// Disagreement names one way a manual decision contradicts inventory-independent automatic evidence.
type Disagreement string

const (
	// DisagreementStatus means the manual relevance contradicts the evidence.
	// A relevant decision contradicts an upstream rejection or Debian's not-for-us verdict.
	// A not-relevant decision contradicts packages Debian assigns.
	DisagreementStatus Disagreement = "status"
	// DisagreementPackages means the manually assigned packages differ from the packages Debian assigns.
	DisagreementPackages Disagreement = "packages"
)

// Disagreements returns how the manual decision contradicts the inventory-independent automatic evidence,
// status before packages. It is empty without a manual decision or when the decision agrees with the evidence.
// Missing automatic evidence is never a disagreement.
func (s Screening) Disagreements() ([]Disagreement, error) {
	rejected := s.Auto.Reason == ScreeningReasonRejectedUpstream || s.Auto.Debian.NotForUs

	switch s.Manual.Status {
	case RelevanceRelevant:
		// Debian's packages are compared by name, since assignments use the gardenlinux namespace.
		debian, err := packageNames(s.Auto.Debian.Packages)
		if err != nil {
			return nil, err
		}

		var out []Disagreement
		if rejected {
			out = append(out, DisagreementStatus)
		}

		if len(debian) > 0 && !sameSet(s.Manual.Packages, debian) {
			out = append(out, DisagreementPackages)
		}

		return out, nil
	case RelevanceNotRelevant:
		if !rejected && len(s.Auto.Debian.Packages) > 0 {
			return []Disagreement{DisagreementStatus}, nil
		}
	case RelevanceUndecided:
	}

	return nil, nil
}

// sameSet compares two deduplicated lists regardless of order.
func sameSet(a, b []string) bool {
	return slices.Equal(slices.Sorted(slices.Values(a)), slices.Sorted(slices.Values(b)))
}

func packageNames(purls []string) ([]string, error) {
	names := make([]string, 0, len(purls))

	for _, p := range purls {
		name, err := purl.NameOf(p)
		if err != nil {
			return nil, fmt.Errorf("deriving package name of %q: %w", p, err)
		}

		names = append(names, name)
	}

	return names, nil
}

// supersededMatches returns the automatic matches whose package name is not manually assigned.
// Names are compared so a match in either deb namespace equals the assigned source package.
func supersededMatches(matched, assigned []string) ([]string, error) {
	names, err := packageNames(matched)
	if err != nil {
		return nil, err
	}

	var out []string
	for i, name := range names {
		if !slices.Contains(assigned, name) {
			out = append(out, matched[i])
		}
	}

	return out, nil
}
