package affectedness

import (
	"log/slog"

	"github.com/gardenlinux/glvd2/internal/debian"
	"github.com/gardenlinux/glvd2/internal/gardenlinux/pkgbuild"
	"github.com/gardenlinux/glvd2/internal/model/cve_v5"
	"github.com/git-pkgs/vers"
)

// upstreamSignal classifies what the CVE's own version signals yield.
type upstreamSignal int

const (
	// signalNone - no usable upstream version signal.
	signalNone upstreamSignal = iota
	// signalVersionRange - a vulnerable interval set was built for comparison.
	signalVersionRange
	// signalUnbounded - affected with no bounding fix (all versions, no fix - can be bound by a branch).
	signalUnbounded
	// signalUnboundedAbove - affected from a lower bound onward with no fix.
	// Below the lower bound is not-affected. At or above it is affected.
	signalUnboundedAbove
	// signalNotAffected - understood version evidence contributes no vulnerable interval.
	signalNotAffected
	// signalAmbiguous - a non-simple shape (subtraction, AND/negate, contradictions).
	signalAmbiguous
)

// genericScheme is the vers comparison scheme used across the upstream path.
const genericScheme = "generic"

// upstreamResult carries the completed range decision and its supporting evidence.
type upstreamResult struct {
	signal     upstreamSignal
	vulnRange  *vers.Range
	lowerBound string // introduced-at bound for [signalUnboundedAbove]
	lowerInc   bool   // whether lowerBound itself is affected
	why        string
}

// ambiguous builds an ambiguous result carrying the detail for later triage.
func ambiguous(why string) upstreamResult {
	return upstreamResult{signal: signalAmbiguous, why: why}
}

// contribution classifies what one version signal adds to the vulnerable set.
type contribution int

const (
	// contribSkip - adds nothing (e.g. an unaffected item under a safe baseline).
	contribSkip contribution = iota
	// contribInterval - a bounded interval.
	contribInterval
	// contribUnbounded - affected with no upper bound.
	contribUnbounded
	// contribAmbiguous - not safe to interpret.
	contribAmbiguous
)

// intervalContribution validates a normalized interval before it enters the vulnerable set.
func intervalContribution(iv vers.Interval) (vers.Interval, contribution) {
	if (iv.Min != "" && !vers.ValidWithScheme(iv.Min, genericScheme)) ||
		(iv.Max != "" && !vers.ValidWithScheme(iv.Max, genericScheme)) {
		return vers.Interval{}, contribAmbiguous
	}

	if iv.IsEmptyWithScheme(genericScheme) {
		return vers.Interval{}, contribAmbiguous
	}
	if iv.Max == "" {
		return iv, contribUnbounded
	}

	return iv, contribInterval
}

// isUnboundedMarker reports whether a version placeholder denotes "no lower bound".
func isUnboundedMarker(v string) bool {
	switch v {
	case "", "0", "*", "-":
		return true
	default:
		return false
	}
}

// bothSet reports whether two mutually exclusive bound fields are both populated.
func bothSet(a, b string) bool {
	return a != "" && b != ""
}

// upstreamCompareVersion returns a usable built or Debian-extracted upstream version.
// An empty string means the version is missing or invalid for the upstream comparison scheme.
func upstreamCompareVersion(req Request, analysis pkgbuild.Analysis) string {
	version := analysis.Signals.UpstreamVersion

	if analysis.Provenance != pkgbuild.ProvenanceBuiltFromUpstream {
		version = debian.UpstreamVersion(req.ShippedVersion)
	}

	if !vers.ValidWithScheme(version, genericScheme) {
		return ""
	}

	return version
}

// resolveUpstreamCase builds a generic-scheme vulnerable range from the CVE's own signals
// and maps the signal to a facts-only [Result].
func (r *Resolver) resolveUpstreamCase(req Request, analysis pkgbuild.Analysis) Result {
	// When we or the Security Tracker maps the CVE to more than one source package,
	// we cannot tell without additional effort which signals belong to this specific package,
	// so we hand it for now to a human.
	if r.verdicts.AssignedPackageCount(req.CVEID) > 1 {
		return undecided(
			analysis,
			"CVE is assigned to multiple Debian source packages; upstream version signals cannot be attributed",
		)
	}

	compare := upstreamCompareVersion(req, analysis)
	res := buildUpstreamRange(req.CVE, compare)

	switch res.signal {
	case signalUnbounded:
		return affectedNoRange(analysis, "upstream marks the package affected with no bounding fix")

	case signalVersionRange:
		if compare == "" {
			return undecided(analysis, "upstream version missing or invalid for the upstream range comparison")
		}
		return upstreamRangeResult(analysis, compare, res.vulnRange)

	case signalNotAffected:
		return notAffected(analysis, res.why)

	case signalUnboundedAbove:
		if compare == "" {
			return undecided(
				analysis,
				"upstream version missing or invalid for the upstream unbounded-above comparison",
			)
		}
		c := vers.CompareWithScheme(compare, res.lowerBound, genericScheme)
		if c < 0 || (c == 0 && !res.lowerInc) {
			return notAffected(
				analysis,
				"shipped version "+compare+" falls below the affected version range (lower bound: "+res.lowerBound+")",
			)
		}

		return affectedNoRange(
			analysis,
			"shipped version "+compare+" falls within the affected version range"+
				" (lower bound: "+res.lowerBound+"), with no bounding fix",
		)

	case signalAmbiguous:
		slog.Debug("upstream signal ambiguous", "cve", req.CVEID, "why", res.why)

		return undecided(analysis, res.why)

	case signalNone:
		return undecided(analysis, "no usable authority: no Debian verdict and no upstream version signal")
	}

	return undecided(analysis, "no usable authority")
}

func upstreamRangeResult(analysis pkgbuild.Analysis, compare string, vulnRange *vers.Range) Result {
	vulnRange.Scheme = genericScheme

	return Result{
		Outcome:        OutcomeVersionRange,
		Authority:      AuthorityUpstream,
		Basis:          BasisUpstreamDerived,
		Range:          vulnRange,
		CompareVersion: compare,
		Provenance:     analysis.Provenance,
		Why:            "upstream version range " + vers.ToVersString(vulnRange, genericScheme),
	}
}

// affectedNoRange builds a version-less affected result for the upstream authority.
func affectedNoRange(analysis pkgbuild.Analysis, why string) Result {
	return Result{
		Outcome:    OutcomeAffectedNoRange,
		Authority:  AuthorityUpstream,
		Basis:      BasisUpstreamUnfixed,
		Provenance: analysis.Provenance,
		Why:        why,
	}
}

// notAffected builds a not-affected result for the upstream authority.
func notAffected(analysis pkgbuild.Analysis, why string) Result {
	return Result{
		Outcome:    OutcomeNotAffected,
		Authority:  AuthorityUpstream,
		Basis:      BasisNotAffected,
		Provenance: analysis.Provenance,
		Why:        why,
	}
}

// buildUpstreamRange constructs the vulnerable set for the normalized shipped version.
// Containers are not pooled because they can describe products using divergent version encodings.
func buildUpstreamRange(cve *cve_v5.CVEV5, compare string) upstreamResult {
	if cve == nil {
		return upstreamResult{signal: signalNone}
	}

	for _, c := range orderedContainers(cve) {
		if len(c.affected) == 0 && len(c.applicability) == 0 {
			continue
		}

		return fromContainer(c, compare)
	}

	return upstreamResult{signal: signalNone}
}

// upstreamContainer is one source of version signals (a CNA or ADP container).
type upstreamContainer struct {
	affected      []cve_v5.Affected
	applicability []cve_v5.CPEApplicabilityStatement
}

// orderedContainers lists the CVE's containers in authority order, CNA first.
func orderedContainers(cve *cve_v5.CVEV5) []upstreamContainer {
	out := make([]upstreamContainer, 0, 1+len(cve.Containers.ADPContainer))
	out = append(out, upstreamContainer{
		affected:      cve.Containers.CNAContainer.Affected,
		applicability: cve.Containers.CNAContainer.CPEApplicability,
	})
	for _, adp := range cve.Containers.ADPContainer {
		out = append(out, upstreamContainer{affected: adp.Affected, applicability: adp.CPEApplicability})
	}

	return out
}

// fromContainer builds the signal from one container, preferring cpeApplicability.
func fromContainer(c upstreamContainer, compare string) upstreamResult {
	if distinctIdentities(c.affected) > 1 {
		return ambiguous("affected.versions names multiple products; cannot attribute upstream signals")
	}
	if distinctCPEIdentities(c.applicability) > 1 {
		return ambiguous("cpeApplicability names multiple products; cannot attribute upstream signals")
	}

	if len(c.applicability) > 0 {
		if res := fromApplicability(c.applicability, c.affected, compare); res.signal != signalNone {
			return res
		}
	}

	return fromAffected(c.affected, compare)
}
