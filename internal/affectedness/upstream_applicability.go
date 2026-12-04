package affectedness

import (
	"github.com/gardenlinux/glvd2/internal/model/cve_v5"
	"github.com/git-pkgs/vers"
)

// fromApplicability builds the vulnerable set from cpeApplicability cpeMatch bounds.
// Matches without separate bounds defer to affected.versions.
// Overlapping vulnerable intervals are the fingerprint of multi-branch data and route
// to the affected.versions branch map rather than a flattened, over-reporting union.
func fromApplicability(
	statements []cve_v5.CPEApplicabilityStatement, affected []cve_v5.Affected, compare string,
) upstreamResult {
	var intervals []vers.Interval
	missingBounds := false

	for _, stmt := range statements {
		for _, node := range stmt.Nodes {
			// AND combinations and negated nodes need semantics we do not model.
			if node.Negate || node.Operator == cve_v5.OperatorAnd {
				return ambiguous("applicability AND/negate node not modelled")
			}

			for _, match := range node.CPEMatch {
				iv, kind := matchContribution(match)
				if kind == contribAmbiguous {
					return ambiguous("applicability cpeMatch exception or invalid bounds")
				}
				if kind == contribSkip {
					missingBounds = true
					continue
				}

				intervals = append(intervals, iv)
			}
		}
	}

	if missingBounds {
		return upstreamResult{signal: signalNone}
	}

	if overlapping(intervals) {
		return fromAffected(affected, compare)
	}

	var set vulnerableSet
	for _, iv := range intervals {
		if iv.Max == "" {
			set.foldUnboundedAbove(iv)
		} else {
			set.intervals = append(set.intervals, iv)
		}
	}

	return assemble(set, compare)
}

// matchContribution reads one cpeMatch's version bounds into an interval contribution.
func matchContribution(m cve_v5.CPEMatch) (vers.Interval, contribution) {
	// A vulnerable: false exception would require set subtraction.
	if !m.Vulnerable {
		return vers.Interval{}, contribAmbiguous
	}

	if bothSet(m.VersionStartIncluding, m.VersionStartExcluding) ||
		bothSet(m.VersionEndIncluding, m.VersionEndExcluding) {
		return vers.Interval{}, contribAmbiguous
	}

	// Without separate bounds, the version may be encoded in criteria, which we do not interpret.
	if m.VersionStartIncluding == "" && m.VersionStartExcluding == "" &&
		m.VersionEndIncluding == "" && m.VersionEndExcluding == "" {
		return vers.Interval{}, contribSkip
	}

	start, startInc := m.VersionStartExcluding, false
	if m.VersionStartIncluding != "" {
		start, startInc = m.VersionStartIncluding, true
	}
	if isUnboundedMarker(start) {
		start, startInc = "", false
	}

	end, endInc := m.VersionEndExcluding, false
	if m.VersionEndIncluding != "" {
		end, endInc = m.VersionEndIncluding, true
	}

	return intervalContribution(vers.NewInterval(start, end, startInc, endInc))
}

// overlapping reports whether any two intervals share versions (not pairwise disjoint).
func overlapping(intervals []vers.Interval) bool {
	for i := range intervals {
		for j := i + 1; j < len(intervals); j++ {
			if intervals[i].OverlapsWithScheme(intervals[j], genericScheme) {
				return true
			}
		}
	}

	return false
}
