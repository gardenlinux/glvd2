package affectedness

import (
	"github.com/gardenlinux/glvd2/internal/model/cve_v5"
	"github.com/git-pkgs/vers"
)

// fromAffected converts every same-identity block into one affected set.
func fromAffected(entries []cve_v5.Affected, compare string) upstreamResult {
	var set vulnerableSet

	// flatIntervals collects intervals from blocks without branch maps.
	// Branch-map intervals are already branch-resolved and must not participate in the overlap.
	var flatIntervals []vers.Interval
	hasBranchMap := false
	hasUnknownDefault := false

	for _, entry := range entries {
		switch entry.DefaultStatus {
		case cve_v5.StatusAffected, cve_v5.StatusUnaffected, cve_v5.StatusUnknown, "":
		default:
			return ambiguous("affected.versions unrecognised defaultStatus")
		}

		hasUnknownDefault = hasUnknownDefault || entry.DefaultStatus == cve_v5.StatusUnknown ||
			entry.DefaultStatus == ""

		if len(entry.Versions) == 0 {
			if entry.DefaultStatus == cve_v5.StatusAffected {
				set.foldUnboundedAbove(vers.Interval{})
			}

			continue
		}

		versions := nonGitVersions(entry.Versions)
		if len(versions) == 0 {
			continue
		}

		if entry.DefaultStatus == cve_v5.StatusAffected {
			iv, kind, ok := branchEntryContribution(versions, compare)
			if !ok {
				return ambiguous("affected.versions baseline-affected block cannot be resolved")
			}

			switch kind {
			case contribUnbounded:
				set.foldUnboundedAbove(iv)
			case contribInterval:
				set.intervals = append(set.intervals, iv)
			case contribSkip, contribAmbiguous:
				// contribAmbiguous is unreachable: branchEntryContribution returns ok=false for it.
			}

			hasBranchMap = true

			continue
		}

		for _, ver := range versions {
			iv, kind := versionContribution(ver, entry.DefaultStatus)
			switch kind {
			case contribAmbiguous:
				return ambiguous("affected.versions item not safe to interpret")
			case contribUnbounded:
				set.foldUnboundedAbove(iv)
				flatIntervals = append(flatIntervals, iv)
			case contribInterval:
				set.intervals = append(set.intervals, iv)
				flatIntervals = append(flatIntervals, iv)
			case contribSkip:
			}
		}
	}

	if ambiguousIntervalOverlap(flatIntervals) {
		return ambiguous("affected.versions has overlapping intervals without a common branch")
	}

	if hasUnknownDefault && !set.contains(compare) {
		return ambiguous("affected.versions has an unknown default and no affected interval covers the shipped version")
	}

	if hasBranchMap {
		return assembleConditioned(set, compare)
	}

	return assemble(set, compare)
}

func nonGitVersions(versions []cve_v5.Version) []cve_v5.Version {
	out := make([]cve_v5.Version, 0, len(versions))

	for _, ver := range versions {
		if ver.VersionType != "git" {
			out = append(out, ver)
		}
	}

	return out
}

// branchEntryContribution resolves the single interval contributed by a baseline-affected entry via its branch map.
// Returns ok=false when the entry cannot be interpreted.
func branchEntryContribution(versions []cve_v5.Version, compare string) (vers.Interval, contribution, bool) {
	forest, ok := forestFromVersions(versions, cve_v5.StatusAffected)
	if !ok {
		return vers.Interval{}, contribSkip, false
	}

	if compare == "" {
		return vers.Interval{}, contribSkip, false
	}

	branch, ok := majorMinor(compare)
	if !ok {
		return vers.Interval{}, contribSkip, false
	}

	iv, kind := forest.contribution(branch, compare)
	if kind == contribAmbiguous {
		return vers.Interval{}, contribSkip, false
	}

	return iv, kind, true
}

// ambiguousIntervalOverlap distinguishes same-branch overlap from an unresolved forest.
func ambiguousIntervalOverlap(intervals []vers.Interval) bool {
	for i, left := range intervals {
		for _, right := range intervals[i+1:] {
			if !left.OverlapsWithScheme(right, genericScheme) {
				continue
			}

			branch, ok := intervalBranch(left)
			other, otherOK := intervalBranch(right)
			if !ok || !otherOK || branch != other {
				return true
			}
		}
	}

	return false
}

func intervalBranch(iv vers.Interval) (string, bool) {
	lower, lowerOK := majorMinor(iv.Min)
	upper, upperOK := majorMinor(iv.Max)

	return lower, lowerOK && upperOK && lower == upper
}

// versionContribution reads one affected.versions item into an interval contribution.
func versionContribution(ver cve_v5.Version, defaultStatus cve_v5.VersionStatusType) (vers.Interval, contribution) {
	if len(ver.Changes) > 0 {
		return vers.Interval{}, contribAmbiguous
	}

	status := ver.Status
	if status == "" {
		status = defaultStatus
	}

	switch status {
	case cve_v5.StatusAffected:
		return affectedInterval(ver)
	case cve_v5.StatusUnaffected:
		return vers.Interval{}, contribSkip
	case cve_v5.StatusUnknown:
		return vers.Interval{}, contribAmbiguous
	}

	// Absent or unrecognised status is not safe to interpret.
	return vers.Interval{}, contribAmbiguous
}

// affectedInterval builds the interval for an affected version item.
func affectedInterval(ver cve_v5.Version) (vers.Interval, contribution) {
	if bothSet(ver.LessThan, ver.LessThanOrEqual) {
		return vers.Interval{}, contribAmbiguous
	}

	lower := ver.Version
	if isUnboundedMarker(lower) {
		lower = ""
	}

	switch {
	case ver.LessThan == "*":
		return intervalContribution(vers.NewInterval(lower, "", lower != "", false))
	case ver.LessThan != "":
		return intervalContribution(upperBounded(lower, ver.LessThan, false))
	case ver.LessThanOrEqual != "":
		return intervalContribution(upperBounded(lower, ver.LessThanOrEqual, true))
	case lower == "":
		return vers.Interval{}, contribUnbounded
	default:
		// A single affected version with no range is an exact point.
		return intervalContribution(vers.ExactInterval(lower))
	}
}

// upperBounded builds an interval with the given upper bound and an optional lower bound.
func upperBounded(lower, upper string, upperInclusive bool) vers.Interval {
	if lower == "" {
		return vers.LessThanInterval(upper, upperInclusive)
	}

	return vers.NewInterval(lower, upper, true, upperInclusive)
}
