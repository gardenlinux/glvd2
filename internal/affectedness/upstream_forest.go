package affectedness

import (
	"regexp"
	"strings"

	"github.com/gardenlinux/glvd2/internal/model/cve_v5"
	"github.com/git-pkgs/vers"
)

var majorMinorRE = regexp.MustCompile(`^([0-9]+)\.([0-9]+)`)

// branchCutoffRE matches a per-branch cutoff lessThanOrEqual of exactly major.minor.*,
// capturing the major.minor branch key. Anything else with a .* suffix is not a branch cutoff.
var branchCutoffRE = regexp.MustCompile(`^([0-9]+\.[0-9]+)\.\*$`)

// majorMinor extracts the leading major.minor of a dotted version ("6.6.30" -> "6.6").
func majorMinor(v string) (string, bool) {
	m := majorMinorRE.FindStringSubmatch(v)
	if m == nil {
		return "", false
	}

	return m[1] + "." + m[2], true
}

// branchForest describes one affected block's introduction and per-branch fixes.
type branchForest struct {
	introducedAt string            // full introduction version ("" if none)
	branches     map[string]string // "X.Y" -> fixed-at version
	catchAllFix  string            // "<= *" catch-all (trunk) fix ("" if none)
}

func (f *branchForest) contribution(branch, compare string) (vers.Interval, contribution) {
	// An empty contribution here must not discard another block's backported interval.
	if f.introducedAt != "" && vers.CompareWithScheme(compare, f.introducedAt, genericScheme) < 0 {
		return vers.Interval{}, contribSkip
	}

	fix := f.branches[branch]
	if fix == "" && f.aboveHighestBranch(branch) {
		fix = f.catchAllFix
	}
	if fix == "" {
		return vers.NewInterval(f.introducedAt, "", f.introducedAt != "", false), contribUnbounded
	}

	if f.introducedAt != "" && vers.CompareWithScheme(f.introducedAt, fix, genericScheme) >= 0 {
		return vers.Interval{}, contribSkip
	}

	return upperBounded(f.introducedAt, fix, false), contribInterval
}

// aboveHighestBranch reports whether branch sorts above every listed named branch.
func (f *branchForest) aboveHighestBranch(branch string) bool {
	for b := range f.branches {
		if vers.CompareWithScheme(branch, b, genericScheme) <= 0 {
			return false
		}
	}

	return true
}

// forestBuilder accumulates one affected object's items before producing a forest.
// It defers the introduced-at decision until the whole object is read, because the
// introduction point can be stated two ways that must be reconciled.
type forestBuilder struct {
	branches        map[string]string
	catchAllFix     string
	introducedFloor string // upper bound of the {version:"0", lessThan:L, unaffected} floor
	introducedBare  string // the bare {version:V, affected} introduction point
}

// forestFromVersions parses non-git versions into a branch fix map.
func forestFromVersions(versions []cve_v5.Version, defaultStatus cve_v5.VersionStatusType) (*branchForest, bool) {
	b := &forestBuilder{branches: map[string]string{}}

	for _, ver := range versions {
		if !b.absorb(ver, defaultStatus) {
			return nil, false
		}
	}

	return b.build()
}

// build reconciles the accumulated items into a forest or returns false when the object is malformed.
func (b *forestBuilder) build() (*branchForest, bool) {
	if len(b.branches) == 0 && b.catchAllFix == "" {
		return nil, false
	}

	introducedAt := b.introducedFloor
	if b.introducedFloor == "" {
		introducedAt = b.introducedBare
	} else if b.introducedBare != "" &&
		vers.CompareWithScheme(b.introducedBare, b.introducedFloor, genericScheme) < 0 {
		return nil, false
	}

	return &branchForest{
		introducedAt: introducedAt,
		branches:     b.branches,
		catchAllFix:  b.catchAllFix,
	}, true
}

// absorb rejects items whose meaning cannot be expressed by a branch fix map.
func (b *forestBuilder) absorb(ver cve_v5.Version, defaultStatus cve_v5.VersionStatusType) bool {
	if len(ver.Changes) > 0 || bothSet(ver.LessThan, ver.LessThanOrEqual) {
		return false
	}

	status := ver.Status
	if status == "" {
		status = defaultStatus
	}

	switch {
	case ver.LessThanOrEqual == "*":
		// The catch-all trunk fix: everything above the highest named branch is fixed at ver.Version,
		// so the item must be marked unaffected.
		if status != cve_v5.StatusUnaffected || !vers.ValidWithScheme(ver.Version, genericScheme) {
			return false
		}
		b.catchAllFix = ver.Version

		return true
	case strings.HasSuffix(ver.LessThanOrEqual, ".*"):
		// A per-branch cutoff: the branch is fixed from ver.Version onward, so the item
		// must be unaffected, lessThanOrEqual must be exactly major.minor.*, and the
		// fixed-at version must belong to the branch it closes off.
		if status != cve_v5.StatusUnaffected || !vers.ValidWithScheme(ver.Version, genericScheme) {
			return false
		}
		m := branchCutoffRE.FindStringSubmatch(ver.LessThanOrEqual)
		if m == nil {
			return false
		}
		branch := m[1]
		if mm, ok := majorMinor(ver.Version); !ok || mm != branch {
			return false
		}
		b.branches[branch] = ver.Version

		return true
	case ver.LessThan != "" && isUnboundedMarker(ver.Version):
		// The introduced lower bound: everything below lessThan is not vulnerable.
		if status != cve_v5.StatusUnaffected || !vers.ValidWithScheme(ver.LessThan, genericScheme) {
			return false
		}
		b.introducedFloor = ver.LessThan

		return true
	case ver.LessThan == "" && ver.LessThanOrEqual == "":
		// A bare introduced point (e.g. {version:"4.17", status:"affected"}).
		// It marks where the vulnerability enters, so it must be affected and a parseable version,
		// which also rejects non-git commit-hash items that declare no bounds.
		if status != cve_v5.StatusAffected || !vers.ValidWithScheme(ver.Version, genericScheme) {
			return false
		}
		if _, ok := majorMinor(ver.Version); !ok {
			return false
		}
		if b.introducedBare == "" {
			b.introducedBare = ver.Version
		}

		return true
	}

	return false
}
