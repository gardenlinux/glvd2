package affectedness

import (
	"github.com/git-pkgs/vers"
)

// vulnerableSet accumulates interval contributions into a vulnerable range.
// The unbounded-above part is kept as a half-open interval [unboundedAbove.Min, inf).
type vulnerableSet struct {
	intervals      []vers.Interval
	unboundedAbove *vers.Interval
}

// foldUnboundedAbove unions an unbounded-above interval [iv.Min, inf) into the set,
// keeping the smallest lower bound. An empty Min is -inf and absorbs everything.
func (s *vulnerableSet) foldUnboundedAbove(iv vers.Interval) {
	if s.unboundedAbove == nil {
		s.unboundedAbove = &iv

		return
	}

	if s.unboundedAbove.Min == "" || iv.Min == "" {
		s.unboundedAbove.Min, s.unboundedAbove.MinInclusive = "", false

		return
	}

	c := vers.CompareWithScheme(iv.Min, s.unboundedAbove.Min, genericScheme)
	if c < 0 || (c == 0 && iv.MinInclusive && !s.unboundedAbove.MinInclusive) {
		s.unboundedAbove.Min, s.unboundedAbove.MinInclusive = iv.Min, iv.MinInclusive
	}
}

func (s *vulnerableSet) contains(version string) bool {
	if s.unboundedAbove != nil && s.unboundedAbove.Min == "" {
		return true
	}
	if !vers.ValidWithScheme(version, genericScheme) {
		return false
	}
	if s.unboundedAbove != nil && s.unboundedAbove.ContainsWithScheme(version, genericScheme) {
		return true
	}

	for _, iv := range s.intervals {
		if iv.ContainsWithScheme(version, genericScheme) {
			return true
		}
	}

	return false
}

func assemble(set vulnerableSet, compare string) upstreamResult {
	if set.unboundedAbove != nil {
		if set.unboundedAbove.Min == "" {
			return upstreamResult{signal: signalUnbounded}
		}
		if len(set.intervals) == 0 {
			return upstreamResult{
				signal:     signalUnboundedAbove,
				lowerBound: set.unboundedAbove.Min,
				lowerInc:   set.unboundedAbove.MinInclusive,
			}
		}

		merged := vers.NewRange(set.intervals)
		merged.Scheme = genericScheme
		merged = merged.Union(vers.NewRange([]vers.Interval{*set.unboundedAbove}))
		if len(merged.Intervals) == 1 && merged.Intervals[0].IsUnbounded() {
			return upstreamResult{signal: signalUnbounded}
		}
		if vers.ValidWithScheme(compare, genericScheme) &&
			set.unboundedAbove.ContainsWithScheme(compare, genericScheme) {
			return upstreamResult{signal: signalUnbounded}
		}

		return upstreamResult{signal: signalVersionRange, vulnRange: vers.NewRange(merged.Intervals)}
	}
	if len(set.intervals) == 0 {
		return upstreamResult{signal: signalNone}
	}

	return upstreamResult{signal: signalVersionRange, vulnRange: vers.NewRange(set.intervals)}
}

// assembleConditioned finalizes a set whose branch-dependent contributions have been resolved.
func assembleConditioned(set vulnerableSet, compare string) upstreamResult {
	if set.unboundedAbove != nil {
		if set.unboundedAbove.ContainsWithScheme(compare, genericScheme) {
			return upstreamResult{signal: signalUnbounded}
		}
		if len(set.intervals) > 0 {
			set.intervals = append(set.intervals, *set.unboundedAbove)
		}
	}
	if len(set.intervals) == 0 {
		return upstreamResult{
			signal: signalNotAffected,
			why:    "no affected block contributes a vulnerable interval for the shipped version",
		}
	}

	merged := vers.NewRange(nil)
	merged.Scheme = genericScheme
	for _, iv := range set.intervals {
		merged = merged.Union(vers.NewRange([]vers.Interval{iv}))
	}

	return upstreamResult{signal: signalVersionRange, vulnRange: vers.NewRange(merged.Intervals)}
}
