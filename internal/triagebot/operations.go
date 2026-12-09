package triagebot

import "github.com/gardenlinux/glvd2/internal/assessment"

// Scopes identify decisions independently of command syntax.
type decisionScope struct {
	decision string
	release  string
	pkg      string
}

// Operations affect one independent manual decision and compete by scope across command types.
// Targets are resolved before selection. Matching uses the starting assessment, and
// applying a winner changes only its decision without resolving targets again.
type operation interface {
	scope() decisionScope
	matches(rec *assessment.Record) bool
	apply(rec *assessment.Record)
}

type screeningChange struct {
	screening assessment.ManualScreening
}

func (c screeningChange) scope() decisionScope {
	return decisionScope{decision: "screening"}
}

func (c screeningChange) matches(rec *assessment.Record) bool {
	return rec.Screening.Manual.Equal(c.screening)
}

func (c screeningChange) apply(rec *assessment.Record) {
	rec.Screening.Manual = c.screening
}

type affectednessChange struct {
	release      string
	packageKey   string
	scopePkg     string
	affectedness *assessment.PackageOverride // Nil removes the manual affectedness decision.
}

func (c affectednessChange) scope() decisionScope {
	return decisionScope{decision: "affectedness", release: c.release, pkg: c.scopePkg}
}

func (c affectednessChange) matches(rec *assessment.Record) bool {
	current, exists := rec.Releases[c.release].Manual.Packages[c.packageKey]

	if c.affectedness == nil {
		return !exists
	}

	return exists && current == *c.affectedness
}

func (c affectednessChange) apply(rec *assessment.Record) {
	rd := rec.Releases[c.release]

	if c.affectedness == nil {
		delete(rd.Manual.Packages, c.packageKey)
	} else {
		if rd.Manual.Packages == nil {
			rd.Manual.Packages = make(map[string]assessment.PackageOverride)
		}

		rd.Manual.Packages[c.packageKey] = *c.affectedness
	}

	rec.Releases[c.release] = rd
}
