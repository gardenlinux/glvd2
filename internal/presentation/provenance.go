package presentation

import "github.com/gardenlinux/glvd2/internal/assessment"

type provenanceView struct {
	Effective      string
	Automatic      string
	OverrideReason string
	Overridden     bool
}

func buildProvenanceView(ps assessment.PackageStatus) provenanceView {
	view := provenanceView{Effective: ps.Provenance}
	if override := ps.ProvenanceOverride; override != nil {
		view.Automatic = override.Automatic.Provenance
		view.OverrideReason = override.Configured.Reason
		view.Overridden = true
	}

	return view
}
