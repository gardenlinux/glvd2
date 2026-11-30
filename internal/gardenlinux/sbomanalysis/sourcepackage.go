package sbomanalysis

import (
	"encoding/json"
	"fmt"

	"github.com/gardenlinux/glvd2/internal/gardenlinux/packages"
	packageurl "github.com/package-url/packageurl-go"
)

// SourcePackage is a source-resolved package serialized as a canonical versioned PURL.
type SourcePackage struct {
	Name      string
	Namespace string
	Version   string
}

// Package returns the source-resolved consumer input without reconstructing a BOM.
func (s SourcePackage) Package() packages.Package {
	return packages.Package{Source: s.Name, Namespace: s.Namespace, SourceVersion: s.Version}
}

// MarshalJSON encodes the source package identity and version as a PURL string.
func (s SourcePackage) MarshalJSON() ([]byte, error) {
	identity, err := s.Package().VersionedIdentityPURL()
	if err != nil {
		return nil, fmt.Errorf("encoding source PURL: %w", err)
	}

	data, err := json.Marshal(identity)
	if err != nil {
		return nil, fmt.Errorf("encoding source PURL JSON: %w", err)
	}

	return data, nil
}

// UnmarshalJSON decodes a canonical versioned Debian source PURL.
func (s *SourcePackage) UnmarshalJSON(data []byte) error {
	var raw string
	if err := json.Unmarshal(data, &raw); err != nil {
		return fmt.Errorf("decoding source PURL JSON: %w", err)
	}

	parsed, err := packageurl.FromString(raw)
	if err != nil {
		return fmt.Errorf("parsing source PURL: %w", err)
	}

	pkg := SourcePackage{Name: parsed.Name, Namespace: parsed.Namespace, Version: parsed.Version}

	canonical, err := pkg.Package().VersionedIdentityPURL()
	if err != nil {
		return fmt.Errorf("canonicalizing source PURL: %w", err)
	}

	if raw != canonical {
		return fmt.Errorf("source PURL %q is not a canonical versioned Debian identity", raw)
	}

	*s = pkg

	return nil
}
