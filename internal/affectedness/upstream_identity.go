package affectedness

import (
	"strings"

	"github.com/gardenlinux/glvd2/internal/cpe"
	"github.com/gardenlinux/glvd2/internal/model/cve_v5"
)

// genericIdentity is the identity key for entries that carry no product identifier.
// A specific identifier alongside this generic one yields more than one distinct identity,
// which is treated as ambiguous.
const genericIdentity = "\x00generic\x00"

// distinctIdentities counts the distinct product identities across affected entries.
func distinctIdentities(entries []cve_v5.Affected) int {
	seen := make(map[string]struct{})

	for _, entry := range entries {
		seen[affectedIdentity(entry)] = struct{}{}
	}

	return len(seen)
}

// affectedIdentity derives a single product identity for an affected entry.
// Used only to count distinct products within a source rather than to identify a package externally.
// Identifiers are consulted in order of how commonly they appear in real CVE data, not by precision.
// vendor/product covers almost every entry, a CPE folds into the same vendor/product namespace,
// and the collectionURL/packageName pair and packageURL are rare.
// [genericIdentity] means nothing identifies it specifically.
func affectedIdentity(entry cve_v5.Affected) string {
	vendor := strings.ToLower(strings.TrimSpace(entry.Vendor))
	product := strings.ToLower(strings.TrimSpace(entry.Product))
	if vendor != "" || product != "" {
		return "vp:" + vendor + "\x00" + product
	}

	for _, criteria := range entry.CPEs {
		// if possible reduce CPE to its vendor:product data
		if id := cpeMatchIdentity(criteria); id != genericIdentity {
			return id
		}
	}

	collection := strings.ToLower(strings.TrimSpace(entry.CollectionURL))
	name := strings.ToLower(strings.TrimSpace(entry.PackageName))
	if collection != "" || name != "" {
		return "pkg:" + collection + "\x00" + name
	}

	if purl := strings.ToLower(strings.TrimSpace(entry.PackageURL)); purl != "" {
		return "purl:" + purl
	}

	return genericIdentity
}

// distinctCPEIdentities counts the distinct product identities across every cpeApplicability cpeMatch criteria.
func distinctCPEIdentities(statements []cve_v5.CPEApplicabilityStatement) int {
	seen := make(map[string]struct{})

	for _, stmt := range statements {
		for _, node := range stmt.Nodes {
			for _, match := range node.CPEMatch {
				seen[cpeMatchIdentity(match.Criteria)] = struct{}{}
			}
		}
	}

	return len(seen)
}

// cpeMatchIdentity derives the vendor:product identity from a cpeMatch criteria,
// falling back to [genericIdentity] when the criteria is unparseable or names no
// concrete vendor or product.
func cpeMatchIdentity(criteria string) string {
	wfn, err := cpe.Parse(criteria)
	if err != nil {
		return genericIdentity
	}

	vendor := identityPart(wfn.Vendor)
	product := identityPart(wfn.Product)
	if vendor == "" && product == "" {
		return genericIdentity
	}

	return "vp:" + vendor + "\x00" + product
}

// identityPart returns the lowercased string value of a WFN attribute,
// or empty when the attribute is ANY or NA and therefore not identifying.
func identityPart(av cpe.AttributeValue) string {
	if av.IsString() {
		return strings.ToLower(av.Value)
	}

	return ""
}
