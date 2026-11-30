package sbomanalysis

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"

	"github.com/gardenlinux/glvd2/internal/debian"
	"github.com/gardenlinux/glvd2/internal/gardenlinux/glrd"
	"github.com/gardenlinux/glvd2/internal/github"
	"github.com/gardenlinux/glvd2/internal/purl"
)

// ErrBelowThreshold reports a release that must not be trusted as inventory.
var ErrBelowThreshold = errors.New("SBOM analysis below sanity threshold")

// ErrMultipleVersions reports inconsistent source versions within a release.
var ErrMultipleVersions = errors.New("multiple source versions in SBOM analysis")

// Leave room for the .json suffix within a 255-byte filename.
const maxFlavorLength = 250

var (
	flavorPattern          = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]*$`)
	assetNamePattern       = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]*$`)
	namespacePattern       = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]*$`)
	upstreamVersionPattern = regexp.MustCompile(`^[0-9][A-Za-z0-9.+:~\-]*$`)
	epochPattern           = regexp.MustCompile(`^[0-9]+$`)
	revisionPattern        = regexp.MustCompile(`^[A-Za-z0-9+.~]+$`)
	digestPattern          = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)
)

// Thresholds applies only to releases with published SBOM assets.
type Thresholds struct {
	MinFlavors                  int `mapstructure:"min_flavors"`
	MinSourcePackagesPerFlavor  int `mapstructure:"min_source_packages_per_flavor"`
	MinSourcePackagesPerRelease int `mapstructure:"min_source_packages_per_release"`
}

// Validate rejects non-positive thresholds rather than disabling structural checks.
func (t Thresholds) Validate() error {
	if t.MinFlavors <= 0 || t.MinSourcePackagesPerFlavor <= 0 || t.MinSourcePackagesPerRelease <= 0 {
		return errors.New("SBOM sanity thresholds must all be positive")
	}

	return nil
}

func validateFlavor(flavor string) error {
	if len(flavor) > maxFlavorLength || !flavorPattern.MatchString(flavor) {
		return fmt.Errorf("invalid SBOM flavor %q", flavor)
	}

	return nil
}

func validateVersion(version string) error {
	upstream := version
	if epoch, rest, found := strings.Cut(upstream, ":"); found {
		if !epochPattern.MatchString(epoch) {
			return fmt.Errorf("invalid Debian epoch in %q", version)
		}
		upstream = rest
	}

	if i := strings.LastIndexByte(upstream, '-'); i >= 0 {
		if !revisionPattern.MatchString(upstream[i+1:]) {
			return fmt.Errorf("invalid Debian revision in %q", version)
		}
		upstream = upstream[:i]
	}

	if !upstreamVersionPattern.MatchString(upstream) {
		return fmt.Errorf("invalid Debian upstream version in %q", version)
	}

	return nil
}

func validateAsset(asset github.ReleaseAsset) error {
	if asset.ID <= 0 || !assetNamePattern.MatchString(asset.Name) || !strings.HasSuffix(asset.Name, ".sbom") ||
		asset.Size <= 0 {
		return fmt.Errorf("invalid SBOM asset %q (%d)", asset.Name, asset.ID)
	}

	u, err := url.Parse(asset.URL)
	if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") || u.User != nil || u.Fragment != "" {
		return fmt.Errorf("invalid published asset URL %q", asset.URL)
	}

	if asset.Digest != "" && !digestPattern.MatchString(asset.Digest) {
		return fmt.Errorf("unsupported asset digest %q", asset.Digest)
	}

	return nil
}

func addSourcePackage(sources purl.VariantMap[string], sourcePkg SourcePackage) error {
	if err := debian.ValidatePackageName(sourcePkg.Name); err != nil {
		return err
	}

	if !namespacePattern.MatchString(sourcePkg.Namespace) {
		return fmt.Errorf("invalid source namespace %q", sourcePkg.Namespace)
	}

	if err := validateVersion(sourcePkg.Version); err != nil {
		return err
	}

	identity, err := sourcePkg.Package().IdentityPURL()
	if err != nil {
		return err
	}

	existing, found, err := sources.Get(identity)
	if err != nil {
		return err
	}

	if found {
		if existing != sourcePkg.Version {
			return fmt.Errorf("%w: %s has %q and %q", ErrMultipleVersions, identity, existing, sourcePkg.Version)
		}

		return nil
	}

	sources[identity] = sourcePkg.Version

	return nil
}

func validateAnalysis(ctx context.Context, a Analysis) (int, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}

	if err := glrd.ValidateVersion(a.Release); err != nil {
		return 0, err
	}

	if err := validateAsset(a.Asset); err != nil {
		return 0, err
	}

	if err := validateFlavor(a.Flavor); err != nil {
		return 0, err
	}

	if isFIPSFlavor(a.Flavor) {
		if a.SkipReason != skipFIPSFlavor || len(a.SourcePackages) != 0 || len(a.Vendored) != 0 {
			return 0, errors.New(
				"FIPS flavor requires an explicit empty skip record; invalidate existing release snapshot",
			)
		}

		return 0, nil
	}

	if a.SkipReason != "" {
		return 0, fmt.Errorf("unexpected skip reason %q for non-FIPS flavor", a.SkipReason)
	}

	if len(a.SourcePackages) == 0 {
		return 0, errors.New("SBOM has no source packages")
	}

	sources := make(purl.VariantMap[string])
	for i, sourcePkg := range a.SourcePackages {
		if err := ctx.Err(); err != nil {
			return 0, err
		}

		if i > 0 && compareSourcePackages(a.SourcePackages[i-1], sourcePkg) >= 0 {
			return 0, errors.New("sources are not sorted and distinct")
		}

		if err := addSourcePackage(sources, sourcePkg); err != nil {
			return 0, err
		}
	}

	for i, inclusion := range a.Vendored {
		if err := ctx.Err(); err != nil {
			return 0, err
		}

		if i > 0 && a.Vendored[i-1].SourcePackagePURL >= inclusion.SourcePackagePURL {
			return 0, errors.New("vendored sources are not sorted and distinct")
		}

		canon, err := purl.Canonicalize(inclusion.SourcePackagePURL)
		if err != nil || canon != inclusion.SourcePackagePURL {
			return 0, fmt.Errorf("invalid vendored source %q", inclusion.SourcePackagePURL)
		}

		if _, found, lookupErr := sources.Get(inclusion.SourcePackagePURL); lookupErr != nil || !found {
			return 0, fmt.Errorf("vendored source %q absent from packages", inclusion.SourcePackagePURL)
		}

		if len(inclusion.Identifiers) == 0 {
			return 0, errors.New("empty vendored inclusion")
		}

		for j, id := range inclusion.Identifiers {
			if id.PURL == "" && id.CPE == "" {
				return 0, errors.New("empty vendored identifier")
			}

			if j > 0 && compareIdentifiers(inclusion.Identifiers[j-1], id) >= 0 {
				return 0, errors.New("vendored identifiers are not sorted and distinct")
			}
		}
	}

	return len(sources), nil
}

func validateRelease(ctx context.Context, m Manifest, analyses []Analysis, thresholds Thresholds) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	if err := thresholds.Validate(); err != nil {
		return err
	}

	if err := glrd.ValidateVersion(m.Release); err != nil {
		return err
	}

	if m.ReleaseID <= 0 || m.DiscoveredAt.IsZero() {
		return errors.New("invalid SBOM manifest identity")
	}

	if m.Analyses == nil || len(m.Analyses) != len(analyses) {
		return errors.New("manifest references missing or disagree with analyses")
	}

	flavors := make(map[string]bool)
	assets := make(map[int64]bool)
	names := make(map[string]bool)
	for i, a := range analyses {
		if err := ctx.Err(); err != nil {
			return err
		}

		ref := m.Analyses[i]
		if a.Release != m.Release || ref.File != analysisFilename(a.Flavor) {
			return errors.New("analysis disagrees with manifest reference")
		}
		if assets[a.Asset.ID] || names[a.Asset.Name] || flavors[a.Flavor] {
			return fmt.Errorf("duplicate asset or flavor %q", a.Flavor)
		}

		assets[a.Asset.ID], names[a.Asset.Name], flavors[a.Flavor] = true, true, true
		if i > 0 && analyses[i-1].Flavor >= a.Flavor {
			return errors.New("flavors are not sorted and distinct")
		}

		count, err := validateAnalysis(ctx, a)
		if err != nil {
			return fmt.Errorf("flavor %s: %w", a.Flavor, err)
		}
		if a.SkipReason != "" {
			continue
		}

		if count < thresholds.MinSourcePackagesPerFlavor {
			return fmt.Errorf(
				"%w: flavor %s has %d source packages, minimum %d",
				ErrBelowThreshold,
				a.Flavor,
				count,
				thresholds.MinSourcePackagesPerFlavor,
			)
		}
	}

	if len(analyses) == 0 {
		return nil
	}

	coveredFlavors, sourceCount, err := summarizeRelease(ctx, analyses)
	if err != nil {
		return err
	}
	if coveredFlavors < thresholds.MinFlavors || sourceCount < thresholds.MinSourcePackagesPerRelease {
		return fmt.Errorf(
			"%w: release %s has %d covered flavors (%d skipped) and %d source packages, minimum %d and %d",
			ErrBelowThreshold,
			m.Release,
			coveredFlavors,
			len(flavors)-coveredFlavors,
			sourceCount,
			thresholds.MinFlavors,
			thresholds.MinSourcePackagesPerRelease,
		)
	}

	return nil
}

func summarizeRelease(ctx context.Context, analyses []Analysis) (int, int, error) {
	coveredFlavors := 0
	sources := make(purl.VariantMap[string])

	for _, a := range analyses {
		if err := ctx.Err(); err != nil {
			return 0, 0, err
		}
		if a.SkipReason != "" {
			continue
		}

		coveredFlavors++
		for _, sourcePkg := range a.SourcePackages {
			if err := ctx.Err(); err != nil {
				return 0, 0, err
			}
			if err := addSourcePackage(sources, sourcePkg); err != nil {
				return 0, 0, err
			}
		}
	}

	return coveredFlavors, len(sources), nil
}
