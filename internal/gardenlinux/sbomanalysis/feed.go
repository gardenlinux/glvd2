package sbomanalysis

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/gardenlinux/glvd2/internal/github"
	"github.com/gardenlinux/glvd2/internal/whttp"
)

// Consumer receives the same extracted inputs on discovery and reuse.
type Consumer interface {
	// AddAnalysis consumes one included flavor's extracted data.
	// Feed validates the entire release before delivery and never delivers skipped flavors.
	AddAnalysis(analysis Analysis) error
	MissingSBOMSet(ctx context.Context, version string) error
}

// DiscoverFunc enumerates the published SBOM assets for one release.
type DiscoverFunc func(context.Context, string) (github.ReleaseAssets, error)

// FetchFunc downloads and decodes one published asset.
type FetchFunc func(context.Context, github.ReleaseAsset) (*cdx.BOM, error)

// Fetch downloads one SBOM and verifies available upstream integrity metadata.
func Fetch(ctx context.Context, asset github.ReleaseAsset) (*cdx.BOM, error) {
	if err := validateAsset(asset); err != nil {
		return nil, err
	}

	data, _, err := whttp.NewClient().GetRaw(ctx, asset.URL)
	if err != nil {
		return nil, fmt.Errorf("downloading %s: %w", asset.Name, err)
	}

	if int64(len(data)) != asset.Size {
		return nil, fmt.Errorf("asset %s size mismatch", asset.Name)
	}

	if asset.Digest != "" && "sha256:"+checksum(data) != asset.Digest {
		return nil, fmt.Errorf("asset %s digest mismatch", asset.Name)
	}

	if err = ctx.Err(); err != nil {
		return nil, err
	}

	bom := new(cdx.BOM)
	if err = cdx.NewBOMDecoder(bytes.NewReader(data), cdx.BOMFileFormatJSON).Decode(bom); err != nil {
		return nil, fmt.Errorf("decoding %s: %w", asset.Name, err)
	}

	if err = ctx.Err(); err != nil {
		return nil, err
	}

	return bom, nil
}

// Feed uses only selected releases, reusing completed snapshots without discovery.
func Feed(
	ctx context.Context,
	store *Store,
	versions []string,
	thresholds Thresholds,
	discover DiscoverFunc,
	fetch FetchFunc,
	consumers ...Consumer,
) error {
	if err := thresholds.Validate(); err != nil {
		return err
	}

	for _, version := range versions {
		m, analyses, err := store.Load(ctx, version, thresholds)

		switch {
		case errors.Is(err, ErrNotFound):
			slog.Info("discovering published SBOMs", "release", version)
			m, analyses, err = discoverRelease(ctx, store, version, thresholds, discover, fetch)
		case err == nil:
			slog.Info("reusing stored SBOM analysis", "release", version)
		}
		if err != nil {
			slog.Error("SBOM analysis failed", "release", version, "error", err)

			return fmt.Errorf("release %s: %w", version, err)
		}

		coveredFlavors, sourceCount, err := summarizeRelease(ctx, analyses)
		if err != nil {
			return fmt.Errorf("summarizing release %s: %w", version, err)
		}

		slog.Info("validated SBOM analysis", "release", version, "flavors", coveredFlavors,
			"skipped_flavors", len(analyses)-coveredFlavors, "source_packages", sourceCount)

		if err = deliver(ctx, m, analyses, consumers); err != nil {
			return fmt.Errorf("release %s: %w", version, err)
		}
	}

	return nil
}

func discoverRelease(
	ctx context.Context,
	store *Store,
	version string,
	thresholds Thresholds,
	discover DiscoverFunc,
	fetch FetchFunc,
) (Manifest, []Analysis, error) {
	discovery, err := discover(ctx, version)
	if err != nil {
		return Manifest{}, nil, fmt.Errorf("discovering assets: %w", err)
	}

	if discovery.Tag != version {
		return Manifest{}, nil, errors.New("discovery release mismatch")
	}

	analyses := make([]Analysis, 0, len(discovery.Assets))
	for _, asset := range discovery.Assets {
		a, analysisErr := analyzeAsset(ctx, version, asset, fetch)
		if analysisErr != nil {
			return Manifest{}, nil, fmt.Errorf("analyzing asset %s: %w", asset.Name, analysisErr)
		}

		analyses = append(analyses, a)
	}

	analyses = sortAnalyses(analyses)
	m, err := store.Save(ctx, discovery, analyses, thresholds)
	if err != nil {
		return m, nil, err
	}

	for _, a := range analyses {
		if a.SkipReason != "" {
			continue
		}

		count, validationErr := validateAnalysis(ctx, a)
		if validationErr != nil {
			return m, nil, validationErr
		}

		slog.Info("analyzed published SBOM", "release", version, "flavor", a.Flavor, "source_packages", count)
	}

	return m, analyses, nil
}

func analyzeAsset(ctx context.Context, version string, asset github.ReleaseAsset, fetch FetchFunc) (Analysis, error) {
	if err := ctx.Err(); err != nil {
		return Analysis{}, err
	}

	if err := validateAsset(asset); err != nil {
		return Analysis{}, err
	}

	bom, err := fetch(ctx, asset)
	if err != nil {
		return Analysis{}, err
	}

	return Extract(ctx, version, asset, bom)
}

func deliver(ctx context.Context, m Manifest, analyses []Analysis, consumers []Consumer) error {
	if len(m.Analyses) == 0 {
		slog.Warn("release has zero published SBOM assets, using InRelease fallback", "release", m.Release)
		for _, consumer := range consumers {
			if err := ctx.Err(); err != nil {
				return err
			}
			if err := consumer.MissingSBOMSet(ctx, m.Release); err != nil {
				return err
			}
		}

		return nil
	}

	for _, a := range analyses {
		if err := ctx.Err(); err != nil {
			return err
		}

		if a.SkipReason != "" {
			slog.Warn("skipping SBOM flavor, outside assessment coverage", "release", m.Release,
				"flavor", a.Flavor, "asset", a.Asset.Name, "reason", a.SkipReason)
			continue
		}

		for _, consumer := range consumers {
			if err := ctx.Err(); err != nil {
				return err
			}
			if err := consumer.AddAnalysis(a); err != nil {
				return err
			}
		}
	}

	return nil
}
