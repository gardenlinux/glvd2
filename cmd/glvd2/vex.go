package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/gardenlinux/glvd2/internal/assessment"
	"github.com/gardenlinux/glvd2/internal/config"
	"github.com/gardenlinux/glvd2/internal/gardenlinux/glrd"
	"github.com/gardenlinux/glvd2/internal/gardenlinux/sbomanalysis"
	"github.com/gardenlinux/glvd2/internal/github"
	"github.com/gardenlinux/glvd2/internal/vex"
	"github.com/google/uuid"
	"github.com/spf13/cobra"
)

type vexOptions struct {
	Release string
	Flavor  string
	Output  string
}

// newVexCmd writes a CycloneDX VEX document for the assessed CVEs of one image flavor.
func newVexCmd(cfg *config.AppConfig) *cobra.Command {
	var opts vexOptions
	cmd := &cobra.Command{
		Use:     "vex",
		Short:   "Write a CycloneDX VEX document for the CVEs of one image flavor",
		Args:    cobra.NoArgs,
		GroupID: "debug",
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runVex(cmd.Context(), cfg, opts)
		},
	}

	cmd.Flags().StringVar(&opts.Release, "release", "", "Garden Linux release, e.g. 2150.17.0")
	cmd.Flags().StringVar(&opts.Flavor, "flavor", "", "flavor cname, e.g. aws-gardener_prod-amd64-2150.17.0")
	cmd.Flags().StringVar(&opts.Output, "output", "", "output file (default: stdout)")
	// MarkFlagRequired only errors when the flag is unregistered, which cannot happen here.
	_ = cmd.MarkFlagRequired("release")
	_ = cmd.MarkFlagRequired("flavor")

	return cmd
}

func runVex(ctx context.Context, cfg *config.AppConfig, opts vexOptions) (err error) {
	if err = glrd.ValidateVersion(opts.Release); err != nil {
		return err
	}

	// Same SBOM path as the pipeline: stored analyses are reused, missing ones are downloaded.
	thresholds := sbomanalysis.Thresholds{
		MinFlavors:                  cfg.SBOMSanityChecks.MinFlavors,
		MinSourcePackagesPerFlavor:  cfg.SBOMSanityChecks.MinSourcePackagesPerFlavor,
		MinSourcePackagesPerRelease: cfg.SBOMSanityChecks.MinSourcePackagesPerRelease,
	}
	collector := vex.NewFlavorCollector(opts.Flavor)
	err = sbomanalysis.Feed(
		ctx, sbomanalysis.NewStore(cfg.SBOMAnalysisDir), []string{opts.Release}, thresholds,
		github.DiscoverSBOMs, sbomanalysis.Fetch, collector,
	)
	if err != nil {
		return fmt.Errorf("loading SBOMs: %w", err)
	}

	analysis, err := collector.Analysis()
	if err != nil {
		return err
	}

	// The stored analysis only keeps source packages; the components need the SBOM's own PURLs.
	// Fetch verifies size and digest of the published asset.
	sbom, err := sbomanalysis.Fetch(ctx, analysis.Asset)
	if err != nil {
		return fmt.Errorf("downloading SBOM of flavor: %w", err)
	}

	bom, err := vex.Build(ctx, assessment.NewStore(cfg), analysis, sbom, vex.Options{
		Timestamp:       time.Now().UTC().Format(time.RFC3339),
		SerialNumber:    "urn:uuid:" + uuid.NewString(),
		SiteBaseURL:     cfg.SiteBaseURL,
		IssueRepository: cfg.IssueRepository,
	})
	if err != nil {
		return fmt.Errorf("building VEX: %w", err)
	}

	var out io.Writer = os.Stdout
	if opts.Output != "" {
		f, createErr := os.Create(opts.Output)
		if createErr != nil {
			return fmt.Errorf("creating output file: %w", createErr)
		}
		defer func() { err = errors.Join(err, f.Close()) }()
		out = f
	}

	return vex.Write(out, bom)
}
