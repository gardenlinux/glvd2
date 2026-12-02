// Package siteresult writes the successful render handoff for external deployment tools.
package siteresult

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/gardenlinux/glvd2/internal/presentation"
)

const filePermissions = 0o600

type resultFile struct {
	OutDir  string        `json:"out_dir"`
	Metrics renderMetrics `json:"metrics"`
}

type renderMetrics struct {
	DurationNS int64 `json:"duration_ns"`
	HTMLPages  int   `json:"html_pages"`
	HTMLBytes  int64 `json:"html_bytes"`
	AssetFiles int   `json:"asset_files"`
	AssetBytes int64 `json:"asset_bytes"`
}

// Write records a successful render using an absolute output directory.
// The destination must not exist and its parent must already exist.
// Consumers must require pipeline success before reading the file.
func Write(ctx context.Context, path string, result presentation.Result) (err error) {
	if err = ctx.Err(); err != nil {
		return err
	}

	if result.OutDir == "" {
		return errors.New("site result has no output directory")
	}

	outDir, err := filepath.Abs(result.OutDir)
	if err != nil {
		return fmt.Errorf("resolving site output directory: %w", err)
	}

	data, err := json.Marshal(resultFile{
		OutDir: outDir,
		Metrics: renderMetrics{
			DurationNS: result.Metrics.Duration.Nanoseconds(),
			HTMLPages:  result.Metrics.HTMLPages,
			HTMLBytes:  result.Metrics.HTMLBytes,
			AssetFiles: result.Metrics.AssetFiles,
			AssetBytes: result.Metrics.AssetBytes,
		},
	})
	if err != nil {
		return fmt.Errorf("encoding site result: %w", err)
	}

	// Exclusive creation refuses stale results and does not follow destination symlinks.
	//nolint:gosec // The operator selects the destination.
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, filePermissions)
	if err != nil {
		return fmt.Errorf("creating site result %q: %w", path, err)
	}
	defer func() {
		if closeErr := file.Close(); closeErr != nil {
			err = errors.Join(err, fmt.Errorf("closing site result %q: %w", path, closeErr))
		}

		if err != nil {
			if removeErr := os.Remove(path); removeErr != nil {
				err = errors.Join(err, fmt.Errorf("removing failed site result %q: %w", path, removeErr))
			}
		}
	}()

	if _, err = file.Write(append(data, '\n')); err != nil {
		return fmt.Errorf("writing site result %q: %w", path, err)
	}

	return ctx.Err()
}
