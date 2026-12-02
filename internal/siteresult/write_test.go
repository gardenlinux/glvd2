package siteresult_test

import (
	"context"
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/gardenlinux/glvd2/internal/presentation"
	"github.com/gardenlinux/glvd2/internal/siteresult"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestWrite(t *testing.T) {
	t.Parallel()

	for _, outDir := range []string{t.TempDir(), filepath.Join("site output", "run-\"quoted\"-ä")} {
		t.Run(outDir, func(t *testing.T) {
			t.Parallel()

			path := filepath.Join(t.TempDir(), "result.json")
			result := presentation.Result{
				OutDir: outDir,
				Metrics: presentation.RenderMetrics{
					Duration:   time.Second + time.Nanosecond,
					HTMLPages:  123,
					HTMLBytes:  4567,
					AssetFiles: 8,
					AssetBytes: 9012,
				},
			}

			err := siteresult.Write(t.Context(), path, result)
			require.NoError(t, err)

			data, err := os.ReadFile(path) //nolint:gosec // Path is inside the test's temporary directory.
			require.NoError(t, err)

			var got struct {
				OutDir  string           `json:"out_dir"`
				Metrics map[string]int64 `json:"metrics"`
			}
			require.NoError(t, json.Unmarshal(data, &got))

			wantDir, err := filepath.Abs(outDir)
			require.NoError(t, err)

			assert.Equal(t, wantDir, got.OutDir)
			assert.Equal(t, map[string]int64{
				"duration_ns": 1_000_000_001,
				"html_pages":  123,
				"html_bytes":  4567,
				"asset_files": 8,
				"asset_bytes": 9012,
			}, got.Metrics)
			assert.Equal(t, byte('\n'), data[len(data)-1])

			info, err := os.Stat(path)
			require.NoError(t, err)

			assert.Zero(t, info.Mode().Perm()&0o077)
		})
	}
}

func TestRejectExistingDestination(t *testing.T) {
	t.Parallel()

	for _, kind := range []string{"file", "directory", "symlink", "dangling symlink"} {
		t.Run(kind, func(t *testing.T) {
			t.Parallel()

			dir := t.TempDir()
			path := filepath.Join(dir, "result.json")
			target := filepath.Join(dir, "target.json")
			original := []byte("previous result\n")

			switch kind {
			case "file":
				require.NoError(t, os.WriteFile(path, original, 0o600))
			case "directory":
				require.NoError(t, os.Mkdir(path, 0o700))
			case "symlink":
				require.NoError(t, os.WriteFile(target, original, 0o600))
				require.NoError(t, os.Symlink(target, path))
			case "dangling symlink":
				require.NoError(t, os.Symlink(target, path))
			}

			err := siteresult.Write(t.Context(), path, presentation.Result{OutDir: dir})
			require.ErrorIs(t, err, fs.ErrExist)

			_, err = os.Lstat(path)
			require.NoError(t, err)

			switch kind {
			case "file", "symlink":
				data, readErr := os.ReadFile(path) //nolint:gosec // Path is inside the test's temporary directory.
				require.NoError(t, readErr)
				assert.Equal(t, original, data)
			case "directory":
				assert.DirExists(t, path)
			case "dangling symlink":
				assert.NoFileExists(t, target)
			}
		})
	}
}

func TestWriteRejectsEmptyResult(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "result.json")

	err := siteresult.Write(t.Context(), path, presentation.Result{})
	require.Error(t, err)

	assert.NoFileExists(t, path)
}

func TestWriteCanceled(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	path := filepath.Join(dir, "result.json")
	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	err := siteresult.Write(ctx, path, presentation.Result{OutDir: dir})
	require.ErrorIs(t, err, context.Canceled)

	assert.NoFileExists(t, path)
}

func TestWriteMissingParent(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	path := filepath.Join(dir, "missing", "result.json")

	err := siteresult.Write(t.Context(), path, presentation.Result{OutDir: dir})
	require.ErrorIs(t, err, fs.ErrNotExist)

	assert.NoDirExists(t, filepath.Dir(path))
}
