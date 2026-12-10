package versioneddir_test

import (
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gardenlinux/glvd2/internal/versioneddir"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func writeFile(t *testing.T, path, content string) {
	t.Helper()

	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o755))
	require.NoError(t, os.WriteFile(path, []byte(content), 0o644))
}

func assertContent(t *testing.T, path, expected string) {
	t.Helper()

	data, err := os.ReadFile(path) //nolint:gosec // reads only temporary test files
	require.NoError(t, err)

	assert.Equal(t, expected, string(data))
}

func TestPrepareCreatesDirectory(t *testing.T) {
	t.Parallel()

	dir := filepath.Join(t.TempDir(), "new", "data")
	require.NoError(t, versioneddir.Prepare(t.Context(), dir, 1))

	assertContent(t, filepath.Join(dir, "version.json"), "{\n  \"version\": 1\n}\n")
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	require.Len(t, entries, 1)
	assert.Equal(t, "version.json", entries[0].Name())

	for _, path := range []string{dir, filepath.Join(dir, "version.json")} {
		info, statErr := os.Stat(path)
		require.NoError(t, statErr)

		allowed := fs.FileMode(0o644)
		if info.IsDir() {
			allowed = 0o755
		}

		assert.Zero(t, info.Mode().Perm() & ^allowed)
	}
}

func TestPrepareMatchingVersionLeavesContentsUntouched(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	marker := filepath.Join(dir, "version.json")
	data := filepath.Join(dir, "nested", "data.json")
	writeFile(t, marker, "{\"version\": 7}\n")
	writeFile(t, data, "retained")
	old := time.Unix(1000000, 0)

	paths := []string{dir, marker, data}
	before := make([]fs.FileInfo, len(paths))
	for i, path := range paths {
		require.NoError(t, os.Chtimes(path, old, old))
		info, err := os.Stat(path)
		require.NoError(t, err)
		before[i] = info
	}

	require.NoError(t, versioneddir.Prepare(t.Context(), dir, 7))

	assertContent(t, marker, "{\"version\": 7}\n")
	assertContent(t, data, "retained")
	for i, path := range paths {
		after, err := os.Stat(path)
		require.NoError(t, err)
		assert.True(t, os.SameFile(before[i], after), path)
		assert.Equal(t, before[i].ModTime(), after.ModTime(), path)
	}
}

func TestPrepareResetsStaleDirectory(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name   string
		marker string
	}{
		{name: "legacy"},
		{name: "upgrade", marker: `{"version": 1}`},
		{name: "downgrade", marker: `{"version": 3}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			dir := t.TempDir()
			writeFile(t, filepath.Join(dir, "nested", "data.json"), "stale")
			writeFile(t, filepath.Join(dir, "old.json"), "stale")
			if tc.marker != "" {
				writeFile(t, filepath.Join(dir, "version.json"), tc.marker)
			}

			require.NoError(t, versioneddir.Prepare(t.Context(), dir, 2))

			assert.NoDirExists(t, filepath.Join(dir, "nested"))
			assert.NoFileExists(t, filepath.Join(dir, "old.json"))
			assertContent(t, filepath.Join(dir, "version.json"), "{\n  \"version\": 2\n}\n")
		})
	}
}

func TestPrepareRejectsInvalidMetadataWithoutDeleting(t *testing.T) {
	t.Parallel()

	for _, marker := range []string{
		"", "{", "{}", "null", "[]", `{"other": 1}`, `{"version": null}`,
		`{"version": 0}`, `{"version": -1}`, `{"version": "1"}`,
		`{"version": 1.5}`, `{"version": 99999999999999999999999}`,
		`{"version": 1} {"version": 2}`,
	} {
		t.Run(marker, func(t *testing.T) {
			t.Parallel()

			dir := t.TempDir()
			writeFile(t, filepath.Join(dir, "version.json"), marker)
			writeFile(t, filepath.Join(dir, "data"), "retained")

			require.Error(t, versioneddir.Prepare(t.Context(), dir, 1))

			assertContent(t, filepath.Join(dir, "version.json"), marker)
			assertContent(t, filepath.Join(dir, "data"), "retained")
		})
	}
}

func TestPrepareRejectsInvalidRequestedVersion(t *testing.T) {
	t.Parallel()

	for _, version := range []int{0, -1} {
		dir := t.TempDir()
		writeFile(t, filepath.Join(dir, "data"), "retained")

		require.Error(t, versioneddir.Prepare(t.Context(), dir, version))
		assertContent(t, filepath.Join(dir, "data"), "retained")
		assert.NoFileExists(t, filepath.Join(dir, "version.json"))

		missing := filepath.Join(dir, "missing")
		require.Error(t, versioneddir.Prepare(t.Context(), missing, version))
		assert.NoDirExists(t, missing)
	}
}

func TestPrepareRejectsUnsafePaths(t *testing.T) { //nolint:paralleltest // changes the process working directory
	base := t.TempDir()
	cwd := filepath.Join(base, "work")
	require.NoError(t, os.Mkdir(cwd, 0o755))
	writeFile(t, filepath.Join(cwd, "data"), "retained")
	t.Chdir(cwd)

	for _, path := range []string{"", ".", "..", cwd, base, string(filepath.Separator), "../work/.."} {
		require.Error(t, versioneddir.Prepare(t.Context(), path, 1), path)
		assertContent(t, filepath.Join(cwd, "data"), "retained")
	}

	require.NoError(t, versioneddir.Prepare(t.Context(), "relative/data", 1))
	assertContent(t, filepath.Join(cwd, "relative", "data", "version.json"), "{\n  \"version\": 1\n}\n")
}

func TestPrepareRejectsSymlinks(t *testing.T) {
	t.Parallel()

	for _, kind := range []string{"marker", "dangling directory", "dangling marker"} {
		t.Run(kind, func(t *testing.T) {
			t.Parallel()

			base := t.TempDir()
			realDir := filepath.Join(base, "real")
			writeFile(t, filepath.Join(realDir, "version.json"), `{"version": 2}`)
			dir := filepath.Join(base, "managed")

			switch kind {
			case "dangling directory":
				require.NoError(t, os.Symlink(filepath.Join(base, "absent"), dir))
			case "marker", "dangling marker":
				writeFile(t, filepath.Join(dir, "data"), "retained")
				target := filepath.Join(realDir, "version.json")
				if kind == "dangling marker" {
					target = filepath.Join(base, "absent")
				}

				require.NoError(t, os.Symlink(target, filepath.Join(dir, "version.json")))
			}

			require.Error(t, versioneddir.Prepare(t.Context(), dir, 1))

			assertContent(t, filepath.Join(realDir, "version.json"), `{"version": 2}`)
			assert.NoDirExists(t, filepath.Join(base, "absent"))
			if kind != "dangling directory" {
				assertContent(t, filepath.Join(dir, "data"), "retained")
			}
		})
	}
}

func TestPrepareFollowsSymlinks(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		dir     string
		managed string
	}{
		{name: "directory", dir: "link", managed: "nested/real"},
		{name: "ancestor", dir: "link/child", managed: "nested/real/child"},
		{name: "missing child", dir: "link/missing/child", managed: "nested/real/missing/child"},
		{name: "parent traversal", dir: "link/../victim", managed: "nested/victim"},
		{name: "missing parent traversal", dir: "link/missing/../child", managed: "nested/real/child"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			base := t.TempDir()
			realDir := filepath.Join(base, "nested", "real")
			writeFile(t, filepath.Join(realDir, "data"), "stale")
			writeFile(t, filepath.Join(realDir, "child", "data"), "stale")
			writeFile(t, filepath.Join(base, "nested", "victim", "data"), "stale")
			writeFile(t, filepath.Join(base, "victim", "data"), "retained")
			require.NoError(t, os.Symlink(realDir, filepath.Join(base, "link")))

			require.NoError(t, versioneddir.Prepare(t.Context(), base+"/"+tt.dir, 1))

			managed := filepath.Join(base, tt.managed)
			assertContent(t, filepath.Join(managed, "version.json"), "{\n  \"version\": 1\n}\n")
			assert.NoFileExists(t, filepath.Join(managed, "data"))
			assertContent(t, filepath.Join(base, "victim", "data"), "retained")
		})
	}
}

func TestPrepareRejectsWorkingDirectoryAliases(t *testing.T) { //nolint:paralleltest // changes the working directory
	base := t.TempDir()
	cwd := filepath.Join(base, "work")
	writeFile(t, filepath.Join(cwd, "data"), "retained")
	t.Chdir(cwd)

	for _, target := range []string{cwd, base, string(filepath.Separator)} {
		link := filepath.Join(t.TempDir(), "link")
		require.NoError(t, os.Symlink(target, link))

		require.Error(t, versioneddir.Prepare(t.Context(), link, 1), target)
		require.Error(t, versioneddir.Prepare(t.Context(), filepath.Join(link, "work", ".."), 1), target)

		assertContent(t, filepath.Join(cwd, "data"), "retained")
	}
}

func TestPrepareResolvesSymlinkedWorkingDirectory(t *testing.T) { //nolint:paralleltest // changes the working directory
	base := t.TempDir()
	realDir := filepath.Join(base, "real")
	require.NoError(t, os.Mkdir(realDir, 0o755))
	link := filepath.Join(base, "link")
	require.NoError(t, os.Symlink(realDir, link))
	t.Chdir(link)

	require.NoError(t, versioneddir.Prepare(t.Context(), "data", 1))
	require.Error(t, versioneddir.Prepare(t.Context(), ".", 1))

	assertContent(t, filepath.Join(realDir, "data", "version.json"), "{\n  \"version\": 1\n}\n")
}

func TestPrepareRejectsNonDirectoryTargets(t *testing.T) {
	t.Parallel()

	base := t.TempDir()
	file := filepath.Join(base, "file")
	writeFile(t, file, "retained")

	for _, dir := range []string{file, filepath.Join(file, "child")} {
		require.Error(t, versioneddir.Prepare(t.Context(), dir, 1))
		assertContent(t, file, "retained")
	}
}

func TestPrepareRejectsDirectoryMarker(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	data := filepath.Join(dir, "version.json", "data")
	writeFile(t, data, "retained")

	require.Error(t, versioneddir.Prepare(t.Context(), dir, 1))

	assertContent(t, data, "retained")
}

func TestPreparePropagatesFilesystemErrors(t *testing.T) {
	t.Parallel()

	base := t.TempDir()
	writeFile(t, filepath.Join(base, "data"), "retained")
	dir := filepath.Join(base, strings.Repeat("x", 256), "child")

	err := versioneddir.Prepare(t.Context(), dir, 1)

	var pathErr *fs.PathError
	require.ErrorAs(t, err, &pathErr)
	require.NotErrorIs(t, err, fs.ErrNotExist)
	assertContent(t, filepath.Join(base, "data"), "retained")
}

func TestPrepareHonorsCancellation(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "version.json"), `{"version": 2}`)
	writeFile(t, filepath.Join(dir, "data"), "retained")

	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	require.ErrorIs(t, versioneddir.Prepare(ctx, dir, 1), context.Canceled)

	assertContent(t, filepath.Join(dir, "version.json"), `{"version": 2}`)
	assertContent(t, filepath.Join(dir, "data"), "retained")

	missing := filepath.Join(dir, "missing")
	require.ErrorIs(t, versioneddir.Prepare(ctx, missing, 1), context.Canceled)
	assert.NoDirExists(t, missing)
}

func TestPrepareKeepsDirectoryVersionsIndependent(t *testing.T) {
	t.Parallel()

	first, second := t.TempDir(), t.TempDir()
	require.NoError(t, versioneddir.Prepare(t.Context(), first, 1))
	require.NoError(t, versioneddir.Prepare(t.Context(), second, 8))
	writeFile(t, filepath.Join(first, "data"), "stale")
	writeFile(t, filepath.Join(second, "data"), "retained")

	require.NoError(t, versioneddir.Prepare(t.Context(), first, 2))
	require.NoError(t, versioneddir.Prepare(t.Context(), second, 8))

	assert.NoFileExists(t, filepath.Join(first, "data"))
	assertContent(t, filepath.Join(first, "version.json"), "{\n  \"version\": 2\n}\n")
	assertContent(t, filepath.Join(second, "version.json"), "{\n  \"version\": 8\n}\n")
	assertContent(t, filepath.Join(second, "data"), "retained")
}
