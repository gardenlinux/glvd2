// Package versioneddir manages the lifetime of disposable derived-data directories.
package versioneddir

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
)

const (
	dirPermissions  = 0o755
	filePermissions = 0o644
	markerName      = "version.json"
)

// Prepare initializes dir for a positive version, resetting all contents when
// metadata is missing or its version differs. Matching directories are untouched.
// The caller must exclusively own dir and store only disposable data in it.
// Preparation must finish before using the directory.
func Prepare(ctx context.Context, dir string, requiredVersion int) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("preparing directory %q: %w", dir, err)
	}

	if requiredVersion <= 0 {
		return fmt.Errorf("preparing directory %q: version must be positive, got %d", dir, requiredVersion)
	}

	root, err := validatePath(ctx, dir)
	if err != nil {
		return err
	}

	storedVersion, err := readVersion(ctx, root)
	if err != nil {
		return err
	}

	if storedVersion == requiredVersion {
		return nil
	}

	if err = ctx.Err(); err != nil {
		return fmt.Errorf("resetting directory %q: %w", root, err)
	}

	reason := "version mismatch"
	if storedVersion == 0 {
		reason = "missing version metadata"
	}

	slog.InfoContext(ctx, "resetting versioned directory", "path", root, "reason", reason,
		"stored_version", storedVersion, "requested_version", requiredVersion)

	if err = os.RemoveAll(root); err != nil {
		return fmt.Errorf("removing directory %q: %w", root, err)
	}

	if err = os.MkdirAll(root, dirPermissions); err != nil {
		return fmt.Errorf("creating directory %q: %w", root, err)
	}

	return writeVersion(ctx, root, requiredVersion)
}

func validatePath(ctx context.Context, dir string) (string, error) {
	if dir == "" {
		return "", errors.New("preparing directory: empty path")
	}

	cwd, err := os.Getwd()
	if err != nil {
		return "", fmt.Errorf("finding working directory for %q: %w", dir, err)
	}

	absolute := dir
	if !filepath.IsAbs(absolute) {
		absolute = cwd + string(filepath.Separator) + dir
	}

	root := filepath.Clean(absolute)
	cwd, err = filepath.EvalSymlinks(cwd)
	if err != nil {
		return "", fmt.Errorf("resolving working directory for %q: %w", dir, err)
	}

	// Allow paths outside cwd, but never cwd itself or a directory containing it.
	for ancestor := cwd; ; ancestor = filepath.Dir(ancestor) {
		if root == ancestor {
			return "", fmt.Errorf("refusing unsafe directory %q containing the working directory", root)
		}

		if ancestor == filepath.Dir(ancestor) {
			break
		}
	}

	if err = validateAncestors(ctx, absolute); err != nil {
		return "", err
	}

	return root, nil
}

func validateAncestors(ctx context.Context, absolute string) error {
	volume := filepath.VolumeName(absolute)
	path := volume + string(filepath.Separator)

	// Check components before cleaning so a following .. cannot hide a symlink.
	for part := range strings.SplitSeq(strings.TrimPrefix(absolute, volume), string(filepath.Separator)) {
		path = filepath.Join(path, part)
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("checking directory %q: %w", path, err)
		}

		info, err := os.Lstat(path)
		switch {
		case errors.Is(err, fs.ErrNotExist):
		case err != nil:
			return fmt.Errorf("checking directory %q: %w", path, err)
		case info.Mode()&os.ModeSymlink != 0:
			return fmt.Errorf("refusing symlink directory %q", path)
		case !info.IsDir():
			return fmt.Errorf("expected directory at %q", path)
		}
	}

	return nil
}

func readVersion(ctx context.Context, dir string) (int, error) {
	path := filepath.Join(dir, markerName)
	if err := ctx.Err(); err != nil {
		return 0, fmt.Errorf("reading version marker %q: %w", path, err)
	}

	info, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, fmt.Errorf("checking version marker %q: %w", path, err)
	}
	if !info.Mode().IsRegular() {
		return 0, fmt.Errorf("expected regular version marker at %q", path)
	}

	data, err := os.ReadFile(path) //nolint:gosec // marker in a validated caller-owned directory
	if err != nil {
		return 0, fmt.Errorf("reading version marker %q: %w", path, err)
	}

	var marker struct {
		Version int `json:"version"`
	}
	if err = json.Unmarshal(data, &marker); err != nil {
		return 0, fmt.Errorf("parsing version marker %q: %w", path, err)
	}
	if marker.Version <= 0 {
		return 0, fmt.Errorf("invalid version marker %q: version must be positive", path)
	}

	return marker.Version, nil
}

func writeVersion(ctx context.Context, dir string, version int) (err error) {
	path := filepath.Join(dir, markerName)
	if err = ctx.Err(); err != nil {
		return fmt.Errorf("writing version marker %q: %w", path, err)
	}

	// OpenFile preserves the umask, unlike chmod on a CreateTemp file.
	tmp := filepath.Join(dir, ".version-"+rand.Text()+".json")

	//nolint:gosec // exclusive file in a validated caller-owned directory
	file, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, filePermissions)
	if err != nil {
		return fmt.Errorf("creating temporary version marker %q: %w", tmp, err)
	}

	defer func() {
		if removeErr := os.Remove(tmp); removeErr != nil && !errors.Is(removeErr, fs.ErrNotExist) {
			err = errors.Join(err, fmt.Errorf("removing temporary version marker %q: %w", tmp, removeErr))
		}
	}()

	_, writeErr := fmt.Fprintf(file, "{\n  \"version\": %d\n}\n", version)
	if writeErr != nil {
		err = fmt.Errorf("writing temporary version marker %q: %w", tmp, writeErr)
	}
	if closeErr := file.Close(); closeErr != nil {
		err = errors.Join(err, fmt.Errorf("closing temporary version marker %q: %w", tmp, closeErr))
	}
	if err != nil {
		return err
	}

	if err = ctx.Err(); err != nil {
		return fmt.Errorf("installing version marker %q: %w", path, err)
	}

	if err = os.Rename(tmp, path); err != nil {
		return fmt.Errorf("installing version marker %q: %w", path, err)
	}

	return nil
}
