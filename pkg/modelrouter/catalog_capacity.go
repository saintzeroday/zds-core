package modelrouter

import (
	"context"
	"fmt"
	"io"
	"os"
	"path"
	"time"
)

func readCatalogLocalFile(name string, limit int64) ([]byte, error) {
	info, err := os.Lstat(name)
	if err != nil || !info.Mode().IsRegular() || info.Size() > limit {
		return nil, fmt.Errorf("catalog input must be a bounded regular file")
	}
	f, err := os.Open(name)
	if err != nil {
		return nil, fmt.Errorf("cannot open catalog input")
	}
	defer f.Close()
	current, err := f.Stat()
	if err != nil || !os.SameFile(info, current) {
		return nil, fmt.Errorf("catalog input changed during import")
	}
	return readCatalogBytes(f, limit)
}

// ObserveArchiveCapacity reads filesystem metadata, not payload contents. Logical
// file sizes conservatively overcount hardlinks/sparse files. Links, special files,
// more than 10,000 entries or an unavailable measurement fail closed. This is not
// a reservation or a consistency guarantee against concurrent filesystem changes.
func ObserveArchiveCapacity(ctx context.Context, destination string) (ArchiveCapacity, error) {
	if err := ctx.Err(); err != nil {
		return ArchiveCapacity{}, err
	}
	if err := ValidateArchiveDestination(destination); err != nil {
		return ArchiveCapacity{}, err
	}
	root, err := os.OpenRoot(destination)
	if err != nil {
		return ArchiveCapacity{}, fmt.Errorf("cannot observe archive directory")
	}
	defer root.Close()
	used := int64(0)
	entries := 0
	var walk func(string, int) error
	walk = func(name string, depth int) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if depth > 32 {
			return fmt.Errorf("archive inventory exceeds depth bound")
		}
		dir, err := root.Open(name)
		if err != nil {
			return fmt.Errorf("cannot inspect archive directory")
		}
		defer dir.Close()
		for {
			batch, readErr := dir.ReadDir(128)
			for _, entry := range batch {
				if err := ctx.Err(); err != nil {
					return err
				}
				entries++
				if entries > 10000 {
					return fmt.Errorf("archive inventory exceeds entry bound")
				}
				info, err := entry.Info()
				if err != nil {
					return fmt.Errorf("cannot inspect archive entry")
				}
				if info.IsDir() {
					if err := walk(path.Join(name, entry.Name()), depth+1); err != nil {
						return err
					}
					continue
				}
				if !info.Mode().IsRegular() {
					return fmt.Errorf("archive links or special files are unsupported")
				}
				var ok bool
				used, ok = catalogAdd(used, info.Size())
				if !ok {
					return fmt.Errorf("archive occupancy overflow")
				}
			}
			if readErr == io.EOF {
				return nil
			}
			if readErr != nil {
				return fmt.Errorf("cannot enumerate archive directory")
			}
		}
	}
	err = walk(".", 0)
	if err != nil {
		return ArchiveCapacity{}, err
	}
	if err := ctx.Err(); err != nil {
		return ArchiveCapacity{}, err
	}
	free, err := catalogFreeSpace(destination)
	if err != nil {
		return ArchiveCapacity{}, err
	}
	return ArchiveCapacity{ArchiveUsedBytes: &used, FreeSpaceBytes: &free, ObservedAt: time.Now().UTC(), Origin: "live_filesystem"}, nil
}
