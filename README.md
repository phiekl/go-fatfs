<!--
SPDX-FileCopyrightText: 2026 Philip Eklöf

SPDX-License-Identifier: MIT
-->

# go-fatfs

`pxy.se/go/fatfs` is a Go library that reads FAT12, FAT16 and FAT32 file
systems, as in images of an ESP (EFI system partition) or a memory card. It
reads long filenames and follows Linux's vfat driver for validation and name
lookup.

## Example

Walk an image and print each path and its size.

```go
import (
	"fmt"
	"io/fs"
	"os"

	"pxy.se/go/fatfs"
)

func listFiles(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()

	fsys, err := fatfs.Open(f)
	if err != nil {
		return err
	}
	return fs.WalkDir(fsys, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		fmt.Printf("%s\t%d\n", p, info.Size())
		return nil
	})
}
```

## What it reads

`Open` takes an `io.ReaderAt` and opens no files itself. It checks the boot
sector and the FAT32 root directory's cluster chain. Unsupported formats
such as exFAT return `ErrNotFAT`. `Detect` also checks for an initial jump
instruction and the boot sector's signature.

At the end of a volume, the `io.ReaderAt` may return `io.EOF` with a full
buffer. On a short read there, it may return `io.EOF` or
`io.ErrUnexpectedEOF`.

- `FS` implements `fs.FS`, `fs.ReadDirFS` and `fs.StatFS`. Listings prefer
  valid long names. Short names use code page 437 and respect lowercase
  flags. Lookup accepts either name, ignores ASCII case and strips trailing
  dots. A missing short name can prevent lookup of a listed long name.
- `fs.FileInfo.Sys` returns a `*Stat` with FAT attributes, the short name,
  first cluster and timestamps. Modes match vfat with a umask of 022.
  Times are interpreted as UTC. Modification times have a precision of two
  seconds, creation times of 10 ms, and access times record only a date.
  The root directory's timestamps are reported as the Unix epoch.
- `DirEntry.Extents` describes where a file's contents can be read in place.
  `FS.FileExtents` takes the first cluster and size from a file's `Stat`.
  An extent with offset -1 represents zeros.
- The reader uses the first FAT. A file with no first cluster reads as zeros.
  A broken, short or looping file chain returns the readable prefix and
  then `ErrCorrupt`. Directory listings stop at the end marker and can
  still use complete sectors from a truncated image.

## Testing

```
make test
make vet
FATFS_REQUIRE_TOOLS=1 make test
make fuzz                    # FUZZTIME defaults to 10s
```

Fixture tests use `mkfs.vfat` and mtools. Set `FATFS_REQUIRE_TOOLS=1` to
fail if either is missing. Fuzz tests check that listings, lookups, file
reads and extents agree, including with injected read errors. Other tests
cover FAT32 size limits and memory use on long directory chains.

See the [Linux comparison guide](linux/README.md) for recording vfat results
and checking them against go-fatfs.

## Conventions

Return errors for expected failures. A panic means there is a bug.
