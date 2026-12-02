// SPDX-FileCopyrightText: 2026 Philip Eklöf
//
// SPDX-License-Identifier: MIT

// Package fatfs reads FAT file systems, FAT12, FAT16 and FAT32, with their
// long names, as Linux's vfat mounts them, and checks them by its rules.
package fatfs

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"sync"
)

// Type is the kind of a FAT, by the width of its entries.
type Type int

const (
	FAT12 Type = 12
	FAT16 Type = 16
	FAT32 Type = 32
)

func (t Type) String() string { return fmt.Sprintf("FAT%d", int(t)) }

var (
	// ErrNotFAT is returned by Open for what isn't a FAT file system, or
	// one whose boot sector Linux rejects.
	ErrNotFAT = errors.New("not a FAT file system")
	// ErrCorrupt is returned for a file system whose structures are
	// damaged, as a cluster chain that loops or ends too soon.
	ErrCorrupt = errors.New("corrupt FAT file system")
)

func errNotFAT(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrNotFAT, fmt.Sprintf(format, args...))
}

func errCorrupt(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrCorrupt, fmt.Sprintf(format, args...))
}

// bootSize is how much of the boot sector is read, all of its fields, and
// all Detect needs.
const bootSize = 512

// Limits of cluster numbers, as Linux's msdos_fs.h has them.
const (
	firstCluster = 2
	maxFAT12     = 0xff4
	maxFAT16     = 0xfff4
	maxFAT32     = 0x0ffffff6
)

// geometry is where a file system's parts are, as its boot sector says.
type geometry struct {
	typ         Type
	sectorSize  int64
	clusterSize int64
	// fatStart and rootStart are offsets in bytes, of the first FAT and
	// of a FAT12 or FAT16 root directory, fatSize and rootSize their
	// sizes, and dataStart that of cluster 2.
	fatStart, fatSize, rootStart, rootSize, dataStart int64
	// maxCluster is the first cluster number beyond the last cluster.
	maxCluster uint32
	// rootCluster is the first cluster of a FAT32 root directory.
	rootCluster uint32
	volumeID    uint32
}

// validMedia reports whether media is a media descriptor Linux takes.
func validMedia(media byte) bool {
	return media >= 0xf8 || media == 0xf0
}

func powerOfTwo(n uint32) bool {
	return n != 0 && n&(n-1) == 0
}

// parseBoot parses the boot sector b as Linux's fat_read_bpb and
// fat_fill_super do, telling FAT32 by a FAT16 FAT size of 0, and FAT12
// from FAT16 by the number of clusters.
func parseBoot(b []byte) (*geometry, error) {
	le16 := func(off int) uint32 { return uint32(binary.LittleEndian.Uint16(b[off:])) }
	le32 := func(off int) uint32 { return binary.LittleEndian.Uint32(b[off:]) }
	var (
		sectorSize  = le16(11)
		perCluster  = uint32(b[13])
		reserved    = le16(14)
		fats        = uint32(b[16])
		rootEntries = le16(17)
		sectors16   = le16(19)
		media       = b[21]
		fatLength   = le16(22)
		sectors32   = le32(32)
		fat32Length = le32(36)
	)
	switch {
	case reserved == 0:
		return nil, errNotFAT("no reserved sectors")
	case fats == 0:
		return nil, errNotFAT("no FATs")
	case !validMedia(media):
		return nil, errNotFAT("invalid media descriptor %#02x", media)
	case !powerOfTwo(sectorSize) || sectorSize < 512 || sectorSize > 4096:
		return nil, errNotFAT("invalid sector size %d", sectorSize)
	case !powerOfTwo(perCluster):
		return nil, errNotFAT("invalid sectors per cluster %d", perCluster)
	case fatLength == 0 && fat32Length == 0:
		return nil, errNotFAT("no FAT size")
	}
	g := &geometry{
		sectorSize:  int64(sectorSize),
		clusterSize: int64(sectorSize) * int64(perCluster),
	}
	if fatLength == 0 {
		g.typ = FAT32
		fatLength = fat32Length
		g.rootCluster = le32(44)
		g.volumeID = le32(67)
	} else {
		g.volumeID = le32(39)
	}
	if rootEntries&(sectorSize/32-1) != 0 {
		return nil, errNotFAT("root directory entries %d not of whole sectors", rootEntries)
	}
	rootSectors := uint64(rootEntries) * 32 / uint64(sectorSize)
	rootStart := uint64(reserved) + uint64(fats)*uint64(fatLength)
	dataStart := rootStart + rootSectors
	if dataStart > 0xffffffff {
		return nil, errNotFAT("FATs and root directory too large")
	}
	sectors := sectors16
	if sectors == 0 {
		sectors = sectors32
	}
	if uint64(sectors) < dataStart {
		return nil, errNotFAT("data area starts beyond the file system")
	}
	clusters := (sectors - uint32(dataStart)) / perCluster
	if g.typ != FAT32 {
		g.typ = FAT16
		if clusters <= maxFAT12 {
			g.typ = FAT12
		}
	}
	// What the FATs can hold, in 32 bits as Linux counts it, less the two
	// entries before the first cluster, wrapping where Linux's does.
	var fatClusters uint32
	if g.typ == FAT12 {
		fatClusters = uint32(uint64(fatLength) * uint64(sectorSize) * 8 / 12)
	} else {
		fatClusters = uint32(uint64(sectorSize) * 8 / uint64(g.typ) * uint64(fatLength))
	}
	clusters = min(clusters, fatClusters-firstCluster)
	limit := map[Type]uint32{FAT12: maxFAT12, FAT16: maxFAT16, FAT32: maxFAT32}[g.typ]
	if clusters > limit {
		return nil, errNotFAT("%d clusters, too many for %s", clusters, g.typ)
	}
	g.maxCluster = clusters + firstCluster
	g.fatStart = int64(reserved) * g.sectorSize
	g.fatSize = int64(fatLength) * g.sectorSize
	g.rootStart = int64(rootStart) * g.sectorSize
	g.rootSize = int64(rootEntries) * 32
	g.dataStart = int64(dataStart) * g.sectorSize
	return g, nil
}

// Detect reports whether head, the start of a volume, is the boot sector
// of a FAT file system, by the checks of Open and, as formatting tools
// write them, a jump instruction at its start and its signature at the end
// of its first 512 bytes, which Linux doesn't require.
func Detect(head []byte) bool {
	if len(head) < bootSize {
		return false
	}
	jump := head[0] == 0xe9 || head[0] == 0xeb && head[2] == 0x90
	if !jump || head[510] != 0x55 || head[511] != 0xaa {
		return false
	}
	_, err := parseBoot(head)
	return err == nil
}

// FS is a FAT file system. It implements fs.FS, fs.ReadDirFS and
// fs.StatFS, and is safe for concurrent use.
type FS struct {
	r io.ReaderAt
	g *geometry

	// mu guards chunk, the part of the first FAT read last, from
	// chunkStart, and failedChunks and failedSectors, where those of the
	// FAT that failed to read start.
	mu                          sync.Mutex
	chunk                       []byte
	chunkStart                  int64
	failedChunks, failedSectors map[int64]bool
}

// Open opens the FAT file system in r, as Linux mounts it, checking its
// boot sector and its root directory's cluster chain.
func Open(r io.ReaderAt) (*FS, error) {
	b := make([]byte, bootSize)
	if err := readAt(r, b, 0); err != nil {
		if errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, io.EOF) {
			return nil, errNotFAT("too small")
		}
		return nil, err
	}
	g, err := parseBoot(b)
	if err != nil {
		return nil, err
	}
	f := &FS{r: r, g: g, failedChunks: map[int64]bool{}, failedSectors: map[int64]bool{}}
	// Linux takes a FAT32 root directory at cluster 0 as empty.
	if g.typ == FAT32 && g.rootCluster != 0 {
		if _, err := f.follow(g.rootCluster, -1, nil); err != nil {
			return nil, fmt.Errorf("root directory: %w", err)
		}
	}
	return f, nil
}

// Type returns the kind of the file system's FAT.
func (f *FS) Type() Type { return f.g.typ }

// ClusterSize returns the size of the file system's clusters, in bytes.
func (f *FS) ClusterSize() int64 { return f.g.clusterSize }

// VolumeID returns the file system's volume serial number, as Linux gives
// it as its UUID.
func (f *FS) VolumeID() uint32 { return f.g.volumeID }

// readAt reads b whole from r at off. A read of all of b that ends at the
// end of r, which may say io.EOF, as io.ReaderAt allows, is whole too.
func readAt(r io.ReaderAt, b []byte, off int64) error {
	n, err := r.ReadAt(b, off)
	switch {
	case n == len(b) && (err == nil || err == io.EOF):
		return nil
	case err == nil || err == io.EOF:
		return io.ErrUnexpectedEOF
	}
	return err
}
