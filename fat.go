// SPDX-FileCopyrightText: 2026 Philip Eklöf
//
// SPDX-License-Identifier: MIT

package fatfs

import (
	"encoding/binary"
	"errors"
	"io"
	"sort"
)

var errNegative = errors.New("negative offset")

// chunkSize is how much of the FAT is read at a time.
const chunkSize = 64 << 10

// end is what entry returns for the end of a chain.
const end = ^uint32(0)

// valid reports whether c is the number of a cluster of the file system.
func (f *FS) valid(c uint32) bool {
	return c >= firstCluster && c < f.g.maxCluster
}

// entry returns the entry of cluster c in the first FAT, the next cluster
// of its chain, or end where the entry marks the end of the chain or a bad
// cluster, as Linux takes either. Linux reads only the first FAT, whichever
// a FAT32 says is active.
func (f *FS) entry(c uint32) (uint32, error) {
	if !f.valid(c) {
		return 0, errCorrupt("cluster chain leads to cluster %d, not of the file system", c)
	}
	var off int64
	var width int
	switch f.g.typ {
	case FAT12:
		off, width = int64(c)+int64(c/2), 2
	case FAT16:
		off, width = 2*int64(c), 2
	default:
		off, width = 4*int64(c), 4
	}
	next, err := f.fatValue(f.g.fatStart+off, width)
	if err != nil {
		return 0, err
	}
	var bad uint32
	switch f.g.typ {
	case FAT12:
		if c&1 != 0 {
			next >>= 4
		}
		next, bad = next&0xfff, 0xff7
	case FAT16:
		bad = 0xfff7
	default:
		next, bad = next&0x0fffffff, 0x0ffffff7
	}
	if next >= bad {
		return end, nil
	}
	return next, nil
}

// fatValue returns the n bytes of the FAT at off, 2 or 4, as a little
// endian number, from the chunk read last where it holds them.
func (f *FS) fatValue(off int64, n int) (uint32, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if off < f.chunkStart || off+int64(n) > f.chunkStart+int64(len(f.chunk)) {
		if f.chunk == nil {
			f.chunk = make([]byte, chunkSize+4)
		}
		// A chunk and a little more, for an entry across its end, but
		// only of the first FAT, as a sector around it, which Linux
		// doesn't read, may fail. Of a chunk that failed, the sectors of
		// the entry, and of those, the entry alone, as a sector may be
		// larger than what fails, which fails only where its own bytes
		// do. What failed isn't read again.
		ss := f.g.sectorSize
		start := max(off-off%chunkSize, f.g.fatStart)
		stop := max(min(start+chunkSize+4, f.g.fatStart+f.g.fatSize), off+int64(n))
		sector := off - (off-f.g.fatStart)%ss
		sectorStop := off + int64(n) + ss - 1
		sectorStop -= (sectorStop - f.g.fatStart) % ss
		for _, c := range []struct {
			start, stop int64
			failed      map[int64]bool
		}{{start, stop, f.failedChunks}, {sector, sectorStop, f.failedSectors}} {
			if c.failed[c.start] {
				continue
			}
			if f.fill(c.start, c.stop, off+int64(n)) == nil {
				return f.cached(off, n), nil
			}
			c.failed[c.start] = true
		}
		b := make([]byte, n)
		if err := readAt(f.r, b, off); err != nil {
			return 0, err
		}
		return littleEndian(b), nil
	}
	return f.cached(off, n), nil
}

// fill reads the FAT from start to stop into the chunk, of which at least
// to need must read. Of a read that fails, none of what it returned is
// taken, but of one that ends at the end, what it returned.
func (f *FS) fill(start, stop, need int64) error {
	f.chunk = f.chunk[:cap(f.chunk)]
	got, err := f.r.ReadAt(f.chunk[:stop-start], start)
	if (err != nil && err != io.EOF) || int64(got) < need-start {
		f.chunk = f.chunk[:0]
		if err == nil || err == io.EOF {
			err = io.ErrUnexpectedEOF
		}
		return err
	}
	f.chunk, f.chunkStart = f.chunk[:got], start
	return nil
}

// cached returns the n bytes of the chunk at off as fatValue does.
func (f *FS) cached(off int64, n int) uint32 {
	return littleEndian(f.chunk[off-f.chunkStart:][:n])
}

func littleEndian(b []byte) uint32 {
	if len(b) == 2 {
		return uint32(binary.LittleEndian.Uint16(b))
	}
	return binary.LittleEndian.Uint32(b)
}

// run is a run of contiguous clusters of a chain, or a root directory's
// area: at, on the volume, of n bytes, pos in the contents. One at hole
// is of zeros, not on the volume.
type run struct {
	at, pos, n int64
}

// hole is where a run of zeros is, as Extent's Offset too.
const hole = -1

// chain returns the runs of the chain from cluster start, of need
// clusters, or to its end if need is negative, as follow follows it. Of a
// chain that ends early, or breaks, it returns the runs before, and the
// error.
func (f *FS) chain(start uint32, need int64) ([]run, error) {
	cs := f.g.clusterSize
	// The runs are counted first, to be made at once, as a chain can be
	// of millions, whose growing would take several times the memory.
	// Where that fails, the runs are made of as many clusters, with its
	// error, though a read of the FAT might not fail again.
	count, next := 0, int64(-1)
	n, failed := f.follow(start, need, func(c uint32) bool {
		at := f.clusterOffset(c)
		if at != next {
			count++
		}
		next = at + cs
		return true
	})
	if failed != nil {
		need = n
	}
	runs := make([]run, 0, count)
	var pos int64
	_, err := f.follow(start, need, func(c uint32) bool {
		at := f.clusterOffset(c)
		if last := len(runs) - 1; last >= 0 && at == runs[last].at+runs[last].n {
			runs[last].n += cs
		} else {
			runs = append(runs, run{at, pos, cs})
		}
		pos += cs
		return true
	})
	if err == nil {
		err = failed
	}
	return runs, err
}

// follow follows the chain from cluster start, of need clusters, or to
// its end if need is negative, as Linux's fat_get_cluster does, calling
// each, if not nil, of each of its clusters in turn until it returns
// false. It returns how many clusters it went through, and why the chain
// ends early or breaks. It keeps a bit of each cluster it has been at, to
// tell a chain that loops.
func (f *FS) follow(start uint32, need int64, each func(c uint32) bool) (int64, error) {
	if !f.valid(start) {
		return 0, errCorrupt("invalid start cluster %d", start)
	}
	seen := clusterSet{}
	seen.add(start)
	c := start
	n := int64(1)
	for ; each == nil || each(c); n++ {
		if need >= 0 && n >= need {
			return n, nil
		}
		next, err := f.entry(c)
		switch {
		case err != nil:
			return n, err
		case next == end && need < 0:
			return n, nil
		case next == end:
			return n, errCorrupt("cluster chain from %d ends before its file does", start)
		case next == 0:
			return n, errCorrupt("cluster chain from %d leads to a free cluster", start)
		case !f.valid(next):
			return n, errCorrupt("cluster chain from %d leads to cluster %d, not of the file system", start, next)
		case !seen.add(next):
			// Linux would read a file's clusters again, and fail a
			// directory's only once it had followed 4 GiB of them.
			return n, errCorrupt("cluster chain from %d loops", start)
		}
		c = next
	}
	return n, nil
}

// clusterSet is a set of cluster numbers, of a bit each, in pages of 4096
// clusters as they're needed, of 32 MiB at most of all the clusters a
// FAT32 can have.
type clusterSet map[uint32]*[64]uint64

// add adds c, and reports whether it wasn't in the set.
func (s clusterSet) add(c uint32) bool {
	page := s[c/4096]
	if page == nil {
		page = new([64]uint64)
		s[c/4096] = page
	}
	word, bit := &page[c%4096/64], uint64(1)<<(c%64)
	if *word&bit != 0 {
		return false
	}
	*word |= bit
	return true
}

// clusterOffset returns where cluster c starts, in bytes.
func (f *FS) clusterOffset(c uint32) int64 {
	return f.g.dataStart + int64(c-firstCluster)*f.g.clusterSize
}

// extents are where a file's or directory's contents are, in r.
type extents struct {
	r    io.ReaderAt
	runs []run
	// size is how much of the runs holds the contents, and err why the
	// runs end before size, as the chain does.
	size int64
	err  error
}

// ReadAt reads the contents at off.
func (x *extents) ReadAt(b []byte, off int64) (int, error) {
	if off < 0 {
		return 0, errNegative
	}
	read := 0
	for len(b) > 0 && off < x.size {
		// The last run that starts at off or before.
		i := sort.Search(len(x.runs), func(i int) bool { return x.runs[i].pos > off }) - 1
		if i < 0 || off >= x.runs[i].pos+x.runs[i].n {
			if x.err == nil {
				return read, io.ErrUnexpectedEOF
			}
			return read, x.err
		}
		r := x.runs[i]
		n := min(int64(len(b)), r.pos+r.n-off, x.size-off)
		if r.at == hole {
			clear(b[:n])
			read += int(n)
			b = b[n:]
			off += n
			continue
		}
		got, err := x.r.ReadAt(b[:n], r.at+off-r.pos)
		read += got
		if int64(got) < n || (err != nil && err != io.EOF) {
			if err == nil || err == io.EOF {
				err = io.ErrUnexpectedEOF
			}
			return read, err
		}
		b = b[n:]
		off += n
	}
	if len(b) > 0 {
		return read, io.EOF
	}
	return read, nil
}
