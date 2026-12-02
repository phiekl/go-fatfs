// SPDX-FileCopyrightText: 2026 Philip Eklöf
//
// SPDX-License-Identifier: MIT

package fatfs

import (
	"errors"
	"io"
	"io/fs"
	"math"
	"slices"
	"strings"
	"sync"
	"time"
)

// Stat is an entry, as the Sys of the fs.FileInfo of an entry gives it.
type Stat struct {
	// Mode is the mode Linux gives the entry, mounted with a umask of 022:
	// 0755, without write permission for a file whose attributes say it
	// is read-only.
	Mode fs.FileMode
	// UnixMode is Mode of Linux's bits.
	UnixMode uint32
	// Size is a file's size, and a directory's that of its clusters, or of
	// a FAT12 or FAT16 root directory, its area.
	Size int64
	// Attr is the entry's attributes, of AttrReadOnly and the others.
	Attr byte
	// Cluster is the entry's first cluster, 0 of an empty file or a FAT12
	// or FAT16 root directory.
	Cluster uint32
	// ShortName is the entry's short name, as Linux shows it where the
	// entry has no long name.
	ShortName string
	// Mtime is when the entry was modified, to two seconds, Atime the day
	// it was accessed and Btime when it was created, to 10 ms, in UTC.
	// A root directory records none, and has times of 0, as on Linux.
	Mtime, Atime, Btime time.Time
}

// Open opens the file or directory name, a path of slashes as fs.FS
// takes it, matching each element with an entry's long or short name as
// Linux does, regardless of the case of ASCII letters and of dots at the
// end, the first in the directory that matches.
func (f *FS) Open(name string) (fs.File, error) {
	n, err := f.lookup("open", name)
	if err != nil {
		return nil, err
	}
	return f.open(n, name)
}

// Stat returns the fs.FileInfo of the entry name (see Open).
func (f *FS) Stat(name string) (fs.FileInfo, error) {
	n, err := f.lookup("stat", name)
	if err != nil {
		return nil, err
	}
	info, _, err := f.info(n)
	if err != nil {
		return nil, &fs.PathError{Op: "stat", Path: name, Err: err}
	}
	return info, nil
}

// ReadDir returns the entries of the directory name (see Open), sorted by
// name.
func (f *FS) ReadDir(name string) ([]fs.DirEntry, error) {
	n, err := f.lookup("readdir", name)
	if err != nil {
		return nil, err
	}
	entries, err := f.dirEntries(n)
	if err != nil {
		return nil, &fs.PathError{Op: "readdir", Path: name, Err: err}
	}
	slices.SortFunc(entries, func(a, b fs.DirEntry) int { return strings.Compare(a.Name(), b.Name()) })
	return entries, nil
}

// node is an entry found, with the first clusters of the directories it
// is in, to tell a directory in itself.
type node struct {
	d         dirent
	root      bool
	ancestors []uint32
}

// lookup returns the entry name.
func (f *FS) lookup(op, name string) (*node, error) {
	if !fs.ValidPath(name) {
		return nil, &fs.PathError{Op: op, Path: name, Err: fs.ErrInvalid}
	}
	n := &node{root: true}
	if name == "." {
		return n, nil
	}
	for elem := range strings.SplitSeq(name, "/") {
		if !n.root && !n.d.isDir() {
			return nil, &fs.PathError{Op: op, Path: name, Err: errNotDir}
		}
		entries, _, err := f.readDir(n)
		if err != nil {
			return nil, &fs.PathError{Op: op, Path: name, Err: err}
		}
		elem = strings.TrimRight(elem, ".")
		// Linux's fat_search_long passes over an entry of no short name.
		i := slices.IndexFunc(entries, func(d dirent) bool {
			return elem != "" && d.short != "" && (asciiEqualFold(d.name, elem) || asciiEqualFold(d.short, elem))
		})
		if i < 0 {
			return nil, &fs.PathError{Op: op, Path: name, Err: fs.ErrNotExist}
		}
		n = n.child(entries[i])
	}
	return n, nil
}

var errNotDir = errors.New("not a directory")

// child returns the node of the entry d of the directory n.
func (n *node) child(d dirent) *node {
	c := &node{d: d, ancestors: n.ancestors}
	if n.root || n.d.isDir() {
		c.ancestors = append(slices.Clip(n.ancestors), n.d.cluster)
	}
	return c
}

// asciiEqualFold reports whether a and b are the same but for the case of
// ASCII letters, which Linux's tables of character sets fold, its default
// one besides others.
func asciiEqualFold(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range len(a) {
		x, y := a[i], b[i]
		if x >= 'A' && x <= 'Z' {
			x += 'a' - 'A'
		}
		if y >= 'A' && y <= 'Z' {
			y += 'a' - 'A'
		}
		if x != y {
			return false
		}
	}
	return true
}

// runSeq calls yield of runs in turn until it returns false, and returns
// why it couldn't go on to the next run.
type runSeq func(yield func(run) bool) error

// dirRuns returns where the contents of the directory n are, and its
// size, checking its start and its chain, as Linux's fat_fill_inode does a
// subdirectory's. It refuses a directory that is in itself, which Linux
// would show endlessly. It follows the chain once to its end, to check it
// and count it, as Linux's fat_calc_dir_size does, and again as the runs
// are read, keeping only what it reads, as a chain can be of far more
// clusters than a reader of the directory reads.
func (f *FS) dirRuns(n *node) (runSeq, int64, error) {
	c := n.d.cluster
	switch {
	case n.root && f.g.typ != FAT32:
		r := run{f.g.rootStart, 0, f.g.rootSize}
		return func(yield func(run) bool) error { yield(r); return nil }, f.g.rootSize, nil
	case n.root && f.g.rootCluster == 0:
		// As Linux's fat_calc_dir_size takes it, of no clusters.
		return func(func(run) bool) error { return nil }, 0, nil
	case n.root:
		c = f.g.rootCluster
	case c == 0 || f.g.typ == FAT32 && c == f.g.rootCluster:
		return nil, 0, errCorrupt("directory starts at cluster %d", c)
	case slices.Contains(n.ancestors, c):
		return nil, 0, errCorrupt("directory at cluster %d is in itself", c)
	}
	clusters, err := f.follow(c, -1, nil)
	if err != nil {
		return nil, 0, err
	}
	return f.lazyRuns(c), clusters * f.g.clusterSize, nil
}

// lazyRuns returns the runs of the chain from cluster start to its end,
// following it as they are asked for, of up to 1 MiB each, as dirData
// reads them.
func (f *FS) lazyRuns(start uint32) runSeq {
	return func(yield func(run) bool) error {
		cs := f.g.clusterSize
		var r run
		var pos int64
		stopped := false
		_, err := f.follow(start, -1, func(c uint32) bool {
			at := f.clusterOffset(c)
			if r.n > 0 && at == r.at+r.n && r.n < 1<<20 {
				r.n += cs
			} else {
				if r.n > 0 && !yield(r) {
					stopped = true
					return false
				}
				r = run{at, pos, cs}
			}
			pos += cs
			return true
		})
		if err == nil && !stopped && r.n > 0 {
			yield(r)
		}
		return err
	}
}

// readDir returns the entries of the directory n, and its size, checking
// it as Linux's fat_fill_inode does a subdirectory before it can be looked
// up or listed: its start, its chain, and its entries of directories, of
// which it must have two, as "." and ".." are, though not by their names.
func (f *FS) readDir(n *node) ([]dirent, int64, error) {
	runs, size, err := f.dirRuns(n)
	if err != nil {
		return nil, 0, err
	}
	b, beyond, err := f.dirData(runs)
	if err != nil {
		return nil, 0, err
	}
	entries, dirs := parseDir(b, f.g.typ == FAT32)
	if !n.root && dirs < 2 {
		if beyond {
			return nil, 0, io.ErrUnexpectedEOF
		}
		return nil, 0, errCorrupt("directory at cluster %d has fewer than two entries of directories, as . and .. are", n.d.cluster)
	}
	return entries, size, nil
}

// dirData returns the contents of a directory of runs up to the record
// that marks their end, as Linux's fat_get_entry_eod reads no further.
// Sectors beyond the end of the volume are left out, as Linux's
// fat__get_entry passes over blocks it can't read, and beyond reports
// whether there were any.
func (f *FS) dirData(runs runSeq) (b []byte, beyond bool, err error) {
	ss := f.g.sectorSize
	// end is where the volume ends, once a read has found it.
	end := int64(math.MaxInt64)
	// read appends the whole sectors read of n bytes at at, and reports
	// whether they hold the end marker.
	read := func(at, n int64) (bool, error) {
		if at+n > end {
			n, beyond = max(end-at, 0), true
			n -= n % ss
		}
		if n == 0 {
			return false, nil
		}
		start := len(b)
		b = slices.Grow(b, int(n))
		got, err := f.r.ReadAt(b[start:start+int(n)], at)
		switch {
		case int64(got) == n && (err == nil || err == io.EOF):
		case err == nil || err == io.EOF || errors.Is(err, io.ErrUnexpectedEOF):
			// Of a reader that says it read short with either.
			end, beyond = at+int64(got), true
			got -= got % int(ss)
		default:
			return false, err
		}
		b = b[:start+got]
		for off := start; off < len(b); off += entrySize {
			if b[off] == 0 {
				return true, nil
			}
		}
		return false, nil
	}
	// Run by run, as a chain can claim far more than the volume holds,
	// and of a part that fails, sector by sector, as what fails may be
	// beyond the end marker.
	var readErr error
	err = runs(func(r run) bool {
		for off := int64(0); off < r.n; off += 1 << 20 {
			at, n := r.at+off, min(r.n-off, 1<<20)
			done, err := read(at, n)
			if err != nil {
				for s := int64(0); s < n && !done; s += ss {
					if done, err = read(at+s, ss); err != nil {
						readErr = err
						return false
					}
				}
			}
			if done {
				return false
			}
		}
		return true
	})
	if readErr != nil {
		return nil, false, readErr
	}
	if err != nil {
		return nil, false, err
	}
	return b, beyond, nil
}

// dirEntries returns the entries of the directory n, in their order.
func (f *FS) dirEntries(n *node) ([]fs.DirEntry, error) {
	if !n.root && !n.d.isDir() {
		return nil, errNotDir
	}
	entries, _, err := f.readDir(n)
	if err != nil {
		return nil, err
	}
	return f.children(n, entries), nil
}

// children returns the entries of the directory n, of its entries read.
func (f *FS) children(n *node, entries []dirent) []fs.DirEntry {
	des := make([]fs.DirEntry, len(entries))
	for i, d := range entries {
		des[i] = &DirEntry{f: f, n: n.child(d)}
	}
	return des
}

// info returns the fs.FileInfo of n, and of a directory, its entries,
// which it reads to check it. It fails of an entry of no short name,
// which Linux lists but can't look up.
func (f *FS) info(n *node) (*fileInfo, []dirent, error) {
	if !n.root && n.d.short == "" {
		return nil, nil, errCorrupt("entry has no short name, by which Linux looks it up")
	}
	st := &Stat{Mode: fs.ModeDir | 0o755, Attr: n.d.attr, Cluster: n.d.cluster, ShortName: n.d.short}
	if n.root {
		st.Attr = AttrDirectory
		st.Mtime = time.Unix(0, 0).UTC()
		st.Atime, st.Btime = st.Mtime, st.Mtime
	} else {
		st.Mtime, st.Atime, st.Btime = n.d.times()
	}
	var entries []dirent
	if n.root || n.d.isDir() {
		var err error
		entries, st.Size, err = f.readDir(n)
		if err != nil {
			return nil, nil, err
		}
	} else {
		st.Mode, st.Size = 0o755, int64(n.d.size)
		if n.d.attr&AttrReadOnly != 0 {
			st.Mode &^= 0o222
		}
	}
	st.UnixMode = uint32(st.Mode.Perm())
	if st.Mode.IsDir() {
		st.UnixMode |= 0o040000
	} else {
		st.UnixMode |= 0o100000
	}
	name := n.d.name
	if n.root {
		name = "."
	}
	return &fileInfo{name: name, st: st}, entries, nil
}

// open returns the open entry n, of path name.
func (f *FS) open(n *node, name string) (fs.File, error) {
	info, entries, err := f.info(n)
	if err != nil {
		return nil, &fs.PathError{Op: "open", Path: name, Err: err}
	}
	file := &file{f: f, n: n, info: info, name: name}
	if info.IsDir() {
		file.entries = f.children(n, entries)
	} else {
		file.x = &extents{r: f.r, size: info.Size()}
	}
	return file, nil
}

// fileInfo is the fs.FileInfo of an entry.
type fileInfo struct {
	name string
	st   *Stat
}

func (fi *fileInfo) Name() string       { return fi.name }
func (fi *fileInfo) Size() int64        { return fi.st.Size }
func (fi *fileInfo) Mode() fs.FileMode  { return fi.st.Mode }
func (fi *fileInfo) ModTime() time.Time { return fi.st.Mtime }
func (fi *fileInfo) IsDir() bool        { return fi.st.Mode.IsDir() }
func (fi *fileInfo) Sys() any           { return fi.st }

// DirEntry is an entry of a directory, as ReadDir returns it.
type DirEntry struct {
	f *FS
	n *node
}

func (d *DirEntry) Name() string { return d.n.d.name }
func (d *DirEntry) IsDir() bool  { return d.n.d.isDir() }
func (d *DirEntry) Type() fs.FileMode {
	if d.IsDir() {
		return fs.ModeDir
	}
	return 0
}

// Info returns the entry's fs.FileInfo, of a directory after checking it
// as Open does. It fails with ErrCorrupt of an entry of no short name,
// which Linux lists but can't look up.
func (d *DirEntry) Info() (fs.FileInfo, error) {
	info, _, err := d.f.info(d.n)
	if err != nil {
		return nil, &fs.PathError{Op: "stat", Path: d.Name(), Err: err}
	}
	return info, nil
}

// Open opens the entry, as FS.Open does by its path, but of this entry
// where its directory has others of names that match its own. It fails
// as Info does.
func (d *DirEntry) Open() (fs.File, error) { return d.f.open(d.n, d.Name()) }

func (d *DirEntry) String() string { return fs.FormatDirEntry(d) }

// Extent is a part of a file's contents on the volume, of Size bytes at
// Offset, or of zeros, not on the volume, at an Offset of -1.
type Extent struct {
	Offset, Size int64
}

// Extents returns where the contents of the entry, a file, are on the
// volume, in their order, of the file's size in all, as for reading them
// in place. It fails with ErrCorrupt where the file's chain ends before
// its size, or breaks, as a read of the file fails there. A file of a
// size but no first cluster, which Linux reads as zeros, has one extent
// of zeros.
func (d *DirEntry) Extents() ([]Extent, error) {
	if d.IsDir() {
		return nil, &fs.PathError{Op: "extents", Path: d.Name(), Err: errIsDir}
	}
	extents, err := d.f.FileExtents(d.n.d.cluster, int64(d.n.d.size))
	if err != nil {
		return nil, &fs.PathError{Op: "extents", Path: d.Name(), Err: err}
	}
	return extents, nil
}

// FileExtents returns the extents of a file of the first cluster and the
// size its Stat gives, as DirEntry.Extents does, which are all its
// contents depend on. It lets them be found later, as on an FS of the same
// volume opened again, without keeping the DirEntry or its extents.
func (f *FS) FileExtents(cluster uint32, size int64) ([]Extent, error) {
	switch {
	case size < 0 || size > math.MaxUint32:
		return nil, fs.ErrInvalid
	case size == 0:
		return nil, nil
	}
	runs, err := f.fileRuns(cluster, size)
	if err != nil {
		return nil, err
	}
	extents := make([]Extent, len(runs))
	for i, r := range runs {
		extents[i] = Extent{r.at, min(r.n, size-r.pos)}
	}
	return extents, nil
}

// fileRuns returns the runs of a file of size bytes from cluster start,
// or of zeros where it has no first cluster, as Linux's fat_bmap_cluster
// maps none of it, which it reads as zeros (see chain).
func (f *FS) fileRuns(start uint32, size int64) ([]run, error) {
	if start == 0 {
		return []run{{hole, 0, size}}, nil
	}
	cs := f.g.clusterSize
	return f.chain(start, (size+cs-1)/cs)
}

// file is an open entry. A file's chain is followed when it is first
// read. A directory's entries are read when it is opened, to check it.
type file struct {
	f    *FS
	n    *node
	info *fileInfo
	name string

	once sync.Once
	x    *extents
	off  int64
	// entries are a directory's entries not yet listed.
	entries []fs.DirEntry
	closed  bool
}

var errClosed = errors.New("file already closed")

func (f *file) Stat() (fs.FileInfo, error) {
	if f.closed {
		return nil, &fs.PathError{Op: "stat", Path: f.name, Err: errClosed}
	}
	return f.info, nil
}

// chain follows the file's chain, of as many clusters as its size takes,
// keeping where it breaks for reads beyond.
func (f *file) chain() {
	f.once.Do(func() {
		if f.x.size == 0 {
			return
		}
		f.x.runs, f.x.err = f.f.fileRuns(f.n.d.cluster, f.x.size)
		if f.x.err != nil {
			f.x.err = &fs.PathError{Op: "read", Path: f.name, Err: f.x.err}
		}
	})
}

func (f *file) Read(b []byte) (int, error) {
	n, err := f.ReadAt(b, f.off)
	f.off += int64(n)
	if err == io.EOF && n > 0 {
		err = nil
	}
	return n, err
}

// ReadAt reads the file at off. It fails where its chain ends before its
// size, or breaks, as Linux's reads do.
func (f *file) ReadAt(b []byte, off int64) (int, error) {
	switch {
	case f.closed:
		return 0, &fs.PathError{Op: "read", Path: f.name, Err: errClosed}
	case f.x == nil:
		return 0, &fs.PathError{Op: "read", Path: f.name, Err: errIsDir}
	}
	f.chain()
	return f.x.ReadAt(b, off)
}

var errIsDir = errors.New("is a directory")

func (f *file) Seek(offset int64, whence int) (int64, error) {
	switch {
	case f.closed:
		return 0, &fs.PathError{Op: "seek", Path: f.name, Err: errClosed}
	case f.x == nil:
		return 0, &fs.PathError{Op: "seek", Path: f.name, Err: errIsDir}
	}
	switch whence {
	case io.SeekStart:
	case io.SeekCurrent:
		offset += f.off
	case io.SeekEnd:
		offset += f.x.size
	default:
		return 0, &fs.PathError{Op: "seek", Path: f.name, Err: fs.ErrInvalid}
	}
	if offset < 0 {
		return 0, &fs.PathError{Op: "seek", Path: f.name, Err: errNegative}
	}
	f.off = offset
	return offset, nil
}

// ReadDir lists the directory's entries, in their order, as
// fs.ReadDirFile does.
func (f *file) ReadDir(n int) ([]fs.DirEntry, error) {
	if f.closed {
		return nil, &fs.PathError{Op: "readdir", Path: f.name, Err: errClosed}
	}
	if f.x != nil {
		return nil, &fs.PathError{Op: "readdir", Path: f.name, Err: errNotDir}
	}
	if n <= 0 {
		entries := f.entries
		f.entries = nil
		return entries, nil
	}
	if len(f.entries) == 0 {
		return nil, io.EOF
	}
	n = min(n, len(f.entries))
	entries := f.entries[:n]
	f.entries = f.entries[n:]
	return entries, nil
}

func (f *file) Close() error {
	if f.closed {
		return &fs.PathError{Op: "close", Path: f.name, Err: errClosed}
	}
	f.closed = true
	return nil
}
