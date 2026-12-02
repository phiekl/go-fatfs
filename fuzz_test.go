// SPDX-FileCopyrightText: 2026 Philip Eklöf
//
// SPDX-License-Identifier: MIT

package fatfs

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"io/fs"
	"maps"
	"path"
	"reflect"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"
)

// seedImage returns a file system of typ, of sectors of sectorSize and
// clusters of perCluster sectors, and of fats FATs, cut after its ninth
// cluster. Its root holds a volume label, a file of a long name in two
// clusters apart, an empty file of a long name of other than ASCII, and a
// directory, which holds a deleted entry, a file of a long name, and a
// file of the clusters of the first.
func seedImage(f *testing.F, typ Type, sectorSize, perCluster, fats int) *image {
	clusters := map[Type]int{FAT12: 64, FAT16: 5000, FAT32: 1000}[typ]
	fatLength := ((clusters+2)*int(typ)/8 + sectorSize - 1) / sectorSize
	reserved, rootEntries := 1, 2*sectorSize/32
	if typ == FAT32 {
		reserved, rootEntries = 2, 0
	}
	dataStart := reserved + fats*fatLength + rootEntries*32/sectorSize
	sectors := dataStart + clusters*perCluster

	b := make([]byte, (dataStart+8*perCluster)*sectorSize)
	copy(b, []byte{0xeb, 0x3c, 0x90})
	copy(b[3:], "test    ")
	binary.LittleEndian.PutUint16(b[11:], uint16(sectorSize))
	b[13] = byte(perCluster)
	binary.LittleEndian.PutUint16(b[14:], uint16(reserved))
	b[16] = byte(fats)
	binary.LittleEndian.PutUint16(b[17:], uint16(rootEntries))
	if sectors < 0x10000 {
		binary.LittleEndian.PutUint16(b[19:], uint16(sectors))
	} else {
		binary.LittleEndian.PutUint32(b[32:], uint32(sectors))
	}
	b[21] = 0xf8
	binary.LittleEndian.PutUint16(b[24:], 32)
	binary.LittleEndian.PutUint16(b[26:], 64)
	ext := 36
	if typ == FAT32 {
		b[1] = 0x58
		binary.LittleEndian.PutUint32(b[36:], uint32(fatLength))
		binary.LittleEndian.PutUint32(b[44:], 2)
		ext = 64
	} else {
		binary.LittleEndian.PutUint16(b[22:], uint16(fatLength))
	}
	b[ext], b[ext+2] = 0x80, 0x29
	binary.LittleEndian.PutUint32(b[ext+3:], 0xcafe)
	copy(b[ext+7:], "LABEL      "+typ.String()+"   ")
	b[510], b[511] = 0x55, 0xaa
	g, err := parseBoot(b)
	if err != nil || g.typ != typ {
		f.Fatalf("%v of %d byte sectors: %v, %v", typ, sectorSize, g, err)
	}
	im := &image{b: b, g: g, root: int(g.rootStart)}

	const eoc = 0x0fffffff
	cs := int(g.clusterSize)
	im.setFAT(0, 0x0ffffff8)
	im.setFAT(1, eoc)
	file := short("LONGNA~1TXT", 0, 3, uint32(cs+100))
	im.setFAT(3, 6)
	im.setFAT(6, eoc)
	empty := short("UNICOD~1TXT", 0, 0, 0)
	root := dir(
		short("LABEL", AttrVolume, 0, 0),
		long("Long Name.txt", file), file,
		long("Ünïcødé ✓.txt", empty), empty,
		short("SUB", AttrDirectory, 4, 0),
	)
	if typ == FAT32 {
		copy(im.cluster(2), root)
		im.setFAT(2, eoc)
	} else {
		copy(im.b[im.root:], root)
	}
	inner := short("INNERF~1TXT", AttrArchive, 5, uint32(cs/2))
	deleted := short("GONE", 0, 7, 10)
	deleted[0] = 0xe5
	copy(im.cluster(4), dir(
		short(".", AttrDirectory, 4, 0),
		short("..", AttrDirectory, 0, 0),
		deleted,
		long("Inner file.txt", inner), inner,
		short("SHARED", 0, 3, uint32(cs+100)),
	))
	im.setFAT(4, eoc)
	im.setFAT(5, eoc)
	for _, c := range []uint32{3, 5, 6} {
		for i := range im.cluster(c) {
			im.cluster(c)[i] = byte(c + uint32(i))
		}
	}
	for i := int64(1); i < int64(fats); i++ {
		copy(b[g.fatStart+i*g.fatSize:], b[g.fatStart:g.fatStart+g.fatSize])
	}
	return im
}

// seeds returns the images the fuzz targets start from, checked to open
// with the files seedImage makes, of their sizes.
func seeds(f *testing.F) []*image {
	var out []*image
	for _, s := range []struct {
		typ                          Type
		sectorSize, perCluster, fats int
	}{{FAT12, 512, 1, 1}, {FAT12, 4096, 1, 2}, {FAT16, 512, 4, 2}, {FAT32, 512, 8, 2}, {FAT32, 4096, 1, 2}} {
		im := seedImage(f, s.typ, s.sectorSize, s.perCluster, s.fats)
		fsys, err := Open(bytes.NewReader(im.b))
		if err != nil {
			f.Fatal(err)
		}
		cs := int(fsys.ClusterSize())
		want := map[string]int{".": -1, "Long Name.txt": cs + 100, "SUB": -1, "SUB/Inner file.txt": cs / 2, "SUB/SHARED": cs + 100, "Ünïcødé ✓.txt": 0}
		got := map[string]int{}
		err = fs.WalkDir(fsys, ".", func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				got[p] = -1
				return err
			}
			data, err := fs.ReadFile(fsys, p)
			got[p] = len(data)
			return err
		})
		if err != nil || !maps.Equal(got, want) {
			f.Fatalf("%v: %v, %v, want %v", fsys.Type(), got, err, want)
		}
		out = append(out, im)
	}
	return out
}

// FuzzOpen checks no image makes Open, looking up, listing, reading or
// seeking panic or hang, and that what they return agrees, as walk
// checks it.
func FuzzOpen(f *testing.F) {
	for _, im := range seeds(f) {
		f.Add(im.b)
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		walk(t, b, bytes.NewReader(b))
	})
}

// FuzzReadErrors checks as FuzzOpen does an image whose reads fail where
// they touch length bytes from from. A length of 0 fails nothing, as
// failingReader would fail reads across from, of none of its bytes.
func FuzzReadErrors(f *testing.F) {
	for _, im := range seeds(f) {
		g := im.g
		root := g.rootStart
		if g.typ == FAT32 {
			root = im.g.dataStart
		}
		at := func(c uint32) uint32 { return uint32(g.dataStart + int64(c-2)*g.clusterSize) }
		f.Add(im.b, uint32(0), uint32(0))
		f.Add(im.b, uint32(g.fatStart), uint32(g.sectorSize))
		f.Add(im.b, uint32(root)+64, uint32(32))
		f.Add(im.b, at(4)+64, uint32(32))
		f.Add(im.b, at(6), uint32(1))
	}
	f.Fuzz(func(t *testing.T, b []byte, from, length uint32) {
		r := &failingReader{
			r:    bytes.NewReader(b),
			from: int64(from), to: int64(from) + int64(length),
			err: errors.New("broken"), on: length > 0,
		}
		walk(t, b, r)
	})
}

// walker walks a file system, checking that what it returns agrees.
type walker struct {
	t       *testing.T
	fsys    *FS
	r       io.ReaderAt
	cs      int64
	entries int
}

// walk opens the image b, of r, and walks it. Detect must take only what
// Open does as a FAT file system.
func walk(t *testing.T, b []byte, r io.ReaderAt) {
	detected := Detect(b)
	fsys, err := Open(r)
	if err != nil {
		if detected && errors.Is(err, ErrNotFAT) {
			t.Errorf("detected, but %v", err)
		}
		return
	}
	_ = fsys.Type().String()
	w := &walker{t: t, fsys: fsys, r: r, cs: fsys.ClusterSize()}
	w.dir(".", 0)
}

// dir walks the directory p, of depth directories in the root, to 32 and
// a thousand entries in all. Listing it as FS.ReadDir does and by an open
// directory must agree, and names must be valid.
func (w *walker) dir(p string, depth int) {
	t := w.t
	des, err := w.fsys.ReadDir(p)
	file, openErr := w.fsys.Open(p)
	isDir := false
	if openErr == nil {
		// Of names that match more than one entry, p may be a file.
		if info, err := file.Stat(); err == nil && info.IsDir() {
			isDir = true
		} else {
			closeTwice(t, p, file)
		}
	}
	if (err == nil) != isDir {
		t.Fatalf("%s: readdir %v, but open %v, as a directory %v", p, err, openErr, isDir)
	}
	if err != nil {
		return
	}
	listed := w.list(p, file)
	var names []string
	for _, d := range des {
		names = append(names, d.Name())
	}
	slices.Sort(listed)
	if !slices.Equal(listed, names) {
		t.Fatalf("%s: readdir %q, but the open directory lists %q", p, names, listed)
	}
	for _, d := range des {
		if w.entries++; w.entries > 1000 {
			return
		}
		e := d.(*DirEntry)
		name := e.Name()
		if name == "" || name == "." || name == ".." || strings.Contains(name, "/") || !utf8.ValidString(name) {
			t.Fatalf("%s: invalid name %q", p, name)
		}
		child := path.Join(p, name)
		lookUp(w.fsys, child)
		w.sameAsLookup(p, des, e)
		switch {
		case e.IsDir() && depth < 32:
			if f, err := e.Open(); err == nil {
				w.list(child, f)
			}
			w.dir(child, depth+1)
		case !e.IsDir():
			w.file(child, e)
		}
	}
}

// list lists the open directory file two entries at a time, and closes
// it, after which it must fail.
func (w *walker) list(p string, file fs.File) []string {
	t := w.t
	defer closeTwice(t, p, file)
	dir, ok := file.(fs.ReadDirFile)
	if !ok {
		t.Fatalf("%s: open directory isn't an fs.ReadDirFile", p)
	}
	var names []string
	for {
		des, err := dir.ReadDir(2)
		if len(des) > 2 {
			t.Fatalf("%s: %d entries of 2", p, len(des))
		}
		for _, d := range des {
			names = append(names, d.Name())
		}
		if err == io.EOF {
			break
		}
		if err != nil || len(des) == 0 {
			t.Fatalf("%s: listing %d entries, %v", p, len(des), err)
		}
	}
	if rest, err := dir.ReadDir(-1); len(rest) != 0 || err != nil {
		t.Fatalf("%s: %d entries after the end, %v", p, len(rest), err)
	}
	return names
}

// closeTwice closes file, which must fail once closed, as Stat and
// closing it again must.
func closeTwice(t *testing.T, p string, file fs.File) {
	if err := file.Close(); err != nil {
		t.Fatalf("%s: close: %v", p, err)
	}
	if _, err := file.Stat(); err == nil {
		t.Fatalf("%s: stat of a closed file", p)
	}
	if err := file.Close(); err == nil {
		t.Fatalf("%s: closed twice", p)
	}
}

// sameAsLookup checks Stat of the entry e of the directory p, of entries
// des, gives what its Info does, where e is the only entry of the
// directory that the lookup of its name matches.
func (w *walker) sameAsLookup(p string, des []fs.DirEntry, e *DirEntry) {
	elem := strings.TrimRight(e.Name(), ".")
	var matches []*DirEntry
	for _, d := range des {
		s := d.(*DirEntry).n.d
		if elem != "" && s.short != "" && (asciiEqualFold(s.name, elem) || asciiEqualFold(s.short, elem)) {
			matches = append(matches, d.(*DirEntry))
		}
	}
	if len(matches) != 1 || matches[0] != e {
		return
	}
	child := path.Join(p, e.Name())
	looked, err := w.fsys.Stat(child)
	info, infoErr := e.Info()
	switch {
	case (err == nil) != (infoErr == nil):
		w.t.Fatalf("%s: stat %v, but info %v", child, err, infoErr)
	case err == nil && (looked.Name() != info.Name() || !reflect.DeepEqual(looked.Sys(), info.Sys())):
		w.t.Fatalf("%s: stat %+v, but info %+v", child, looked.Sys(), info.Sys())
	}
}

// file checks the file p, of entry e. Its extents must make its size and
// hold what reading it gives, and reading it at an offset or after
// seeking must give that part of it, of a file of up to 1 MiB.
func (w *walker) file(p string, e *DirEntry) {
	t := w.t
	info, infoErr := e.Info()
	file, err := e.Open()
	if (err == nil) != (infoErr == nil) {
		t.Fatalf("%s: open %v, but info %v", p, err, infoErr)
	}
	if err != nil {
		return
	}
	defer closeTwice(t, p, file)
	size := info.Size()
	if size > 1<<20 {
		_, _ = io.Copy(io.Discard, io.LimitReader(file, 1<<20))
		return
	}
	data, readErr := io.ReadAll(file)
	if readErr == nil && int64(len(data)) != size {
		t.Fatalf("%s: read %d bytes of %d", p, len(data), size)
	}
	extents, err := e.Extents()
	st := info.Sys().(*Stat)
	if again, againErr := w.fsys.FileExtents(st.Cluster, st.Size); (againErr == nil) != (err == nil) || !slices.Equal(again, extents) {
		t.Fatalf("%s: extents %v, %v, but of its cluster and size %v, %v", p, extents, err, again, againErr)
	}
	if err != nil {
		if readErr == nil && size > 0 {
			t.Fatalf("%s: extents %v, but reading doesn't fail", p, err)
		}
	} else {
		var total int64
		var raw []byte
		var rawErr error
		for _, x := range extents {
			if x.Size <= 0 || x.Offset < hole {
				t.Fatalf("%s: extents %v", p, extents)
			}
			total += x.Size
			b := make([]byte, x.Size)
			if x.Offset != hole && rawErr == nil {
				rawErr = readAt(w.r, b, x.Offset)
			}
			raw = append(raw, b...)
		}
		switch {
		case total != size:
			t.Fatalf("%s: extents %v of %d bytes, of %d", p, extents, total, size)
		case (rawErr == nil) != (readErr == nil):
			t.Fatalf("%s: reading the extents %v, but the file %v", p, rawErr, readErr)
		case rawErr == nil && !bytes.Equal(raw, data):
			t.Fatalf("%s: extents hold other than the file", p)
		}
	}
	if readErr != nil {
		return
	}

	buf := make([]byte, 64)
	r := file.(io.ReaderAt)
	for _, off := range []int64{0, 1, w.cs - 1, w.cs, size / 2, size - 1, size, size + 1, 1 << 62, -1} {
		n, err := r.ReadAt(buf, off)
		if off < 0 {
			if err == nil {
				t.Fatalf("%s: read at %d", p, off)
			}
			continue
		}
		want := data[min(off, size):min(off+int64(len(buf)), size)]
		switch {
		case !bytes.Equal(buf[:n], want):
			t.Fatalf("%s: read at %d %x, want %x", p, off, buf[:n], want)
		case n < len(buf) && err != io.EOF, n == len(buf) && err != nil && err != io.EOF:
			t.Fatalf("%s: read %d bytes at %d, %v", p, n, off, err)
		}
	}
	s := file.(io.Seeker)
	for _, c := range []struct {
		off    int64
		whence int
		at     int64
	}{{-1, io.SeekEnd, size - 1}, {-w.cs, io.SeekCurrent, size - w.cs}, {0, io.SeekStart, 0}, {-1, io.SeekStart, -1}, {0, 3, -1}} {
		// Seeking before the start, or of no such whence, fails. The
		// first read leaves the offset at the end.
		at, err := s.Seek(c.off, c.whence)
		if c.at < 0 {
			if err == nil {
				t.Fatalf("%s: seek %d of %d to %d", p, c.off, c.whence, at)
			}
			continue
		}
		if err != nil || at != c.at {
			t.Fatalf("%s: seek %d of %d to %d, %v, want %d", p, c.off, c.whence, at, err, c.at)
		}
		n, _ := file.Read(buf)
		if want := data[at:min(at+int64(len(buf)), size)]; !bytes.Equal(buf[:n], want) {
			t.Fatalf("%s: read after seeking to %d %x, want %x", p, at, buf[:n], want)
		}
	}
}

// lookUp looks up the entry p by other names it may have, and names in it
// or beside it that it hasn't.
func lookUp(fsys *FS, p string) {
	info, err := fsys.Stat(p)
	if err != nil {
		return
	}
	names := []string{strings.ToUpper(p), strings.ToLower(p), p + ".", path.Join(p, "missing"), p + "/.."}
	if st, ok := info.Sys().(*Stat); ok && p != "." {
		names = append(names, path.Join(path.Dir(p), st.ShortName))
	}
	for _, n := range names {
		if f, err := fsys.Open(n); err == nil {
			_ = f.Close()
		}
	}
}
