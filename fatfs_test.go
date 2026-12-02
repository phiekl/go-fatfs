// SPDX-FileCopyrightText: 2026 Philip Eklöf
//
// SPDX-License-Identifier: MIT

package fatfs

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
	"time"
	"unicode/utf16"

	"pxy.se/go/fatfs/internal/testtools"
)

// runTool runs a command of the test tools, failing the test if it fails.
func runTool(t *testing.T, name string, args ...string) {
	t.Helper()
	cmd := exec.Command(name, args...)
	cmd.Env = append(os.Environ(), "MTOOLS_SKIP_CHECK=1", "TZ=UTC", "LC_ALL=C.UTF-8")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%s %s: %v\n%s", name, strings.Join(args, " "), err, out)
	}
}

// treeFile is a file of a tree a test copies to an image.
type treeFile struct {
	path, data string
	mtime      time.Time
	readOnly   bool
}

// testTree returns the files of a tree that has long names, of upper and
// lower case and beyond ASCII, files of many clusters, an empty file and
// nested directories.
func testTree() []treeFile {
	base := time.Date(2024, 2, 29, 13, 37, 42, 0, time.UTC)
	files := []treeFile{
		{path: "README.TXT", data: "upper case short name\n"},
		{path: "readme2.txt", data: "lower case short name\n"},
		{path: "Mixed Case Long Name.text", data: "long name\n"},
		{path: "smörgåsbord.txt", data: "not ASCII\n"},
		{path: "empty"},
		{path: "big.bin", data: strings.Repeat("0123456789abcdef", 10000)},
		{path: "EFI/BOOT/BOOTX64.EFI", data: "MZ not really\n"},
		{path: "EFI/Linux/a very long name that takes several entries of its own.efi", data: "uki\n"},
		{path: "loader/entries/entry.conf", data: "title test\n"},
		{path: "ro.txt", data: "read only\n", readOnly: true},
	}
	for i := range files {
		files[i].mtime = base.Add(time.Duration(i) * 2 * time.Hour)
	}
	return files
}

// makeImage makes an image of a FAT file system of the files, by
// mkfs.vfat with args and mcopy.
func makeImage(t *testing.T, files []treeFile, kib int, args ...string) string {
	t.Helper()
	testtools.Need(t, "mkfs.vfat", "mcopy", "mattrib")
	dir := t.TempDir()
	tree := filepath.Join(dir, "tree")
	if err := os.Mkdir(tree, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		p := filepath.Join(tree, f.path)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(f.data), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(p, f.mtime, f.mtime); err != nil {
			t.Fatal(err)
		}
	}
	img := filepath.Join(dir, "fat.img")
	runTool(t, "mkfs.vfat", append(append([]string{"-C", "-i", "1234abcd"}, args...), img, fmt.Sprint(kib))...)
	entries, err := os.ReadDir(tree)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		runTool(t, "mcopy", "-s", "-m", "-i", img, filepath.Join(tree, e.Name()), "::/")
	}
	for _, f := range files {
		if f.readOnly {
			runTool(t, "mattrib", "-i", img, "+r", "::/"+f.path)
		}
	}
	return img
}

func openImage(t *testing.T, img string) *FS {
	t.Helper()
	b, err := os.ReadFile(img)
	if err != nil {
		t.Fatal(err)
	}
	fsys, err := Open(bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	return fsys
}

// TestTree checks the files mtools copies to images of each FAT, and of
// sectors of 4096 bytes, are read as they were.
func TestTree(t *testing.T) {
	for _, c := range []struct {
		name string
		typ  Type
		kib  int
		args []string
	}{
		{"fat12", FAT12, 4 << 10, []string{"-F", "12"}},
		{"fat16", FAT16, 32 << 10, []string{"-F", "16"}},
		{"fat32", FAT32, 64 << 10, []string{"-F", "32", "-s", "1"}},
		{"fat16-4096", FAT16, 64 << 10, []string{"-F", "16", "-S", "4096"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			files := testTree()
			fsys := openImage(t, makeImage(t, files, c.kib, c.args...))
			if fsys.Type() != c.typ {
				t.Errorf("type %v, want %v", fsys.Type(), c.typ)
			}
			if fsys.VolumeID() != 0x1234abcd {
				t.Errorf("volume ID %08x", fsys.VolumeID())
			}
			checkTree(t, fsys, files)
		})
	}
}

// checkTree checks fsys holds the files, and no others.
func checkTree(t *testing.T, fsys *FS, files []treeFile) {
	t.Helper()
	want := map[string]bool{}
	for _, f := range files {
		want[f.path] = true
		for d := filepath.Dir(f.path); d != "."; d = filepath.Dir(d) {
			want[d] = true
		}
		b, err := fs.ReadFile(fsys, f.path)
		if err != nil {
			t.Errorf("%s: %v", f.path, err)
			continue
		}
		if string(b) != f.data {
			t.Errorf("%s: read %d bytes, want %d", f.path, len(b), len(f.data))
		}
		info, err := fs.Stat(fsys, f.path)
		if err != nil {
			t.Fatal(err)
		}
		st := info.Sys().(*Stat)
		if !st.Mtime.Equal(f.mtime) {
			t.Errorf("%s: mtime %v, want %v", f.path, st.Mtime, f.mtime)
		}
		mode := fs.FileMode(0o755)
		if f.readOnly {
			mode = 0o555
		}
		if info.Mode() != mode || st.UnixMode != 0o100000|uint32(mode) {
			t.Errorf("%s: mode %v (%o), want %v", f.path, info.Mode(), st.UnixMode, mode)
		}
	}
	got := map[string]bool{}
	err := fs.WalkDir(fsys, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if p != "." {
			got[p] = true
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for p := range want {
		if !got[p] {
			t.Errorf("%s not listed", p)
		}
	}
	for p := range got {
		if !want[p] {
			t.Errorf("%s listed, not copied", p)
		}
	}
	var paths []string
	for _, f := range files {
		paths = append(paths, f.path)
	}
	if err := fstest.TestFS(fsys, paths...); err != nil {
		t.Error(err)
	}
}

// TestFragmented checks a file whose clusters aren't contiguous, by mtools
// filling the gap a deleted file left first, is read whole.
func TestFragmented(t *testing.T) {
	testtools.Need(t, "mdel")
	files := []treeFile{{path: "a", data: strings.Repeat("a", 5000)}, {path: "b", data: "b"}}
	img := makeImage(t, files, 4<<10, "-F", "12")
	runTool(t, "mdel", "-i", img, "::/a")
	dir := t.TempDir()
	big := strings.Repeat("0123456789", 3000)
	if err := os.WriteFile(filepath.Join(dir, "c"), []byte(big), 0o644); err != nil {
		t.Fatal(err)
	}
	runTool(t, "mcopy", "-i", img, filepath.Join(dir, "c"), "::/c")
	fsys := openImage(t, img)
	f, err := fsys.Open("c")
	if err != nil {
		t.Fatal(err)
	}
	b, err := io.ReadAll(f.(io.Reader))
	if err != nil || string(b) != big {
		t.Fatalf("read %d bytes, %v", len(b), err)
	}
	if runs := len(f.(*file).x.runs); runs < 2 {
		t.Errorf("%d runs, the test meant a fragmented file", runs)
	}
	// The extents hold the contents, of the file's size.
	var entry *DirEntry
	entries, err := fsys.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if e.Name() == "c" {
			entry = e.(*DirEntry)
		}
	}
	extents, err := entry.Extents()
	if err != nil || len(extents) < 2 {
		t.Fatalf("%v, %v", extents, err)
	}
	image, err := os.ReadFile(img)
	if err != nil {
		t.Fatal(err)
	}
	var joined []byte
	for _, x := range extents {
		joined = append(joined, image[x.Offset:x.Offset+x.Size]...)
	}
	if string(joined) != big {
		t.Errorf("extents hold %d bytes, not the file", len(joined))
	}
	// Reads across the runs, at each offset near their ends.
	ra := f.(io.ReaderAt)
	for _, r := range f.(*file).x.runs {
		for _, off := range []int64{r.pos - 3, r.pos + r.n - 3} {
			if off < 0 || off >= int64(len(big)) {
				continue
			}
			buf := make([]byte, 7)
			n, err := ra.ReadAt(buf, off)
			end := min(off+7, int64(len(big)))
			if string(buf[:n]) != big[off:end] || (err != nil && err != io.EOF) {
				t.Errorf("at %d: %q, %v", off, buf[:n], err)
			}
		}
	}
}

// TestDefaultType checks images of mkfs.vfat's default FAT for their
// sizes are told as theirs.
func TestDefaultType(t *testing.T) {
	for _, c := range []struct {
		kib int
		typ Type
	}{{1 << 10, FAT12}, {64 << 10, FAT16}, {600 << 10, FAT32}} {
		fsys := openImage(t, makeImage(t, testTree()[:3], c.kib))
		if fsys.Type() != c.typ {
			t.Errorf("%d KiB: %v, want %v", c.kib, fsys.Type(), c.typ)
		}
	}
}

// image is a file system a test builds. newImage builds a FAT12 or
// FAT16 one, of 512 byte sectors and clusters, one FAT and a root
// directory of 16 sectors.
type image struct {
	b    []byte
	g    *geometry
	root int
}

// newImage returns an empty image of sectors, of FAT12 below 4096.
func newImage(t testing.TB, sectors int) *image {
	b := make([]byte, sectors*512)
	copy(b, []byte{0xeb, 0x3c, 0x90})
	copy(b[3:], "test    ")
	binary.LittleEndian.PutUint16(b[11:], 512)
	b[13] = 1
	binary.LittleEndian.PutUint16(b[14:], 1)
	b[16] = 1
	binary.LittleEndian.PutUint16(b[17:], 256)
	if sectors < 0x10000 {
		binary.LittleEndian.PutUint16(b[19:], uint16(sectors))
	} else {
		binary.LittleEndian.PutUint32(b[32:], uint32(sectors))
	}
	b[21] = 0xf8
	fatLength := (sectors*2 + 511) / 512
	binary.LittleEndian.PutUint16(b[22:], uint16(fatLength))
	binary.LittleEndian.PutUint32(b[39:], 0xcafe)
	b[510], b[511] = 0x55, 0xaa
	g, err := parseBoot(b)
	if err != nil {
		t.Fatal(err)
	}
	im := &image{b: b, g: g, root: int(g.rootStart)}
	im.setFAT(0, 0xff8)
	im.setFAT(1, 0xfff)
	return im
}

// setFAT sets the FAT entry of cluster c.
func (im *image) setFAT(c, v uint32) {
	switch im.g.typ {
	case FAT12:
		off := int(im.g.fatStart) + int(c+c/2)
		old := binary.LittleEndian.Uint16(im.b[off:])
		if c&1 != 0 {
			old = old&0x000f | uint16(v&0xfff)<<4
		} else {
			old = old&0xf000 | uint16(v&0xfff)
		}
		binary.LittleEndian.PutUint16(im.b[off:], old)
	case FAT16:
		binary.LittleEndian.PutUint16(im.b[int(im.g.fatStart)+2*int(c):], uint16(v))
	default:
		binary.LittleEndian.PutUint32(im.b[int(im.g.fatStart)+4*int(c):], v)
	}
}

// cluster returns the contents of cluster c.
func (im *image) cluster(c uint32) []byte {
	off := im.g.dataStart + int64(c-2)*im.g.clusterSize
	return im.b[off : off+im.g.clusterSize]
}

// short returns the record of a short entry.
func short(name string, attr byte, cluster uint32, size uint32) []byte {
	e := make([]byte, entrySize)
	copy(e, fmt.Sprintf("%-11s", name))
	e[11] = attr
	binary.LittleEndian.PutUint16(e[26:], uint16(cluster))
	binary.LittleEndian.PutUint32(e[28:], size)
	// 2001-02-03 04:05:06
	binary.LittleEndian.PutUint16(e[22:], 4<<11|5<<5|3)
	binary.LittleEndian.PutUint16(e[24:], 21<<9|2<<5|3)
	return e
}

// long returns the records of the long name of the short entry e, in the
// order they are in a directory.
func long(name string, e []byte) []byte {
	u := utf16.Encode([]rune(name))
	if len(u)%13 != 0 {
		u = append(u, 0)
	}
	for len(u)%13 != 0 {
		u = append(u, 0xffff)
	}
	slots := len(u) / 13
	var out []byte
	for s := slots; s >= 1; s-- {
		r := make([]byte, entrySize)
		r[0] = byte(s)
		if s == slots {
			r[0] |= 0x40
		}
		r[11] = attrLong
		r[13] = checksum(e)
		for i, o := range [13]int{1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30} {
			binary.LittleEndian.PutUint16(r[o:], u[(s-1)*13+i])
		}
		out = append(out, r...)
	}
	return out
}

// dir returns the records of a directory, joined.
func dir(records ...[]byte) []byte {
	return bytes.Join(records, nil)
}

func (im *image) open(t *testing.T) *FS {
	t.Helper()
	fsys, err := Open(bytes.NewReader(im.b))
	if err != nil {
		t.Fatal(err)
	}
	return fsys
}

// names returns the names of the root directory's entries, in order.
func names(t *testing.T, fsys *FS, dir string) []string {
	t.Helper()
	f, err := fsys.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	entries, err := f.(fs.ReadDirFile).ReadDir(-1)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range entries {
		out = append(out, e.Name())
	}
	return out
}

// TestShortNames checks short names are shown as Linux shows them by
// default, of code page 437 and in lower case where the entry says.
func TestShortNames(t *testing.T) {
	im := newImage(t, 1024)
	withCase := func(e []byte, lcase byte) []byte { e[12] = lcase; return e }
	raw := func(e []byte, i int, c byte) []byte { e[i] = c; return e }
	copy(im.b[im.root:], dir(
		withCase(short("README  TXT", 0, 0, 0), lowerBase|lowerExt),
		withCase(short("BASE    TXT", 0, 0, 0), lowerBase),
		withCase(short("EXT     TXT", 0, 0, 0), lowerExt),
		short("NOEXT", 0, 0, 0),
		short("A B     C D", 0, 0, 0),
		raw(short("XSIGMA", 0, 0, 0), 0, 0x05),
		withCase(raw(short("XCEDIL", 0, 0, 0), 0, 0x80), lowerBase),
		withCase(raw(short("XGAMMA", 0, 0, 0), 0, 0xe2), lowerBase),
		short("        EXT", 0, 0, 0),
		short("           ", 0, 0, 0),
	))
	want := []string{"readme.txt", "base.TXT", "EXT.txt", "NOEXT", "A B.C D", "σSIGMA", "çcedil", "Γgamma", ".EXT"}
	if got := names(t, im.open(t), "."); !slices.Equal(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
}

// TestLongNames checks long names, and entries left out, as Linux lists
// them.
func TestLongNames(t *testing.T) {
	im := newImage(t, 1024)
	a := short("A~1     TXT", 0, 0, 0)
	b := short("B~1     TXT", 0, 0, 0)
	c := short("C~1     TXT", 0, 0, 0)
	d := short("D~1     TXT", 0, 0, 0)
	badSum := long("wrong checksum.txt", d)
	badSum[13]++
	badSum[entrySize+13]++
	deletedEntry := short("GONE    TXT", 0, 0, 0)
	deletedEntry[0] = deleted
	orphan := long("orphan of no first slot", c)[entrySize:]
	slash := short("SLASH", 0, 0, 0)
	dot := short("DOT", 0, 0, 0)
	blank := short("", 0, 0, 0)
	surrogate := short("SURR", 0, 0, 0)
	surrogateLong := long("xzy", surrogate)
	binary.LittleEndian.PutUint16(surrogateLong[3:], 0xd800)
	copy(im.b[im.root:], dir(
		short("LABEL", AttrVolume, 0, 0),
		long("A long name.txt", a), a,
		long("smörgås 🦀.txt", b), b,
		badSum, d,
		orphan, c,
		deletedEntry,
		long("a/b", slash), slash,
		long(".", dot), dot,
		surrogateLong, surrogate,
		long("blank short name", blank), blank,
		make([]byte, entrySize),
		short("AFTEREND", 0, 0, 0),
	))
	want := []string{"A long name.txt", "smörgås 🦀.txt", "D~1.TXT", "C~1.TXT", "xy", "blank short name"}
	fsys := im.open(t)
	if got := names(t, fsys, "."); !slices.Equal(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
	// Linux lists an entry of no short name, but can't look it up.
	if _, err := fsys.Open("blank short name"); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("opened by path, %v", err)
	}
	entries, err := fsys.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(entries, func(d fs.DirEntry) bool { return d.Name() == "blank short name" })
	if _, err := entries[i].Info(); !errors.Is(err, ErrCorrupt) {
		t.Errorf("stat, %v", err)
	}
	if _, err := entries[i].(*DirEntry).Open(); !errors.Is(err, ErrCorrupt) {
		t.Errorf("opened, %v", err)
	}
}

// TestLookup checks paths are matched as Linux matches them: by long or
// short name, regardless of the case of ASCII letters and dots at the end.
func TestLookup(t *testing.T) {
	im := newImage(t, 1024)
	e := short("LONGNA~1TXT", 0, 2, 3)
	copy(im.b[im.root:], dir(long("Long Name.txt", e), e, short("SUB", AttrDirectory, 3, 0)))
	im.setFAT(2, 0xfff)
	im.setFAT(3, 0xfff)
	copy(im.cluster(2), "abc")
	copy(im.cluster(3), dir(short(".", AttrDirectory, 3, 0), short("..", AttrDirectory, 0, 0), short("INNER", 0, 2, 3)))
	fsys := im.open(t)
	for _, name := range []string{"Long Name.txt", "long name.TXT", "LONGNA~1.TXT", "longna~1.txt", "Long Name.txt...", "sub/inner", "SUB/Inner."} {
		if b, err := fs.ReadFile(fsys, name); err != nil || string(b) != "abc" {
			t.Errorf("%s: %q, %v", name, b, err)
		}
	}
	for _, name := range []string{"Long Name", "sub/x", "Long Name.txt/x", "...", "./sub", "sub/"} {
		if _, err := fsys.Open(name); err == nil {
			t.Errorf("%s opened", name)
		}
	}
}

// TestTimes checks times are told as Linux tells them, by the cases of
// its fat_test.c of no time offset.
func TestTimes(t *testing.T) {
	for _, c := range []struct {
		sec, nsec int64
		time      uint16
		date      uint16
		cs        byte
	}{
		{315532800, 0, 0, 33, 0},
		{4354819198, 0, 49021, 65439, 0},
		{825552000, 0, 0, 8285, 0},
		{951782400, 0, 0, 10333, 0},
		{4107542400, 0, 0, 61537, 0},
		{946684799, 0, 49021, 10143, 100},
		{315532800, 10000000, 0, 33, 1},
		// A date of 0 is that of 1980-01-01, as Linux tells it.
		{315532800, 0, 0, 0, 0},
	} {
		got := fatTime(c.time, c.date, c.cs)
		if want := time.Unix(c.sec, c.nsec); !got.Equal(want) {
			t.Errorf("%d %d %d: %v, want %v", c.time, c.date, c.cs, got, want.UTC())
		}
	}
}

// TestEntryTimes checks an entry's times, and the root's of 0.
func TestEntryTimes(t *testing.T) {
	im := newImage(t, 1024)
	e := short("F", 0, 0, 0)
	e[13] = 150
	binary.LittleEndian.PutUint16(e[14:], 1<<11)
	binary.LittleEndian.PutUint16(e[16:], 20<<9|1<<5|1)
	binary.LittleEndian.PutUint16(e[18:], 22<<9|3<<5|4)
	copy(im.b[im.root:], e)
	fsys := im.open(t)
	info, err := fsys.Stat("F")
	if err != nil {
		t.Fatal(err)
	}
	st := info.Sys().(*Stat)
	for _, c := range []struct {
		name      string
		got, want time.Time
	}{
		{"mtime", st.Mtime, time.Date(2001, 2, 3, 4, 5, 6, 0, time.UTC)},
		{"atime", st.Atime, time.Date(2002, 3, 4, 0, 0, 0, 0, time.UTC)},
		{"btime", st.Btime, time.Date(2000, 1, 1, 1, 0, 1, 500_000_000, time.UTC)},
	} {
		if !c.got.Equal(c.want) {
			t.Errorf("%s %v, want %v", c.name, c.got, c.want)
		}
	}
	info, err = fsys.Stat(".")
	if err != nil {
		t.Fatal(err)
	}
	if st := info.Sys().(*Stat); st.Mtime.Unix() != 0 || !info.IsDir() || info.Size() != 256*32 || st.UnixMode != 0o40755 {
		t.Errorf("root: %v %d %o", st.Mtime, info.Size(), st.UnixMode)
	}
}

// TestCorrupt checks broken chains and directories fail as on Linux, a
// file's only once it is read beyond where its chain breaks.
func TestCorrupt(t *testing.T) {
	type setup func(im *image)
	file := func(cluster, size uint32) setup {
		return func(im *image) { copy(im.b[im.root:], short("F", 0, cluster, size)) }
	}
	subdir := func(cluster uint32) setup {
		return func(im *image) { copy(im.b[im.root:], short("D", AttrDirectory, cluster, 0)) }
	}
	for _, c := range []struct {
		name  string
		setup []setup
		// read is how much of F is read before it fails, or -1 of D.
		read int
	}{
		{"short chain", []setup{file(2, 1500), func(im *image) { im.setFAT(2, 3); im.setFAT(3, 0xfff) }}, 1024},
		{"free cluster", []setup{file(2, 1500), func(im *image) { im.setFAT(2, 0) }}, 512},
		{"beyond the clusters", []setup{file(2, 1500), func(im *image) { im.setFAT(2, 0xff0) }}, 512},
		// Linux would read the file's clusters again. The loop is
		// told once the chain is back at a cluster seen before, of a
		// file it would fill too.
		{"file loop", []setup{file(2, 1<<31), func(im *image) { im.setFAT(2, 3); im.setFAT(3, 2) }}, 1024},
		{"file filled by a loop", []setup{file(2, 1536), func(im *image) { im.setFAT(2, 3); im.setFAT(3, 2) }}, 1024},
		{"bad start", []setup{file(1, 10)}, 0},
		{"dir loop", []setup{subdir(2), func(im *image) {
			im.setFAT(2, 3)
			im.setFAT(3, 2)
			copy(im.cluster(2), dir(short(".", AttrDirectory, 2, 0), short("..", AttrDirectory, 0, 0)))
		}}, -1},
		{"dir without dots", []setup{subdir(2), func(im *image) { im.setFAT(2, 0xfff) }}, -1},
		// Linux counts the entries of directories up to the end marker.
		{"dir with dots after its end", []setup{subdir(2), func(im *image) {
			im.setFAT(2, 0xfff)
			copy(im.cluster(2)[entrySize:], dir(short(".", AttrDirectory, 2, 0), short("..", AttrDirectory, 0, 0)))
		}}, -1},
		{"dir at 0", []setup{subdir(0)}, -1},
	} {
		t.Run(c.name, func(t *testing.T) {
			im := newImage(t, 1024)
			for _, s := range c.setup {
				s(im)
			}
			fsys := im.open(t)
			if c.read < 0 {
				// Linux checks a directory before it can be looked up.
				if _, err := fsys.Stat("D"); !errors.Is(err, ErrCorrupt) {
					t.Errorf("stat, %v", err)
				}
				if _, err := fsys.ReadDir("D"); !errors.Is(err, ErrCorrupt) {
					t.Errorf("listed, %v", err)
				}
				return
			}
			f, err := fsys.Open("F")
			if err != nil {
				t.Fatal(err)
			}
			b, err := io.ReadAll(f.(io.Reader))
			if len(b) != c.read || !errors.Is(err, ErrCorrupt) {
				t.Errorf("read %d bytes, %v", len(b), err)
			}
			entries, err := fsys.ReadDir(".")
			if err != nil {
				t.Fatal(err)
			}
			if _, err := entries[0].(*DirEntry).Extents(); !errors.Is(err, ErrCorrupt) {
				t.Errorf("extents, %v", err)
			}
		})
	}
}

// TestDirOfTwoDirs checks a directory of two entries of directories but
// no "." and ".." is listed, as Linux counts its entries of directories
// but doesn't check their names.
func TestDirOfTwoDirs(t *testing.T) {
	im := newImage(t, 1024)
	copy(im.b[im.root:], short("D", AttrDirectory, 2, 0))
	im.setFAT(2, 0xfff)
	copy(im.cluster(2), dir(short("X", AttrDirectory, 3, 0), short("Y", AttrDirectory, 4, 0)))
	if got := names(t, im.open(t), "D"); !slices.Equal(got, []string{"X", "Y"}) {
		t.Errorf("got %q", got)
	}
}

// TestNoClusters checks a file of a size but no first cluster reads as
// zeros, as Linux maps none of it, and has one extent of them.
func TestNoClusters(t *testing.T) {
	im := newImage(t, 1024)
	copy(im.b[im.root:], short("F", 0, 0, 1500))
	fsys := im.open(t)
	b, err := fs.ReadFile(fsys, "F")
	if err != nil || !bytes.Equal(b, make([]byte, 1500)) {
		t.Errorf("read %d bytes, %v", len(b), err)
	}
	entries, err := fsys.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	extents, err := entries[0].(*DirEntry).Extents()
	if err != nil || !slices.Equal(extents, []Extent{{-1, 1500}}) {
		t.Errorf("extents %v, %v", extents, err)
	}
}

// TestFileExtents checks a file's extents are found of its first cluster
// and size, on another FS of the volume too, as of its entry, and that a
// size no entry can have is refused.
func TestFileExtents(t *testing.T) {
	im := newImage(t, 1024)
	copy(im.b[im.root:], short("F", 0, 2, 1500))
	im.setFAT(2, 5)
	im.setFAT(5, 6)
	im.setFAT(6, 0xfff)
	des, err := im.open(t).ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	want, err := des[0].(*DirEntry).Extents()
	if err != nil {
		t.Fatal(err)
	}
	other := im.open(t)
	for _, c := range []struct {
		cluster uint32
		size    int64
		want    []Extent
		err     error
	}{
		{2, 1500, want, nil},
		{0, 1500, []Extent{{-1, 1500}}, nil},
		{2, 0, nil, nil},
		{2, 2000, nil, ErrCorrupt},
		{2, -1, nil, fs.ErrInvalid},
		{2, math.MaxUint32 + 1, nil, fs.ErrInvalid},
	} {
		got, err := other.FileExtents(c.cluster, c.size)
		if !slices.Equal(got, c.want) || !errors.Is(err, c.err) || (err == nil) != (c.err == nil) {
			t.Errorf("cluster %d, %d bytes: %v, %v, want %v, %v", c.cluster, c.size, got, err, c.want, c.err)
		}
	}
}

// TestDirInItself checks a directory that holds itself, deeper down, is
// refused once reached, as a walk would never end.
func TestDirInItself(t *testing.T) {
	im := newImage(t, 1024)
	copy(im.b[im.root:], short("D", AttrDirectory, 2, 0))
	im.setFAT(2, 0xfff)
	im.setFAT(3, 0xfff)
	copy(im.cluster(2), dir(short(".", AttrDirectory, 2, 0), short("..", AttrDirectory, 0, 0), short("E", AttrDirectory, 3, 0)))
	copy(im.cluster(3), dir(short(".", AttrDirectory, 3, 0), short("..", AttrDirectory, 2, 0), short("BACK", AttrDirectory, 2, 0)))
	fsys := im.open(t)
	if _, err := fsys.ReadDir("D/E"); err != nil {
		t.Fatal(err)
	}
	if _, err := fsys.ReadDir("D/E/BACK"); !errors.Is(err, ErrCorrupt) {
		t.Errorf("listed, %v", err)
	}
	failed := false
	err := fs.WalkDir(fsys, ".", func(p string, d fs.DirEntry, err error) error {
		if p == "D/E/BACK" && errors.Is(err, ErrCorrupt) {
			failed = true
		}
		return nil
	})
	if err != nil || !failed {
		t.Errorf("walked, %v", err)
	}
}

// TestBoot checks boot sectors are refused as Linux refuses them, and
// told FAT12 from FAT16 by their clusters.
func TestBoot(t *testing.T) {
	// Of 34 sectors before the data.
	if g, err := parseBoot(newImage(t, 34+4084).b); err != nil || g.typ != FAT12 || g.maxCluster != 4086 {
		t.Errorf("4084 clusters: %+v, %v", g, err)
	}
	if g, err := parseBoot(newImage(t, 34+4085).b); err != nil || g.typ != FAT16 {
		t.Errorf("4085 clusters: %+v, %v", g, err)
	}
	for _, c := range []struct {
		name string
		edit func(b []byte)
	}{
		{"no reserved", func(b []byte) { b[14] = 0 }},
		{"no FATs", func(b []byte) { b[16] = 0 }},
		{"media", func(b []byte) { b[21] = 0xf1 }},
		{"sector size", func(b []byte) { binary.LittleEndian.PutUint16(b[11:], 768) }},
		{"sector size 8192", func(b []byte) { binary.LittleEndian.PutUint16(b[11:], 8192) }},
		{"per cluster", func(b []byte) { b[13] = 3 }},
		{"no FAT size", func(b []byte) { binary.LittleEndian.PutUint16(b[22:], 0) }},
		{"root entries", func(b []byte) { binary.LittleEndian.PutUint16(b[17:], 17) }},
		{"data beyond", func(b []byte) { binary.LittleEndian.PutUint16(b[19:], 10) }},
		{"too many clusters", func(b []byte) {
			binary.LittleEndian.PutUint16(b[19:], 0)
			binary.LittleEndian.PutUint32(b[32:], 1<<20)
			binary.LittleEndian.PutUint16(b[22:], 4096)
		}},
	} {
		im := newImage(t, 1024)
		c.edit(im.b)
		if _, err := Open(bytes.NewReader(im.b)); !errors.Is(err, ErrNotFAT) {
			t.Errorf("%s: %v", c.name, err)
		}
		if Detect(im.b) {
			t.Errorf("%s: detected", c.name)
		}
	}
	if _, err := Open(bytes.NewReader(make([]byte, 100))); !errors.Is(err, ErrNotFAT) {
		t.Errorf("short: %v", err)
	}
}

// TestDetect checks Detect wants a jump and the signature too.
func TestDetect(t *testing.T) {
	im := newImage(t, 1024)
	if !Detect(im.b) {
		t.Fatal("not detected")
	}
	for _, edit := range []func(b []byte){
		func(b []byte) { b[0] = 0 },
		func(b []byte) { b[2] = 0 },
		func(b []byte) { b[511] = 0 },
	} {
		b := slices.Clone(im.b[:512])
		edit(b)
		if Detect(b) {
			t.Errorf("detected % x", b[:3])
		}
		// Open doesn't need them, as Linux doesn't.
		if _, err := Open(bytes.NewReader(append(b, im.b[512:]...))); err != nil {
			t.Error(err)
		}
	}
	if Detect(im.b[:511]) {
		t.Error("detected of 511 bytes")
	}
}

// TestDetectTools checks Detect tells what mkfs.vfat makes.
func TestDetectTools(t *testing.T) {
	for _, args := range [][]string{{"-F", "12"}, {"-F", "16"}, {"-F", "32", "-s", "1"}} {
		b, err := os.ReadFile(makeImage(t, nil, 64<<10, args...))
		if err != nil {
			t.Fatal(err)
		}
		if !Detect(b) {
			t.Errorf("%v not detected", args)
		}
	}
}

// TestFAT32Root checks a FAT32 root whose chain loops is refused by Open,
// as Linux refuses to mount it, and one at cluster 0 is empty, as Linux
// mounts it.
func TestFAT32Root(t *testing.T) {
	b, err := os.ReadFile(makeImage(t, []treeFile{{path: "f", data: "f"}}, 64<<10, "-F", "32", "-s", "1"))
	if err != nil {
		t.Fatal(err)
	}
	g, err := parseBoot(b)
	if err != nil {
		t.Fatal(err)
	}
	loop := bytes.Clone(b)
	binary.LittleEndian.PutUint32(loop[g.fatStart+4*int64(g.rootCluster):], g.rootCluster)
	if _, err := Open(bytes.NewReader(loop)); !errors.Is(err, ErrCorrupt) {
		t.Errorf("opened, %v", err)
	}
	binary.LittleEndian.PutUint32(b[44:], 0)
	fsys, err := Open(bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	entries, err := fsys.ReadDir(".")
	if err != nil || len(entries) != 0 {
		t.Errorf("listed %v, %v", entries, err)
	}
	if info, err := fsys.Stat("."); err != nil || info.Size() != 0 {
		t.Errorf("stat %v, %v", info, err)
	}
}

// TestDirEndMarker checks a directory is read up to its end marker only,
// as Linux reads it, a sector beyond it that fails failing nothing, while
// one before it fails the directory.
func TestDirEndMarker(t *testing.T) {
	im := newImage(t, 1024)
	copy(im.b[im.root:], dir(short("D", AttrDirectory, 2, 0), short("E", AttrDirectory, 5, 0)))
	for c, next := range map[uint32]uint32{2: 3, 3: 4, 4: 0xfff, 5: 6, 6: 0xfff} {
		im.setFAT(c, next)
	}
	copy(im.cluster(2), dir(short(".", AttrDirectory, 2, 0), short("..", AttrDirectory, 0, 0), short("A", 0, 0, 0)))
	copy(im.cluster(4), dir(short("B", 0, 0, 0)))
	// E's first cluster is full, of no end marker.
	gone := short("GONE", 0, 0, 0)
	gone[0] = deleted
	copy(im.cluster(5), dir(short(".", AttrDirectory, 5, 0), short("..", AttrDirectory, 0, 0)))
	for off := 2 * entrySize; off < 512; off += entrySize {
		copy(im.cluster(5)[off:], gone)
	}
	broken := errors.New("broken")
	at := func(c uint32) int64 { return im.g.dataStart + int64(c-2)*512 }
	r := &failingReader{r: bytes.NewReader(im.b), ranges: [][2]int64{{at(3), at(4)}, {at(6), at(7)}}, err: broken, on: true}
	fsys, err := Open(r)
	if err != nil {
		t.Fatal(err)
	}
	if got := names(t, fsys, "D"); !slices.Equal(got, []string{"A"}) {
		t.Errorf("got %q", got)
	}
	if _, err := fsys.Stat("E"); !errors.Is(err, broken) {
		t.Errorf("stat, %v", err)
	}
}

// TestDirBeyondEnd checks the sectors of a directory beyond the end of a
// volume cut short are left out, as Linux passes over them, and one that
// has fewer than two entries of directories before it fails as cut short,
// whichever error of the end the reader says.
func TestDirBeyondEnd(t *testing.T) {
	im := newImage(t, 1024)
	copy(im.b[im.root:], dir(short("D", AttrDirectory, 2, 0), short("E", AttrDirectory, 999, 0)))
	im.setFAT(2, 1000)
	im.setFAT(1000, 3)
	im.setFAT(3, 0xfff)
	im.setFAT(999, 0xfff)
	// Deleted entries fill D's first cluster, of no end marker.
	gone := short("GONE", 0, 0, 0)
	gone[0] = deleted
	copy(im.cluster(2), dir(short(".", AttrDirectory, 2, 0), short("..", AttrDirectory, 0, 0), short("A", 0, 0, 0)))
	for off := 3 * entrySize; off < 512; off += entrySize {
		copy(im.cluster(2)[off:], gone)
	}
	copy(im.cluster(1000), dir(short("B", 0, 0, 0)))
	copy(im.cluster(3), dir(short("C", 0, 0, 0)))
	copy(im.cluster(999), dir(short(".", AttrDirectory, 999, 0), short("..", AttrDirectory, 0, 0)))
	// Within the last sector, of cluster 1000, and before the one of
	// 999, E's, of a reader that says io.EOF, and one that says
	// io.ErrUnexpectedEOF.
	for _, c := range []struct {
		size int64
		e    error
	}{
		{im.g.dataStart + 998*512 + 100, nil},
		{im.g.dataStart + 997*512, io.ErrUnexpectedEOF},
	} {
		for _, r := range []io.ReaderAt{bytes.NewReader(im.b[:c.size]), unexpectedEOFReader{bytes.NewReader(im.b[:c.size])}} {
			fsys, err := Open(r)
			if err != nil {
				t.Fatal(err)
			}
			if got := names(t, fsys, "D"); !slices.Equal(got, []string{"A", "C"}) {
				t.Errorf("%d, %T: got %q", c.size, r, got)
			}
			if _, err := fsys.Stat("E"); !errors.Is(err, c.e) {
				t.Errorf("%d, %T: stat, %v", c.size, r, err)
			}
		}
	}
}

// unexpectedEOFReader says io.ErrUnexpectedEOF of a read short at the end.
type unexpectedEOFReader struct{ r *bytes.Reader }

func (u unexpectedEOFReader) ReadAt(b []byte, off int64) (int, error) {
	n, err := u.r.ReadAt(b, off)
	if err == io.EOF && n < len(b) {
		err = io.ErrUnexpectedEOF
	}
	return n, err
}

// TestReadAtEOF checks a reader that says io.EOF with a full read at its
// end, as io.ReaderAt allows, is read.
func TestReadAtEOF(t *testing.T) {
	im := newImage(t, 1024)
	if _, err := Open(eofReader{bytes.NewReader(im.b)}); err != nil {
		t.Fatal(err)
	}
}

type eofReader struct{ r *bytes.Reader }

func (e eofReader) ReadAt(b []byte, off int64) (int, error) {
	n, err := e.r.ReadAt(b, off)
	if err == nil {
		err = io.EOF
	}
	return n, err
}

// TestReadErrors checks a read that fails fails what needs it, of the FAT
// or of a file, though it returned all that was asked, but not what
// doesn't, as other sectors of the FAT and what is around it, and a file
// read short says how much it read.
func TestReadErrors(t *testing.T) {
	im := newImage(t, 1024)
	copy(im.b[im.root:], short("F", 0, 2, 1500))
	im.setFAT(2, 3)
	im.setFAT(3, 4)
	im.setFAT(4, 0xfff)
	data := im.cluster(2)[:0]
	for i := range 1536 {
		data = append(data, byte(i))
	}
	broken := errors.New("broken")
	fat := im.g.fatStart
	for _, c := range []struct {
		name     string
		from, to int64
		fails    bool
	}{
		// Of FAT12, cluster 2's entry is at 3, and 3's at 4.
		{"fat", fat + 4, fat + 5, true},
		// A disk fails a sector at a time.
		{"another sector of the fat", fat + 512, fat + 513, false},
		{"before the fat", fat - 1, fat, false},
		{"file", im.g.dataStart + 1024, im.g.dataStart + 1025, true},
		{"unused cluster", im.g.dataStart + 4096, im.g.dataStart + 4097, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := &failingReader{r: bytes.NewReader(im.b), from: c.from, to: c.to, err: broken}
			fsys, err := Open(r)
			if err != nil {
				t.Fatal(err)
			}
			r.on = true
			got, err := fs.ReadFile(fsys, "F")
			if c.fails && !errors.Is(err, broken) || !c.fails && (err != nil || !bytes.Equal(got, data[:1500])) {
				t.Errorf("read, %v", err)
			}
			// The chunk of the FAT that fails is read once, and then a
			// sector at a time, and what is around the FAT not at all.
			if want := map[bool]int{true: 1}[c.name == "another sector of the fat"]; !c.fails && r.hits != want {
				t.Errorf("failed %d times, want %d", r.hits, want)
			}
		})
	}

	// A read of the FAT that fails once fails the read, as the file's
	// runs are made of the chain followed twice.
	t.Run("fat once", func(t *testing.T) {
		r := &failingReader{r: bytes.NewReader(im.b), from: fat + 4, to: fat + 5, err: broken, limit: 3}
		fsys, err := Open(r)
		if err != nil {
			t.Fatal(err)
		}
		r.on = true
		if got, err := fs.ReadFile(fsys, "F"); !errors.Is(err, broken) || !bytes.Equal(got, data[:512]) {
			t.Errorf("read %d bytes, %v", len(got), err)
		}
	})

	t.Run("short", func(t *testing.T) {
		fsys, err := Open(bytes.NewReader(im.b[:im.g.dataStart+1200]))
		if err != nil {
			t.Fatal(err)
		}
		f, err := fsys.Open("F")
		if err != nil {
			t.Fatal(err)
		}
		b := make([]byte, 1500)
		n, err := f.(io.ReaderAt).ReadAt(b, 0)
		if n != 1200 || !errors.Is(err, io.ErrUnexpectedEOF) || !bytes.Equal(b[:n], data[:n]) {
			t.Errorf("read %d bytes, %v", n, err)
		}
	})
}

// TestReadErrorsOnce checks parts of the FAT that fail are read once
// each, and an entry in a sector of them read alone, of a file whose
// entries alternate between two chunks with damage, and of a FAT of
// sectors larger than what fails.
func TestReadErrorsOnce(t *testing.T) {
	broken := errors.New("broken")
	t.Run("chunks", func(t *testing.T) {
		im := newImage(t, 65000)
		if im.g.typ != FAT16 {
			t.Fatalf("%s", im.g.typ)
		}
		const n = 1000
		copy(im.b[im.root:], short("F", 0, 100, n*2*512))
		for i := range uint32(n) {
			im.setFAT(100+i, 40000+i)
			im.setFAT(40000+i, 101+i)
		}
		im.setFAT(40000+n-1, 0xffff)
		r := &failingReader{r: bytes.NewReader(im.b), err: broken}
		// Of clusters 20000 and 60000, in the chunks of the file's.
		r.ranges = [][2]int64{{im.g.fatStart + 40000, im.g.fatStart + 40001}, {im.g.fatStart + 120000, im.g.fatStart + 120001}}
		fsys, err := Open(r)
		if err != nil {
			t.Fatal(err)
		}
		r.on = true
		if _, err := fs.ReadFile(fsys, "F"); err != nil || r.hits != 2 {
			t.Errorf("read, %v, failed %d times", err, r.hits)
		}
	})

	t.Run("large sectors", func(t *testing.T) {
		im := newImage(t, 8192)
		binary.LittleEndian.PutUint16(im.b[11:], 4096)
		binary.LittleEndian.PutUint16(im.b[19:], 1024)
		binary.LittleEndian.PutUint16(im.b[22:], 1)
		g, err := parseBoot(im.b)
		if err != nil {
			t.Fatal(err)
		}
		im.g, im.root = g, int(g.rootStart)
		im.setFAT(0, 0xff8)
		im.setFAT(1, 0xfff)
		copy(im.b[im.root:], short("F", 0, 2, 3*4096))
		im.setFAT(2, 3)
		im.setFAT(3, 4)
		im.setFAT(4, 0xfff)
		r := &failingReader{r: bytes.NewReader(im.b), err: broken}
		// Of the FAT's sector, but not of the file's entries.
		r.ranges = [][2]int64{{g.fatStart + 1024, g.fatStart + 1536}}
		fsys, err := Open(r)
		if err != nil {
			t.Fatal(err)
		}
		r.on = true
		if _, err := fs.ReadFile(fsys, "F"); err != nil || r.hits != 2 {
			t.Errorf("read, %v, failed %d times", err, r.hits)
		}
	})
}

// failingReader returns all asked of r, but with err where it reads any
// of from to to, or of ranges, once on, and counts those reads, of limit
// at most if it isn't 0.
type failingReader struct {
	r        *bytes.Reader
	from, to int64
	ranges   [][2]int64
	err      error
	on       bool
	// hits counts the reads that failed.
	hits, limit int
}

func (f *failingReader) ReadAt(b []byte, off int64) (int, error) {
	n, err := f.r.ReadAt(b, off)
	if !f.on || f.limit > 0 && f.hits >= f.limit {
		return n, err
	}
	for _, rg := range append(f.ranges, [2]int64{f.from, f.to}) {
		if off < rg[1] && off+int64(len(b)) > rg[0] {
			f.hits++
			return n, f.err
		}
	}
	return n, err
}

// sparseReader is a volume of size bytes, of zeros but for its parts, of
// where they are. read counts the bytes read.
type sparseReader struct {
	size  int64
	parts map[int64][]byte
	read  int64
}

func (s *sparseReader) ReadAt(b []byte, off int64) (int, error) {
	if off >= s.size {
		return 0, io.EOF
	}
	n := int(min(int64(len(b)), s.size-off))
	s.read += int64(n)
	clear(b[:n])
	for at, p := range s.parts {
		if at < off+int64(n) && at+int64(len(p)) > off {
			lo, hi := max(at, off), min(at+int64(len(p)), off+int64(n))
			copy(b[lo-off:hi-off], p[lo-at:hi-at])
		}
	}
	if n < len(b) {
		return n, io.EOF
	}
	return n, nil
}

// TestLargeVolume checks FAT32 volumes of as many clusters as Linux takes
// and of as many sectors as a boot sector can say, of a terabyte and more,
// whose files are at their last clusters, read as they are, and that
// nothing is read or kept of the size the volume says.
func TestLargeVolume(t *testing.T) {
	for _, c := range []struct {
		name       string
		perCluster int64
		clusters   int64
	}{{"most clusters", 1, maxFAT32}, {"most sectors", 64, 0}} {
		t.Run(c.name, func(t *testing.T) {
			const ss, reserved = 4096, 2
			sectors, clusters := int64(math.MaxUint32), c.clusters
			fatLength := ((clusters+2)*4 + ss - 1) / ss
			if clusters == 0 {
				fatLength = ((sectors/c.perCluster+2)*4 + ss - 1) / ss
				clusters = (sectors - reserved - 2*fatLength) / c.perCluster
			} else {
				sectors = reserved + 2*fatLength + clusters*c.perCluster
			}
			boot := make([]byte, ss)
			copy(boot, []byte{0xeb, 0x58, 0x90})
			binary.LittleEndian.PutUint16(boot[11:], ss)
			boot[13] = byte(c.perCluster)
			binary.LittleEndian.PutUint16(boot[14:], reserved)
			boot[16] = 2
			boot[21] = 0xf8
			binary.LittleEndian.PutUint32(boot[32:], uint32(sectors))
			binary.LittleEndian.PutUint32(boot[36:], uint32(fatLength))
			binary.LittleEndian.PutUint32(boot[44:], 2)
			boot[510], boot[511] = 0x55, 0xaa
			g, err := parseBoot(boot)
			if err != nil {
				t.Fatal(err)
			}
			if got := int64(g.maxCluster) - 2; got != clusters {
				t.Fatalf("%d clusters, want %d", got, clusters)
			}
			r := &sparseReader{size: sectors * ss, parts: map[int64][]byte{0: boot}}
			at := func(c uint32) int64 { return g.dataStart + int64(c-2)*g.clusterSize }
			setFAT := func(c, v uint32) {
				r.parts[g.fatStart+4*int64(c)] = binary.LittleEndian.AppendUint32(nil, v)
			}
			high := func(e []byte, c uint32) []byte {
				binary.LittleEndian.PutUint16(e[20:], uint16(c>>16))
				return e
			}

			// The last cluster a chain can lead to, as the one after it
			// is of the number of a bad cluster.
			top := min(g.maxCluster-1, 0x0ffffff6)
			cs := g.clusterSize
			r.parts[at(2)] = dir(
				high(short("D", AttrDirectory, top-1, 0), top-1),
				short("HOLE", 0, 0, math.MaxUint32),
			)
			setFAT(2, 0x0fffffff)
			r.parts[at(top-1)] = dir(
				high(short(".", AttrDirectory, top-1, 0), top-1),
				short("..", AttrDirectory, 0, 0),
				high(short("F", 0, top-3, uint32(cs+10)), top-3),
			)
			setFAT(top-1, 0x0fffffff)
			data := make([]byte, cs+10)
			for i := range data {
				data[i] = byte(i*7 + 1)
			}
			r.parts[at(top-3)], r.parts[at(top)] = data[:cs], data[cs:]
			setFAT(top-3, top)
			setFAT(top, 0x0fffffff)

			var before, after runtime.MemStats
			runtime.ReadMemStats(&before)
			fsys, err := Open(r)
			if err != nil {
				t.Fatal(err)
			}
			if got, err := fs.ReadFile(fsys, "D/F"); err != nil || !bytes.Equal(got, data) {
				t.Errorf("D/F: %d bytes, %v", len(got), err)
			}
			des, err := fsys.ReadDir("D")
			if err != nil || len(des) != 1 {
				t.Fatalf("D: %v, %v", des, err)
			}
			extents, err := des[0].(*DirEntry).Extents()
			if want := []Extent{{at(top - 3), cs}, {at(top), 10}}; err != nil || !slices.Equal(extents, want) {
				t.Errorf("D/F: extents %v, %v, want %v", extents, err, want)
			}
			f, err := fsys.Open("HOLE")
			if err != nil {
				t.Fatal(err)
			}
			b := make([]byte, 20)
			if n, err := f.(io.ReaderAt).ReadAt(b, math.MaxUint32-10); n != 10 || err != io.EOF || !bytes.Equal(b[:n], make([]byte, 10)) {
				t.Errorf("HOLE: read %d bytes at its end, %v", n, err)
			}
			runtime.ReadMemStats(&after)
			if got := after.TotalAlloc - before.TotalAlloc; got > 16<<20 {
				t.Errorf("allocated %d MiB", got>>20)
			}
			if r.read > 16<<20 {
				t.Errorf("read %d MiB", r.read>>20)
			}
			if t.Failed() {
				return
			}
			// What the fuzz targets check of any volume, here of one too
			// large for them.
			walk(t, boot, r)
		})
	}
}

// strideReader is a FAT32 volume of 4096 byte sectors and clusters, of
// one FAT, whose chains are of every other cluster, from cluster 3 and
// from 4 to the last, and whose root, at cluster 2, and first clusters of
// those chains are as given.
type strideReader struct {
	g        *geometry
	boot     []byte
	clusters map[uint32][]byte
}

func newStrideReader(t *testing.T, clusters uint32) *strideReader {
	fatLength := ((clusters+2)*4 + 4095) / 4096
	boot := make([]byte, 512)
	copy(boot, []byte{0xeb, 0x58, 0x90})
	binary.LittleEndian.PutUint16(boot[11:], 4096)
	boot[13], boot[16], boot[21] = 1, 1, 0xf8
	binary.LittleEndian.PutUint16(boot[14:], 1)
	binary.LittleEndian.PutUint32(boot[32:], 1+fatLength+clusters)
	binary.LittleEndian.PutUint32(boot[36:], fatLength)
	binary.LittleEndian.PutUint32(boot[44:], 2)
	boot[510], boot[511] = 0x55, 0xaa
	g, err := parseBoot(boot)
	if err != nil {
		t.Fatal(err)
	}
	return &strideReader{g: g, boot: boot, clusters: map[uint32][]byte{}}
}

func (r *strideReader) ReadAt(b []byte, off int64) (int, error) {
	clear(b)
	for i := range b {
		o := off + int64(i)
		switch {
		case o < int64(len(r.boot)):
			b[i] = r.boot[o]
		case o >= r.g.fatStart && o < r.g.fatStart+r.g.fatSize:
			at := o - r.g.fatStart
			c := uint32(at / 4)
			v := c + 2
			if c < 3 || v >= r.g.maxCluster {
				v = 0x0fffffff
			}
			b[i] = byte(v >> (8 * (at % 4)))
		case o >= r.g.dataStart:
			c := uint32((o-r.g.dataStart)/4096) + 2
			if data, ok := r.clusters[c]; ok && int(o%4096) < len(data) {
				b[i] = data[o%4096]
			}
		}
	}
	return len(b), nil
}

// TestLongChains checks listing a directory whose chain runs across a FAT
// of 32 MiB, of a cluster in two, takes memory of what it reads of the
// directory and of a bit for each cluster of its chain, rather than of
// each of the chain's runs, though its size is of all of it, and that the
// extents of a file of such a chain take memory of their number once.
func TestLongChains(t *testing.T) {
	r := newStrideReader(t, 8<<20)
	r.clusters[2] = dir(short("F", 0, 3, math.MaxUint32), short("D", AttrDirectory, 4, 0))
	r.clusters[4] = dir(short(".", AttrDirectory, 4, 0), short("..", AttrDirectory, 0, 0), short("E", 0, 0, 0))
	fsys, err := Open(r)
	if err != nil {
		t.Fatal(err)
	}
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	got := names(t, fsys, "D")
	runtime.ReadMemStats(&after)
	if !slices.Equal(got, []string{"E"}) {
		t.Errorf("D: %q", got)
	}
	if got := after.TotalAlloc - before.TotalAlloc; got > 8<<20 {
		t.Errorf("listing D allocated %d MiB", got>>20)
	}
	// Of clusters 4, 6 and on to the last, of the number 8<<20 + 1.
	info, err := fsys.Stat("D")
	if want := int64(4<<20-1) * 4096; err != nil || info.Size() != want {
		t.Errorf("D: %v, %v, want a size of %d", info, err, want)
	}

	des, err := fsys.ReadDir(".")
	if err != nil || des[1].Name() != "F" {
		t.Fatalf("root: %v, %v", des, err)
	}
	runtime.ReadMemStats(&before)
	extents, err := des[1].(*DirEntry).Extents()
	runtime.ReadMemStats(&after)
	// Of every other cluster of the file of 4 GiB, a cluster each, each
	// extent of 16 bytes, and the runs found of 24.
	if want := 1 << 20; err != nil || len(extents) != want {
		t.Errorf("F: %d extents, %v, want %d", len(extents), err, want)
	}
	if got := after.TotalAlloc - before.TotalAlloc; got > 48<<20 {
		t.Errorf("F's extents allocated %d MiB", got>>20)
	}
}
