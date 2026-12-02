// SPDX-FileCopyrightText: 2026 Philip Eklöf
//
// SPDX-License-Identifier: MIT

// Command compare compares what fatkit.py recorded of Linux's vfat with
// what go-fatfs reads of the same images and damaged copies of them.
//
//	compare IMAGES RESULTS [NAME...]
//
// It prints each difference, up to 8 of each image, then the number of
// images and copies of each kind of difference, with an example, and the
// number of entries of each kind of difference or agreement. Names given
// after the directories compare only those. It compares only what
// RESULTS/info.json says a run that finished recorded, of the images and
// variants.json as they were.
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"

	"pxy.se/go/fatfs"
)

// readCap is how much of a file fatkit.py hashes.
const readCap = 64 << 20

type result struct {
	Image      string  `json:"image"`
	MountError *string `json:"mount_error"`
	// MountStatus is mount's exit status, 124 where timeout gave up.
	MountStatus int      `json:"mount_status"`
	DumpError   *string  `json:"dump_error"`
	Entries     []entry  `json:"entries"`
	Truncated   bool     `json:"truncated"`
	KernelLog   []string `json:"kernel_log"`
}

type entry struct {
	Path       string   `json:"path"`
	StatError  string   `json:"stat_error"`
	Statx      *statx   `json:"statx"`
	Children   []string `json:"children"`
	ListError  string   `json:"list_error"`
	ListLimit  bool     `json:"list_limit"`
	DepthLimit bool     `json:"depth_limit"`
	Read       *read    `json:"read"`
}

type statx struct {
	Mode  uint32 `json:"mode"`
	Size  int64  `json:"size"`
	Nlink uint32 `json:"nlink"`
	Mtime int64  `json:"mtime_ns"`
	Atime int64  `json:"atime_ns"`
	Ctime int64  `json:"ctime_ns"`
	Btime *int64 `json:"btime_ns"`
}

type read struct {
	OpenError string `json:"open_error"`
	Error     string `json:"error"`
	Bytes     int64  `json:"bytes"`
	Sha256    string `json:"sha256"`
	Capped    bool   `json:"capped"`
}

type variant struct {
	Name   string               `json:"name"`
	Base   string               `json:"base"`
	Writes [][2]json.RawMessage `json:"writes"`
	Cut    *int64               `json:"cut"`
}

// patched is an image with a variant's writes, cut to size.
type patched struct {
	r      io.ReaderAt
	size   int64
	writes []patch
}

type patch struct {
	off int64
	b   []byte
}

func (p *patched) ReadAt(b []byte, off int64) (int, error) {
	if off >= p.size {
		return 0, io.EOF
	}
	want := len(b)
	if int64(want) > p.size-off {
		b = b[:p.size-off]
	}
	n, err := p.r.ReadAt(b, off)
	for _, w := range p.writes {
		for i, c := range w.b {
			if at := w.off + int64(i) - off; at >= 0 && at < int64(n) {
				b[at] = c
			}
		}
	}
	if err == nil && n < want {
		err = io.EOF
	}
	return n, err
}

// counts counts the entries of each kind of difference or agreement,
// variantKinds the images and copies each kind of difference is in, and
// examples holds one of each.
var (
	counts       = map[string]int{}
	variantKinds = map[string]int{}
	examples     = map[string]string{}
)

// class returns err as text without its numbers and paths, to group by.
func class(err error) string {
	s := err.Error()
	var pe *fs.PathError
	if errors.As(err, &pe) {
		s = pe.Err.Error()
	}
	var b strings.Builder
	for _, r := range s {
		if r >= '0' && r <= '9' {
			if !strings.HasSuffix(b.String(), "N") {
				b.WriteRune('N')
			}
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

type cmp struct {
	name  string
	fsys  *fatfs.FS
	img   io.ReaderAt
	geo   *geometry
	shown int
	kinds map[string]bool
}

func (c *cmp) diff(kind, format string, args ...any) {
	counts[kind]++
	msg := fmt.Sprintf(format, args...)
	if !c.kinds[kind] {
		c.kinds[kind] = true
		variantKinds[kind]++
		if _, ok := examples[kind]; !ok {
			examples[kind] = c.name + ": " + msg
		}
	}
	if c.shown < 8 {
		fmt.Printf("%s: %s: %s\n", c.name, kind, msg)
	}
	c.shown++
}

func main() {
	if len(os.Args) < 3 {
		fmt.Fprintln(os.Stderr, "usage: compare IMAGES RESULTS [NAME...]")
		os.Exit(2)
	}
	images, results := os.Args[1], os.Args[2]
	rec, err := readRecording(images, results)
	if err != nil {
		fatal(err)
	}
	names := os.Args[3:]
	if len(names) == 0 {
		names = rec.names
	}
	bases := map[string]*os.File{}
	for _, name := range names {
		file, v, ok := rec.image(name)
		if !ok {
			fatal(fmt.Errorf("%s: not of the recording", name))
		}
		b, err := os.ReadFile(filepath.Join(results, name+".json"))
		if err != nil {
			fatal(err)
		}
		var res result
		if err := json.Unmarshal(b, &res); err != nil {
			fatal(fmt.Errorf("%s: %w", name, err))
		}
		f := bases[file]
		if f == nil {
			if f, err = rec.open(file); err != nil {
				fatal(err)
			}
			bases[file] = f
		}
		info, err := f.Stat()
		if err != nil {
			fatal(err)
		}
		img := &patched{r: f, size: info.Size()}
		if v.Cut != nil {
			img.size = *v.Cut
		}
		if img.writes, err = patches(v); err != nil {
			fatal(err)
		}
		compare(name, img, &res)
	}
	keys := make([]string, 0, len(counts))
	for k := range counts {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	fmt.Println("\nvariants of each kind of difference, and an example:")
	kinds := make([]string, 0, len(variantKinds))
	for k := range variantKinds {
		kinds = append(kinds, k)
	}
	sort.Strings(kinds)
	for _, k := range kinds {
		fmt.Printf("%6d %s\n       %s\n", variantKinds[k], k, examples[k])
	}
	fmt.Println("\ncounts:")
	for _, k := range keys {
		fmt.Printf("%6d %s\n", counts[k], k)
	}
}

// recording is what fatkit.py's run recorded, of its info.json.
type recording struct {
	images string
	// names are of the images and variants recorded, in the order
	// recorded.
	names []string
	// files are the images' files by their names, and sums their sha256
	// by file.
	files    map[string]string
	sums     map[string]string
	variants map[string]variant
}

type info struct {
	Finished string `json:"finished"`
	Images   map[string]struct {
		File   string `json:"file"`
		Sha256 string `json:"sha256"`
	} `json:"images"`
	Variants       []string `json:"variants"`
	VariantsSha256 string   `json:"variants_sha256"`
}

// readRecording reads results/info.json, and of the variants recorded,
// images/variants.json, which must be what they were made of.
func readRecording(images, results string) (*recording, error) {
	b, err := os.ReadFile(filepath.Join(results, "info.json"))
	if err != nil {
		return nil, err
	}
	var in info
	if err := json.Unmarshal(b, &in); err != nil {
		return nil, fmt.Errorf("info.json: %w", err)
	}
	if in.Finished == "" {
		return nil, fmt.Errorf("%s is of a run that didn't finish", results)
	}
	r := &recording{
		images:   images,
		files:    map[string]string{},
		sums:     map[string]string{},
		variants: map[string]variant{},
	}
	for name, im := range in.Images {
		if name == "info" {
			return nil, errors.New("an image is recorded as info.json")
		}
		r.names = append(r.names, name)
		r.files[name] = im.File
		r.sums[im.File] = im.Sha256
	}
	sort.Strings(r.names)
	if len(in.Variants) == 0 {
		return r, nil
	}
	vb, err := os.ReadFile(filepath.Join(images, "variants.json"))
	if err != nil {
		return nil, err
	}
	if sum := sha256.Sum256(vb); hex.EncodeToString(sum[:]) != in.VariantsSha256 {
		return nil, errors.New("variants.json isn't the one the variants were recorded of")
	}
	var vs []variant
	if err := json.Unmarshal(vb, &vs); err != nil {
		return nil, fmt.Errorf("variants.json: %w", err)
	}
	all := map[string]variant{}
	for _, v := range vs {
		all[v.Name] = v
	}
	for _, name := range in.Variants {
		v, ok := all[name]
		if !ok {
			return nil, fmt.Errorf("variants.json has no variant %s", name)
		}
		r.names = append(r.names, name)
		r.variants[name] = v
	}
	return r, nil
}

// image returns the file of the image name was recorded of, and of a
// variant, its writes.
func (r *recording) image(name string) (string, variant, bool) {
	if v, ok := r.variants[name]; ok {
		return v.Base, v, true
	}
	file, ok := r.files[name]
	return file, variant{}, ok
}

// open opens an image's file, which must be as it was recorded.
func (r *recording) open(file string) (*os.File, error) {
	want, ok := r.sums[file]
	if !ok {
		return nil, fmt.Errorf("%s wasn't recorded", file)
	}
	f, err := os.Open(filepath.Join(r.images, file))
	if err != nil {
		return nil, err
	}
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		f.Close()
		return nil, err
	}
	if hex.EncodeToString(h.Sum(nil)) != want {
		f.Close()
		return nil, fmt.Errorf("%s isn't the image it was recorded of", file)
	}
	return f, nil
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, "compare:", err)
	os.Exit(1)
}

// patches returns a variant's writes, each of an offset and hex bytes.
func patches(v variant) ([]patch, error) {
	var out []patch
	for _, w := range v.Writes {
		var p patch
		var h string
		if err := json.Unmarshal(w[0], &p.off); err != nil {
			return nil, fmt.Errorf("%s: %w", v.Name, err)
		}
		if err := json.Unmarshal(w[1], &h); err != nil {
			return nil, fmt.Errorf("%s: %w", v.Name, err)
		}
		b, err := hex.DecodeString(h)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", v.Name, err)
		}
		p.b = b
		out = append(out, p)
	}
	return out, nil
}

func compare(name string, img io.ReaderAt, res *result) {
	c := &cmp{name: name, kinds: map[string]bool{}}
	counts["images"]++
	fsys, err := fatfs.Open(img)
	switch {
	case res.DumpError != nil:
		c.diff("linux dump error", "%s", *res.DumpError)
		return
	case res.MountError != nil && !refused(res):
		// Of no file system's fault, as of no loop device.
		c.diff("linux mount setup fails", "status %d: %s", res.MountStatus, *res.MountError)
		return
	case res.MountError != nil && err == nil:
		c.diff("mount: linux fails, go-fatfs opens", "%s: %s", *res.MountError, lastLog(res))
		return
	case res.MountError == nil && err != nil:
		c.diff("mount: linux mounts, go-fatfs fails: "+class(err), "%v", err)
		return
	case err != nil:
		counts["both refuse"]++
		return
	}
	c.fsys, c.img = fsys, img
	// Without it, no listing Linux fails is taken for one it fails at a
	// name go-fatfs leaves out.
	c.geo, _ = readGeometry(img, fsys.Type())
	if res.Truncated {
		counts["linux walk limit"]++
	}
	for i := range res.Entries {
		c.entry(&res.Entries[i])
	}
}

// refused reports whether Linux's vfat refused the file system, as it logs
// why, rather than the mount failing before it, timing out or of the
// kernel lacking a code page or character set the options name.
func refused(res *result) bool {
	if res.MountStatus == 124 || lastLog(res) == "" {
		return false
	}
	for _, l := range res.KernelLog {
		if setupMessage.MatchString(l) {
			return false
		}
	}
	return true
}

// setupMessage matches what vfat logs of options the kernel can't serve,
// rather than of the file system.
var setupMessage = regexp.MustCompile(`FAT-fs \(.*\): (codepage|IO charset) \S+ not found`)

// lastLog returns the last line vfat logged.
func lastLog(res *result) string {
	for i := len(res.KernelLog) - 1; i >= 0; i-- {
		if strings.Contains(res.KernelLog[i], "FAT-fs") {
			return res.KernelLog[i]
		}
	}
	return ""
}

func (c *cmp) entry(e *entry) {
	raw, _ := hex.DecodeString(e.Path)
	p := string(raw)
	if p == "" {
		p = "."
	}
	info, err := c.fsys.Stat(p)
	switch {
	case e.StatError != "" && err == nil:
		c.diff("stat: linux fails, go-fatfs doesn't: "+e.StatError, "%q: linux %s", p, e.StatError)
		return
	case e.StatError == "" && err != nil:
		c.diff("stat: go-fatfs fails, linux doesn't: "+class(err), "%q: %v", p, err)
		return
	case err != nil:
		counts["stat: both fail"]++
		return
	}
	st := info.Sys().(*fatfs.Stat)
	lx := e.Statx
	if st.UnixMode != lx.Mode {
		c.diff("mode", "%q: go-fatfs %o linux %o", p, st.UnixMode, lx.Mode)
	}
	if st.Size != lx.Size {
		c.diff("size", "%q: go-fatfs %d linux %d", p, st.Size, lx.Size)
	}
	for _, t := range []struct {
		what  string
		ours  int64
		linux int64
	}{
		{"mtime", st.Mtime.UnixNano(), lx.Mtime},
		{"atime", st.Atime.UnixNano(), lx.Atime},
		// Linux gives the modification time as the change time.
		{"ctime", st.Mtime.UnixNano(), lx.Ctime},
	} {
		if t.ours != t.linux {
			c.diff(t.what, "%q: go-fatfs %d linux %d", p, t.ours, t.linux)
		}
	}
	if lx.Btime != nil && st.Btime.UnixNano() != *lx.Btime {
		c.diff("btime", "%q: go-fatfs %d linux %d", p, st.Btime.UnixNano(), *lx.Btime)
	}
	if info.IsDir() {
		c.dir(p, e)
	} else if e.Read != nil {
		c.file(p, e.Read)
	}
}

func (c *cmp) dir(p string, e *entry) {
	if e.DepthLimit {
		return
	}
	f, err := c.fsys.Open(p)
	if err != nil {
		if e.ListError == "" {
			c.diff("list: go-fatfs fails, linux doesn't", "%q: %v", p, err)
		}
		return
	}
	defer f.Close()
	des, err := f.(fs.ReadDirFile).ReadDir(-1)
	var ours []string
	for _, d := range des {
		ours = append(ours, hex.EncodeToString([]byte(d.Name())))
	}
	theirs := e.Children
	switch {
	case e.ListError != "" && err == nil:
		if c.stopsAtBadName(p, e, ours) {
			counts["list: linux stops where go-fatfs leaves a name out"]++
		} else {
			c.diff("list: linux fails, go-fatfs doesn't", "%q: linux %s, go-fatfs %s linux %s",
				p, e.ListError, names(ours), names(theirs))
		}
		return
	case e.ListError == "" && err != nil:
		c.diff("list: go-fatfs fails, linux doesn't: "+class(err), "%q: %v", p, err)
		return
	}
	if e.ListLimit && len(ours) > len(theirs) {
		ours = ours[:len(theirs)]
	}
	if !slices.Equal(ours, theirs) {
		c.diff("listing", "%q: go-fatfs %s linux %s", p, names(ours), names(theirs))
	}
}

// names returns hex names as text, the first and last few of many.
func names(hs []string) string {
	var out []string
	for i, h := range hs {
		if len(hs) > 12 && i == 6 {
			out = append(out, fmt.Sprintf("...%d more...", len(hs)-12))
		}
		if len(hs) > 12 && i >= 6 && i < len(hs)-6 {
			continue
		}
		b, _ := hex.DecodeString(h)
		out = append(out, fmt.Sprintf("%q", b))
	}
	return fmt.Sprintf("%d [%s]", len(hs), strings.Join(out, " "))
}

// stopsAtBadName reports whether Linux failed listing directory p at a name
// it can't list, empty or of a slash, which go-fatfs leaves out, having
// listed the names before it as go-fatfs did.
func (c *cmp) stopsAtBadName(p string, e *entry, ours []string) bool {
	if e.ListError != "EIO" || c.geo == nil {
		return false
	}
	var cluster uint32
	if p != "." {
		info, err := c.fsys.Stat(p)
		if err != nil {
			return false
		}
		cluster = info.Sys().(*fatfs.Stat).Cluster
	}
	n, ok := listedBeforeBad(c.geo.dirData(c.img, cluster))
	theirs := e.Children
	return ok && n == len(theirs) && n <= len(ours) && slices.Equal(ours[:n], theirs)
}

func (c *cmp) file(p string, r *read) {
	f, err := c.fsys.Open(p)
	if err != nil {
		if r.OpenError == "" {
			c.diff("open: go-fatfs fails, linux doesn't", "%q: %v", p, err)
		}
		return
	}
	defer f.Close()
	if r.OpenError != "" {
		c.diff("open: linux fails, go-fatfs doesn't", "%q: linux %s", p, r.OpenError)
		return
	}
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f.(io.Reader), readCap))
	sum := hex.EncodeToString(h.Sum(nil))
	switch {
	case r.Error == "" && err != nil:
		c.diff("read: go-fatfs fails, linux doesn't: "+class(err), "%q: after %d of %d: %v",
			p, n, r.Bytes, err)
	case r.Error != "" && err == nil:
		c.diff("read: linux fails, go-fatfs doesn't", "%q: linux %s after %d, go-fatfs read %d",
			p, r.Error, r.Bytes, n)
	case r.Error != "":
		if n != r.Bytes {
			counts["read: both fail, at other offsets"]++
		} else {
			counts["read: both fail alike"]++
		}
	case n != r.Bytes || sum != r.Sha256:
		c.diff("contents", "%q: go-fatfs %d %.12s linux %d %.12s", p, n, sum, r.Bytes, r.Sha256)
	}
}
