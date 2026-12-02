// SPDX-FileCopyrightText: 2026 Philip Eklöf
//
// SPDX-License-Identifier: MIT

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"unicode/utf16"

	"pxy.se/go/fatfs"
)

// newImage returns a FAT12 file system of 2048 sectors of 512 bytes, of
// one sector a cluster, one FAT and a root directory of 16 sectors, whose
// root holds the records.
func newImage(records ...[]byte) []byte {
	b := make([]byte, 2048*512)
	copy(b, []byte{0xeb, 0x3c, 0x90})
	copy(b[3:], "test    ")
	binary.LittleEndian.PutUint16(b[11:], 512)
	b[13] = 1
	binary.LittleEndian.PutUint16(b[14:], 1)
	b[16] = 1
	binary.LittleEndian.PutUint16(b[17:], 256)
	binary.LittleEndian.PutUint16(b[19:], 2048)
	b[21] = 0xf8
	binary.LittleEndian.PutUint16(b[22:], 6)
	b[510], b[511] = 0x55, 0xaa
	copy(b[512:], []byte{0xf8, 0xff, 0xff})
	copy(b[7*512:], bytes.Join(records, nil))
	return b
}

// short returns the record of an empty file's short entry.
func short(name string) []byte {
	e := make([]byte, 32)
	copy(e, fmt.Sprintf("%-11s", name))
	e[11] = 0x20
	return e
}

// long returns the records of the long name, of UTF-16 units u, of the
// short entry e, followed by e.
func long(u []uint16, e []byte) []byte {
	if len(u)%13 != 0 {
		u = append(u, 0)
	}
	for len(u)%13 != 0 {
		u = append(u, 0xffff)
	}
	var sum byte
	for _, c := range e[:11] {
		sum = (sum&1)<<7 | sum>>1
		sum += c
	}
	var out []byte
	for s := len(u) / 13; s >= 1; s-- {
		r := make([]byte, 32)
		r[0] = byte(s)
		if s == len(u)/13 {
			r[0] |= 0x40
		}
		r[11], r[13] = 0x0f, sum
		for j, o := range [13]int{1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30} {
			binary.LittleEndian.PutUint16(r[o:], u[(s-1)*13+j])
		}
		out = append(out, r...)
	}
	return append(out, e...)
}

func hexNames(names ...string) []string {
	var out []string
	for _, n := range names {
		out = append(out, hex.EncodeToString([]byte(n)))
	}
	return out
}

// TestStopsAtBadName checks that a listing Linux fails with EIO is taken
// for one at a name go-fatfs leaves out only where the names Linux listed
// are those before it.
func TestStopsAtBadName(t *testing.T) {
	for _, c := range []struct {
		what    string
		records [][]byte
		linux   []string
		err     string
		want    bool
	}{
		{"short name of a slash", [][]byte{short("A"), short("/X"), short("B")}, []string{"A"}, "EIO", true},
		{"long name of a slash", [][]byte{short("A"), long(utf16.Encode([]rune("x/y")), short("XY")), short("B")}, []string{"A"}, "EIO", true},
		{"long name of half a pair", [][]byte{long([]uint16{0xd800}, short("XY")), short("B")}, nil, "EIO", true},
		{"other error", [][]byte{short("A"), short("/X"), short("B")}, []string{"A"}, "ENOMEM", false},
		{"before the name", [][]byte{short("A"), short("/X"), short("B")}, nil, "EIO", false},
		{"no such name", [][]byte{short("A"), short("B")}, nil, "EIO", false},
		{"no such name, all listed", [][]byte{short("A"), short("B")}, []string{"A", "B"}, "EIO", false},
	} {
		img := bytes.NewReader(newImage(c.records...))
		fsys, err := fatfs.Open(img)
		if err != nil {
			t.Fatal(err)
		}
		geo, err := readGeometry(img, fsys.Type())
		if err != nil {
			t.Fatal(err)
		}
		des, err := fsys.ReadDir(".")
		if err != nil {
			t.Fatal(err)
		}
		var ours []string
		for _, d := range des {
			ours = append(ours, d.Name())
		}
		cm := &cmp{fsys: fsys, img: img, geo: geo}
		e := &entry{ListError: c.err, Children: hexNames(c.linux...)}
		if got := cm.stopsAtBadName(".", e, hexNames(ours...)); got != c.want {
			t.Errorf("%s: go-fatfs %q, linux %q: %v, want %v", c.what, ours, c.linux, got, c.want)
		}
	}
}

// TestRefused checks that a mount fails of vfat refusing the file system
// only where vfat logged why and mount didn't time out.
func TestRefused(t *testing.T) {
	msg := "mount: failed to setup loop device"
	log := []string{"[ 1.0] FAT-fs (loop0): bogus number of reserved sectors"}
	codepage := []string{"[ 1.0] FAT-fs (loop0): codepage cp437 not found"}
	charset := []string{"[ 1.0] FAT-fs (loop0): IO charset iso8859-1 not found"}
	for _, c := range []struct {
		status int
		log    []string
		want   bool
	}{{1, nil, false}, {32, log, true}, {124, log, false}, {32, codepage, false}, {32, charset, false}} {
		res := &result{MountError: &msg, MountStatus: c.status, KernelLog: c.log}
		if got := refused(res); got != c.want {
			t.Errorf("status %d, log %q: %v, want %v", c.status, c.log, got, c.want)
		}
	}
}

// TestReadRecording checks that only what a finished run recorded, of
// images and variants as they were, is compared.
func TestReadRecording(t *testing.T) {
	sum := func(b []byte) string {
		s := sha256.Sum256(b)
		return hex.EncodeToString(s[:])
	}
	img := newImage(short("A"))
	variants := []byte(`[{"name": "a.flip.0", "base": "a.img", "writes": [], "cut": null}]`)
	setup := func(t *testing.T, info map[string]any) (string, string) {
		dir := t.TempDir()
		images, results := filepath.Join(dir, "images"), filepath.Join(dir, "results")
		for _, d := range []string{images, results} {
			if err := os.Mkdir(d, 0o755); err != nil {
				t.Fatal(err)
			}
		}
		write := func(path string, b []byte) {
			if err := os.WriteFile(path, b, 0o644); err != nil {
				t.Fatal(err)
			}
		}
		write(filepath.Join(images, "a.img"), img)
		write(filepath.Join(images, "variants.json"), variants)
		// A recording of an earlier run, which compare must not take.
		write(filepath.Join(results, "a.flip.1.json"), []byte("{}"))
		b, err := json.Marshal(info)
		if err != nil {
			t.Fatal(err)
		}
		write(filepath.Join(results, "info.json"), b)
		return images, results
	}
	good := func() map[string]any {
		return map[string]any{
			"finished":        "2026-12-04T00:00:00Z",
			"images":          map[string]any{"a": map[string]string{"file": "a.img", "sha256": sum(img)}},
			"variants":        []string{"a.flip.0"},
			"variants_sha256": sum(variants),
		}
	}

	r, err := readRecording(setup(t, good()))
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"a", "a.flip.0"}; !slices.Equal(r.names, want) {
		t.Errorf("names %q, want %q", r.names, want)
	}
	if f, err := r.open("a.img"); err != nil {
		t.Error(err)
	} else {
		f.Close()
	}

	for _, c := range []struct {
		what   string
		change func(map[string]any)
		want   string
	}{
		{"unfinished", func(m map[string]any) { delete(m, "finished") }, "didn't finish"},
		{"other variants", func(m map[string]any) { m["variants_sha256"] = sum(nil) }, "isn't the one"},
		{"unknown variant", func(m map[string]any) { m["variants"] = []string{"a.flip.1"} }, "no variant"},
		{"image of info", func(m map[string]any) {
			m["images"] = map[string]any{"info": map[string]string{"file": "info.img", "sha256": sum(img)}}
		}, "info.json"},
	} {
		info := good()
		c.change(info)
		if _, err := readRecording(setup(t, info)); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want an error of %q", c.what, err, c.want)
		}
	}

	info := good()
	info["images"] = map[string]any{"a": map[string]string{"file": "a.img", "sha256": sum(nil)}}
	r, err = readRecording(setup(t, info))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.open("a.img"); err == nil || !strings.Contains(err.Error(), "isn't the image") {
		t.Errorf("changed image: %v, want an error", err)
	}
}
