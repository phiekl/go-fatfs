// SPDX-FileCopyrightText: 2026 Philip Eklöf
//
// SPDX-License-Identifier: MIT

package main

import (
	"encoding/binary"
	"errors"
	"io"
	"slices"

	"pxy.se/go/fatfs"
)

// geometry is where the areas of a FAT file system are, of its boot sector,
// as Linux reads it. compare reads directories by it itself, to tell
// whether Linux failed a listing at a name go-fatfs leaves out.
type geometry struct {
	typ         fatfs.Type
	fatStart    int64
	rootStart   int64
	rootSize    int64
	dataStart   int64
	clusterSize int64
	maxCluster  uint32
	rootCluster uint32
}

func readGeometry(r io.ReaderAt, typ fatfs.Type) (*geometry, error) {
	b, err := readSome(r, 0, 512)
	if err != nil {
		return nil, err
	}
	if len(b) < 512 {
		return nil, io.ErrUnexpectedEOF
	}
	le16 := func(o int) int64 { return int64(binary.LittleEndian.Uint16(b[o:])) }
	le32 := func(o int) int64 { return int64(binary.LittleEndian.Uint32(b[o:])) }
	ss, spc, res, fats := le16(11), int64(b[13]), le16(14), int64(b[16])
	total, fatLen := le16(19), le16(22)
	if total == 0 {
		total = le32(32)
	}
	if fatLen == 0 {
		fatLen = le32(36)
	}
	g := &geometry{typ: typ, fatStart: res * ss, clusterSize: ss * spc}
	g.rootStart = (res + fats*fatLen) * ss
	g.rootSize = le16(17) * 32
	g.dataStart = g.rootStart + (g.rootSize+ss-1)/ss*ss
	if g.clusterSize == 0 || total*ss < g.dataStart {
		return nil, errors.New("no area of data")
	}
	g.maxCluster = uint32((total*ss-g.dataStart)/g.clusterSize + 2)
	if typ == fatfs.FAT32 {
		g.rootCluster = uint32(le32(44))
	}
	return g, nil
}

// readSome reads n bytes at off, or fewer where the image ends.
func readSome(r io.ReaderAt, off, n int64) ([]byte, error) {
	b := make([]byte, n)
	m, err := r.ReadAt(b, off)
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
		return nil, err
	}
	return b[:m], nil
}

// next returns the FAT's entry of cluster c.
func (g *geometry) next(r io.ReaderAt, c uint32) (uint32, error) {
	switch g.typ {
	case fatfs.FAT12:
		b, err := readSome(r, g.fatStart+int64(c+c/2), 2)
		if err != nil || len(b) < 2 {
			return 0, io.ErrUnexpectedEOF
		}
		v := uint32(binary.LittleEndian.Uint16(b))
		if c&1 != 0 {
			return v >> 4, nil
		}
		return v & 0xfff, nil
	case fatfs.FAT16:
		b, err := readSome(r, g.fatStart+2*int64(c), 2)
		if err != nil || len(b) < 2 {
			return 0, io.ErrUnexpectedEOF
		}
		return uint32(binary.LittleEndian.Uint16(b)), nil
	}
	b, err := readSome(r, g.fatStart+4*int64(c), 4)
	if err != nil || len(b) < 4 {
		return 0, io.ErrUnexpectedEOF
	}
	return binary.LittleEndian.Uint32(b) & 0x0fffffff, nil
}

// dirData returns the contents of the directory at cluster c, or of the
// root directory where c is 0, up to where its chain or the image ends.
func (g *geometry) dirData(r io.ReaderAt, c uint32) []byte {
	if c == 0 && g.typ != fatfs.FAT32 {
		b, _ := readSome(r, g.rootStart, g.rootSize)
		return b
	}
	if c == 0 {
		c = g.rootCluster
	}
	var out []byte
	seen := map[uint32]bool{}
	for c >= 2 && c < g.maxCluster && !seen[c] {
		seen[c] = true
		b, err := readSome(r, g.dataStart+int64(c-2)*g.clusterSize, g.clusterSize)
		out = append(out, b...)
		if err != nil || int64(len(b)) < g.clusterSize {
			break
		}
		if c, err = g.next(r, c); err != nil {
			break
		}
	}
	return out
}

// listedBeforeBad returns how many names Linux's vfat lists of directory
// contents b before the first it fails at, as empty or of a slash, and
// false where it has none. It reads entries as go-fatfs does, more simply,
// which may only fail to find such a name.
func listedBeforeBad(b []byte) (int, bool) {
	n := 0
	var slots [][]byte
	for off := 0; off+32 <= len(b) && b[off] != 0; off += 32 {
		e := b[off : off+32]
		attr := e[11]
		switch {
		case e[0] == 0xe5:
			slots = nil
			continue
		case attr == 0x0f && e[0]&0x40 != 0:
			slots = [][]byte{e}
			continue
		case attr == 0x0f:
			slots = append(slots, e)
			continue
		case attr&0x08 != 0:
			slots = nil
			continue
		}
		long, haveLong := longName(slots, e)
		slots = nil
		short := shortName(e)
		if short == "" && !haveLong {
			continue
		}
		if string(e[:11]) == ".          " || string(e[:11]) == "..         " {
			continue
		}
		name := short
		if haveLong {
			name = long
		}
		if name == "" || slices.Contains([]byte(name), '/') {
			return n, true
		}
		if name != "." && name != ".." {
			n++
		}
	}
	return n, false
}

// longName returns the long name of short entry e of the slots before it,
// the first of them that of the end of the name, where they make one.
func longName(slots [][]byte, e []byte) (string, bool) {
	if len(slots) == 0 || int(slots[0][0]&^0x40) != len(slots) {
		return "", false
	}
	var sum byte
	for _, c := range e[:11] {
		sum = (sum&1)<<7 | sum>>1
		sum += c
	}
	units := make([]uint16, 13*len(slots))
	for i, s := range slots {
		if int(s[0]&^0x40) != len(slots)-i || s[13] != sum {
			return "", false
		}
		at := (len(slots) - 1 - i) * 13
		for j, o := range [13]int{1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30} {
			units[at+j] = binary.LittleEndian.Uint16(s[o:])
		}
	}
	// As Linux's utf16s_to_utf8s, leaving out halves of surrogate pairs
	// alone.
	var name []rune
	for i := 0; i < len(units) && units[i] != 0; i++ {
		u := rune(units[i])
		switch {
		case u >= 0xdc00 && u < 0xe000:
			continue
		case u >= 0xd800 && u < 0xdc00:
			if i+1 < len(units) && units[i+1] >= 0xdc00 && units[i+1] < 0xe000 {
				name = append(name, 0x10000+(u-0xd800)<<10+rune(units[i+1])-0xdc00)
				i++
			}
			continue
		}
		name = append(name, u)
	}
	return string(name), true
}

// shortName returns the short name of e, of its bytes rather than code page
// 437, which tells whether it is empty or has a slash.
func shortName(e []byte) string {
	trim := func(b []byte) []byte {
		if i := slices.Index(b, 0); i >= 0 {
			b = b[:i]
		}
		for len(b) > 0 && b[len(b)-1] == ' ' {
			b = b[:len(b)-1]
		}
		return b
	}
	base, ext := trim(slices.Clone(e[:8])), trim(slices.Clone(e[8:11]))
	if len(base) > 0 && base[0] == 0x05 {
		base[0] = 0xe5
	}
	if len(ext) == 0 {
		return string(base)
	}
	return string(base) + "." + string(ext)
}
