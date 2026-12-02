// SPDX-FileCopyrightText: 2026 Philip Eklöf
//
// SPDX-License-Identifier: MIT

package fatfs

import (
	"encoding/binary"
	"strings"
	"time"
	"unicode/utf8"
)

// Attributes of an entry, as its directory records them.
const (
	AttrReadOnly  = 0x01
	AttrHidden    = 0x02
	AttrSystem    = 0x04
	AttrVolume    = 0x08
	AttrDirectory = 0x10
	AttrArchive   = 0x20
	// attrLong is the attributes of an entry of a long name.
	attrLong = AttrReadOnly | AttrHidden | AttrSystem | AttrVolume
)

const (
	entrySize = 32
	// deleted marks a deleted entry, as its first byte.
	deleted = 0xe5
	// lowerBase and lowerExt say a short name's base or extension is
	// shown in lower case, as Windows NT records it.
	lowerBase = 0x08
	lowerExt  = 0x10
	// maxSlots is the most entries a long name takes, of 255 characters
	// and its end.
	maxSlots = 20
)

// dirent is an entry of a directory, as read.
type dirent struct {
	// name is the name shown, its long name or else its short name, and
	// short its short name as shown.
	name, short string
	attr        byte
	cluster     uint32
	size        uint32
	// raw is the entry's record, for its times.
	raw [entrySize]byte
}

func (d *dirent) isDir() bool { return d.attr&AttrDirectory != 0 }

// times returns the entry's modification, access and creation times.
// The access time has only a date, and the modification time is to two
// seconds.
func (d *dirent) times() (mtime, atime, btime time.Time) {
	le16 := func(off int) uint16 { return binary.LittleEndian.Uint16(d.raw[off:]) }
	return fatTime(le16(22), le16(24), 0), fatTime(0, le16(18), 0), fatTime(le16(14), le16(16), d.raw[13])
}

// daysBefore are the days before each month of a year that isn't a leap
// year, by the month's number, of 1 to 12, and 0 of the numbers a date
// may record but no month has, as Linux counts them.
var daysBefore = [16]int64{0, 0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334, 0, 0, 0}

// fatTime returns the time of a time, date and hundredths of a second, as
// Linux's fat_time_fat2unix tells it, of a file system whose times are in
// UTC: any month and day of 0 as 1, and fields beyond their range counted
// on.
func fatTime(t, date uint16, cs byte) time.Time {
	const year2100 = 120
	year := int64(date >> 9)
	month := max(1, int64(date>>5&0xf))
	day := max(1, int64(date&0x1f)) - 1
	leap := (year + 3) / 4
	if year > year2100 {
		leap--
	}
	if year&3 == 0 && year != year2100 && month > 2 {
		leap++
	}
	sec := int64(t&0x1f)*2 + int64(t>>5&0x3f)*60 + int64(t>>11)*3600
	days := year*365 + leap + daysBefore[month] + day + 365*10 + 2
	sec += days*86400 + int64(cs)/100
	return time.Unix(sec, int64(cs)%100*10_000_000).UTC()
}

// checksum is the checksum of a short name, raw, that its long name's
// entries record.
func checksum(raw []byte) byte {
	var sum byte
	for _, c := range raw[:11] {
		sum = (sum&1)<<7 | sum>>1
		sum += c
	}
	return sum
}

// parseDir returns the entries of a directory of contents b, in their
// order, as Linux's vfat lists them, and the number of its entries of
// directories, "." and ".." among them, up to the end its first entry of
// a zero byte marks, which Linux's fat_subdirs counts as its links.
// Entries whose names are no path elements, as of a slash, are left out.
func parseDir(b []byte, fat32 bool) (entries []dirent, dirs int) {
	for off := 0; off+entrySize <= len(b) && b[off] != 0; off += entrySize {
		e := b[off:]
		if e[0] != deleted && e[11]&AttrVolume == 0 && e[11]&AttrDirectory != 0 {
			dirs++
		}
	}
	p := dirParser{b: b}
	for {
		d, ok := p.next(fat32)
		if !ok {
			return entries, dirs
		}
		if validName(d.name) {
			entries = append(entries, d)
		}
	}
}

// validName reports whether name can be an element of a path.
func validName(name string) bool {
	return name != "" && name != "." && name != ".." && !strings.Contains(name, "/")
}

// dirParser reads the entries of a directory, its contents b, from off,
// as Linux's __fat_readdir does.
type dirParser struct {
	b   []byte
	off int
	// long is the long name parsed, of UTF-16.
	long [maxSlots*13 + 1]uint16
}

// record returns the record at off, or false at the end of the
// directory, its contents' or that its first entry of a zero byte marks.
func (p *dirParser) record() ([]byte, bool) {
	if p.off+entrySize > len(p.b) || p.b[p.off] == 0 {
		return nil, false
	}
	return p.b[p.off : p.off+entrySize], true
}

// next returns the next entry, but "." and "..", or false at the end.
func (p *dirParser) next(fat32 bool) (dirent, bool) {
	for {
		e, ok := p.record()
		if !ok {
			return dirent{}, false
		}
		attr := e[11]
		if e[0] == deleted || attr != attrLong && attr&AttrVolume != 0 {
			p.off += entrySize
			continue
		}
		var long string
		haveLong := false
		if attr == attrLong {
			status := p.parseLong()
			switch status {
			case parseEOF:
				return dirent{}, false
			case parseInvalid:
				p.off += entrySize
				continue
			case parseNotLong:
				// The record at off is another entry, read as one.
				continue
			case parseLong:
				long, haveLong = utf16Name(p.long[:]), true
			}
			e = p.b[p.off : p.off+entrySize]
		}
		p.off += entrySize
		short := shortName(e)
		if short == "" && !haveLong {
			// Linux shows a long name without parsing the short one.
			continue
		}
		if string(e[:11]) == ".          " || string(e[:11]) == "..         " {
			continue
		}
		d := dirent{name: short, short: short, attr: e[11]}
		if haveLong {
			d.name = long
		}
		copy(d.raw[:], e)
		d.cluster = uint32(binary.LittleEndian.Uint16(e[26:]))
		if fat32 {
			d.cluster |= uint32(binary.LittleEndian.Uint16(e[20:])) << 16
		}
		d.size = binary.LittleEndian.Uint32(e[28:])
		return d, true
	}
}

// What parseLong found.
const (
	parseLong = iota
	// parseShort is a long name whose checksum isn't its short name's,
	// which is shown instead.
	parseShort
	parseInvalid
	parseNotLong
	parseEOF
)

// parseLong parses the long name whose first entry is at off, as Linux's
// fat_parse_long does, leaving off at the short entry it belongs to, or
// at the record that ended it.
func (p *dirParser) parseLong() int {
restart:
	e := p.b[p.off:]
	id := e[0]
	if id&0x40 == 0 {
		return parseInvalid
	}
	slots := id &^ 0x40
	if slots == 0 || slots > maxSlots {
		return parseInvalid
	}
	sum := e[13]
	slot := slots
	for {
		slot--
		at := int(slot) * 13
		for i, o := range [13]int{1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30} {
			p.long[at+i] = binary.LittleEndian.Uint16(e[o:])
		}
		if e[0]&0x40 != 0 {
			p.long[at+13] = 0
		}
		p.off += entrySize
		if _, ok := p.record(); !ok {
			return parseEOF
		}
		e = p.b[p.off:]
		if slot == 0 {
			break
		}
		if e[11] != attrLong {
			return parseNotLong
		}
		if e[0]&^0x40 != slot || e[13] != sum {
			goto restart
		}
	}
	switch {
	case e[0] == deleted:
		return parseInvalid
	case e[11] == attrLong:
		goto restart
	case e[11]&AttrVolume != 0:
		return parseInvalid
	case checksum(e) != sum:
		return parseShort
	}
	return parseLong
}

// utf16Name returns the long name in u, up to a zero, in UTF-8 as Linux's
// utf16s_to_utf8s gives it, leaving out halves of surrogate pairs alone.
func utf16Name(u []uint16) string {
	var b []byte
	for i := 0; i < len(u) && u[i] != 0; i++ {
		r := rune(u[i])
		switch {
		case r >= 0xdc00 && r < 0xe000:
			continue
		case r >= 0xd800 && r < 0xdc00:
			if i+1 >= len(u) || u[i+1] < 0xdc00 || u[i+1] >= 0xe000 {
				continue
			}
			i++
			r = 0x10000 + (r-0xd800)<<10 + rune(u[i]-0xdc00)
		}
		b = utf8.AppendRune(b, r)
	}
	return string(b)
}

// shortName returns the short name of the entry e, as Linux's
// fat_parse_short shows it by default: its base and extension of code page
// 437 and in lower case as the entry says, without padding, or "" if it
// has none.
func shortName(e []byte) string {
	var raw [11]byte
	copy(raw[:], e)
	if raw[0] == 0x05 {
		raw[0] = deleted
	}
	var name []rune
	length := 0
	for _, c := range raw[:8] {
		if c == 0 {
			break
		}
		name = append(name, shortRune(c, e[12]&lowerBase != 0))
		if c != ' ' {
			length = len(name)
		}
	}
	name = append(name[:length], '.')
	for _, c := range raw[8:] {
		if c == 0 {
			break
		}
		name = append(name, shortRune(c, e[12]&lowerExt != 0))
		if c != ' ' {
			length = len(name)
		}
	}
	return string(name[:length])
}

// shortRune returns the character of c in code page 437, in lower case if
// lower is set, as Linux's cp437 table has it.
func shortRune(c byte, lower bool) rune {
	if lower {
		switch {
		case c >= 'A' && c <= 'Z':
			c += 'a' - 'A'
		case cp437Lower[c] != 0:
			c = cp437Lower[c]
		}
	}
	if c < 0x80 {
		return rune(c)
	}
	return cp437[c-0x80]
}

// cp437Lower are the lower case letters of the upper case letters of code
// page 437 above 0x7f, as Linux's table has them.
var cp437Lower = [256]byte{
	0x80: 0x87, 0x8e: 0x84, 0x8f: 0x86, 0x90: 0x82, 0x92: 0x91,
	0x99: 0x94, 0x9a: 0x81, 0xa5: 0xa4, 0xe4: 0xe5, 0xe8: 0xed,
}

// cp437 are the characters of code page 437 above 0x7f.
var cp437 = [128]rune{
	0x00c7, 0x00fc, 0x00e9, 0x00e2, 0x00e4, 0x00e0, 0x00e5, 0x00e7, // 0x80
	0x00ea, 0x00eb, 0x00e8, 0x00ef, 0x00ee, 0x00ec, 0x00c4, 0x00c5, // 0x88
	0x00c9, 0x00e6, 0x00c6, 0x00f4, 0x00f6, 0x00f2, 0x00fb, 0x00f9, // 0x90
	0x00ff, 0x00d6, 0x00dc, 0x00a2, 0x00a3, 0x00a5, 0x20a7, 0x0192, // 0x98
	0x00e1, 0x00ed, 0x00f3, 0x00fa, 0x00f1, 0x00d1, 0x00aa, 0x00ba, // 0xa0
	0x00bf, 0x2310, 0x00ac, 0x00bd, 0x00bc, 0x00a1, 0x00ab, 0x00bb, // 0xa8
	0x2591, 0x2592, 0x2593, 0x2502, 0x2524, 0x2561, 0x2562, 0x2556, // 0xb0
	0x2555, 0x2563, 0x2551, 0x2557, 0x255d, 0x255c, 0x255b, 0x2510, // 0xb8
	0x2514, 0x2534, 0x252c, 0x251c, 0x2500, 0x253c, 0x255e, 0x255f, // 0xc0
	0x255a, 0x2554, 0x2569, 0x2566, 0x2560, 0x2550, 0x256c, 0x2567, // 0xc8
	0x2568, 0x2564, 0x2565, 0x2559, 0x2558, 0x2552, 0x2553, 0x256b, // 0xd0
	0x256a, 0x2518, 0x250c, 0x2588, 0x2584, 0x258c, 0x2590, 0x2580, // 0xd8
	0x03b1, 0x00df, 0x0393, 0x03c0, 0x03a3, 0x03c3, 0x00b5, 0x03c4, // 0xe0
	0x03a6, 0x0398, 0x03a9, 0x03b4, 0x221e, 0x03c6, 0x03b5, 0x2229, // 0xe8
	0x2261, 0x00b1, 0x2265, 0x2264, 0x2320, 0x2321, 0x00f7, 0x2248, // 0xf0
	0x00b0, 0x2219, 0x00b7, 0x221a, 0x207f, 0x00b2, 0x25a0, 0x00a0, // 0xf8
}
