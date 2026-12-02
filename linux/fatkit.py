#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Philip Eklöf
#
# SPDX-License-Identifier: MIT
"""Record how Linux's vfat reads FAT images, to compare go-fatfs with.

  fatkit.py build IMAGES      make base images with mkfs.fat and mtools,
                              and as root, with the kernel writing them
  fatkit.py corrupt IMAGES    describe damaged variants of the base images
                              in IMAGES/variants.json
  fatkit.py run IMAGES OUT    as root, mount each image and variant read
                              only and record what Linux shows in OUT
  fatkit.py dump DIR FILE     record a mounted tree, as run does

Run it with python3 -I.
"""

import argparse
import ctypes
import errno
import hashlib
import json
import os
import random
import shutil
import struct
import subprocess
import sys
import tempfile
import time

# The options every image is mounted with, so that a distribution's
# defaults don't matter.
MOUNT_OPTIONS = "ro,loop,utf8,shortname=mixed,codepage=437,tz=UTC"

# Limits of a walk, as a damaged directory may be listed without end.
MAX_DEPTH = 32
MAX_ENTRIES = 50000
READ_CAP = 64 << 20
DUMP_TIMEOUT = 600

ENV = dict(os.environ, MTOOLS_SKIP_CHECK="1", TZ="UTC", LC_ALL="C.UTF-8")


def run(*args, check=True, **kw):
    return subprocess.run(args, check=check, env=ENV, **kw)


def data(n, seed):
    """Returns n bytes made from seed, the same each time."""
    out = bytearray()
    i = 0
    while len(out) < n:
        out += hashlib.sha256(f"{seed}/{i}".encode()).digest()
        i += 1
    return bytes(out[:n])


# The modification times files get, in turn: the earliest FAT records, a
# leap day, an odd second, which FAT rounds, and a late one.
TIMES = [315532800, 951868799, 1741064768, 1741064769, 4102444798]


def make_tree(root, small):
    files = {
        "README.TXT": 22,
        "readme2.txt": 30,
        "MiXeD.Txt": 10,
        "Long file name with spaces.txt": 100,
        "smörgåsbord.txt": 1,
        "日本語.txt": 2,
        "emoji 🦀.txt": 3,
        "a.b.c.d": 4,
        "noext": 511,
        "UPPER.lower": 512,
        ".dotted": 513,
        "x" * 200 + ".txt": 4095,
        "empty": 0,
        "page": 4096,
        "odd": 65537,
        "dir/sub/deeper/deepest/file.txt": 7,
        "dir/sub/other.txt": 8,
        "rodir/inside.txt": 9,
        "readonly.txt": 5,
        "hidden.txt": 5,
        "system.txt": 5,
        "noarchive.txt": 5,
    }
    if not small:
        files["big.bin"] = 3 << 20
    for i in range(40 if small else 300):
        files[f"many/file-{i:03d}.txt"] = i
    os.makedirs(os.path.join(root, "EMPTYDIR"))
    for i, (name, size) in enumerate(sorted(files.items())):
        p = os.path.join(root, name)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "wb") as f:
            f.write(data(size, name))
        t = TIMES[i % len(TIMES)]
        os.utime(p, (t, t))


def boot(b):
    """Returns the layout a boot sector b gives, as Linux reads it."""
    le16 = lambda o: struct.unpack_from("<H", b, o)[0]
    le32 = lambda o: struct.unpack_from("<I", b, o)[0]
    ss, spc, res, fats = le16(11), b[13], le16(14), b[16]
    rootent, fatlen = le16(17), le16(22)
    total = le16(19) or le32(32)
    fat32 = fatlen == 0
    if fat32:
        fatlen = le32(36)
    root_start = (res + fats * fatlen) * ss
    data_start = root_start + rootent * 32
    clusters = (total * ss - data_start) // (ss * spc)
    typ = 32 if fat32 else 12 if clusters <= 4084 else 16
    return {
        "type": typ,
        "ss": ss,
        "cs": ss * spc,
        "fat_start": res * ss,
        "fat_size": fatlen * ss,
        "root_start": root_start,
        "root_size": rootent * 32,
        "data_start": data_start,
        "max_cluster": clusters + 2,
        "root_cluster": le32(44) if fat32 else 0,
    }


def fat_get(b, g, c):
    off = g["fat_start"]
    if g["type"] == 12:
        v = struct.unpack_from("<H", b, off + c + c // 2)[0]
        return (v >> 4 if c & 1 else v) & 0xFFF
    if g["type"] == 16:
        return struct.unpack_from("<H", b, off + 2 * c)[0]
    return struct.unpack_from("<I", b, off + 4 * c)[0] & 0x0FFFFFFF


def fat_put(g, c, v):
    """Returns the writes that set the FAT entry of cluster c to v."""
    off = g["fat_start"]
    if g["type"] == 12:
        return [("fat12", off + c + c // 2, c & 1, v & 0xFFF)]
    if g["type"] == 16:
        return [(off + 2 * c, struct.pack("<H", v & 0xFFFF))]
    return [(off + 4 * c, struct.pack("<I", v & 0x0FFFFFFF))]


def build(images):
    os.makedirs(images, exist_ok=True)
    configs = [
        ("fat12-floppy", ["-F", "12"], 1440, True),
        ("fat12-s4", ["-F", "12", "-s", "4"], 6144, True),
        ("fat12-4k", ["-F", "12", "-S", "4096"], 8192, True),
        ("fat16-1k-bigroot", ["-F", "16", "-S", "1024", "-r", "1024"], 32768, False),
        ("fat32-onefat", ["-F", "32", "-s", "1", "-f", "1"], 65536, False),
        ("fat16-s1", ["-F", "16", "-s", "1"], 16384, False),
        ("fat16", ["-F", "16"], 65536, False),
        ("fat16-4k", ["-F", "16", "-S", "4096"], 131072, False),
        ("fat32-s1", ["-F", "32", "-s", "1"], 65536, False),
        ("fat32", ["-F", "32"], 307200, False),
        ("fat32-4k", ["-F", "32", "-S", "4096", "-s", "1"], 307200, False),
    ]
    with tempfile.TemporaryDirectory() as tmp:
        for name, args, kib, small in configs:
            tree = os.path.join(tmp, name)
            make_tree(tree, small)
            img = os.path.join(images, name + ".img")
            if os.path.exists(img):
                sys.exit(f"{img} exists, and build makes it: move it away first")
            run(
                "mkfs.fat",
                "-C",
                "-i",
                "1234abcd",
                "-n",
                "TEST",
                *args,
                img,
                str(kib),
                stdout=subprocess.DEVNULL,
            )
            for entry in sorted(os.listdir(tree)):
                run("mcopy", "-s", "-m", "-i", img, os.path.join(tree, entry), "::/")
            for attr, path in [
                ("+r", "readonly.txt"),
                ("+h", "hidden.txt"),
                ("+s", "system.txt"),
                ("-a", "noarchive.txt"),
                ("+r", "rodir"),
            ]:
                run("mattrib", "-i", img, attr, "::/" + path)
            fragment(img, tmp)
            print(img)
        if os.geteuid() != 0:
            print("not root: skipping the images the kernel writes")
            return
        for name, args in [
            ("kernel-fat16", ["-F", "16"]),
            ("kernel-fat32", ["-F", "32", "-s", "1"]),
        ]:
            tree = os.path.join(tmp, name)
            make_tree(tree, False)
            img = os.path.join(images, name + ".img")
            if os.path.exists(img):
                sys.exit(f"{img} exists, and build makes it: move it away first")
            run(
                "mkfs.fat",
                "-C",
                "-i",
                "1234abcd",
                "-n",
                "TEST",
                *args,
                img,
                "65536",
                stdout=subprocess.DEVNULL,
            )
            mnt = os.path.join(tmp, name + ".mnt")
            os.mkdir(mnt)
            run(
                "mount",
                "-t",
                "vfat",
                "-o",
                "loop,utf8,shortname=mixed,codepage=437,tz=UTC",
                img,
                mnt,
            )
            try:
                run("cp", "-r", "--preserve=timestamps", tree + "/.", mnt)
                # The read-only attribute, as vfat sets it.
                os.chmod(os.path.join(mnt, "readonly.txt"), 0o555)
            finally:
                run("umount", mnt)
            print(img)


def fragment(img, tmp):
    """Writes a file of three runs of clusters into img, by deleting files
    between others first."""
    with open(img, "rb") as f:
        b = f.read(512)
    cs = boot(b)["cs"]
    src = os.path.join(tmp, "frag-src")
    os.makedirs(src, exist_ok=True)
    run("mmd", "-i", img, "::/frag")
    for name, size in [("a", cs), ("b", cs), ("c", cs), ("d", cs), ("e", cs)]:
        p = os.path.join(src, name)
        with open(p, "wb") as f:
            f.write(data(size, "frag/" + name))
        run("mcopy", "-i", img, p, "::/frag/" + name)
    run("mdel", "-i", img, "::/frag/b")
    run("mdel", "-i", img, "::/frag/d")
    if boot(b)["type"] == 32:
        # mtools allocates from the info sector's hint of the next free
        # cluster, beyond the gaps, unless it is unknown.
        info = struct.unpack_from("<H", b, 48)[0] * boot(b)["ss"]
        with open(img, "r+b") as f:
            f.seek(info + 492)
            f.write(b"\xff\xff\xff\xff")
    p = os.path.join(src, "split")
    with open(p, "wb") as f:
        f.write(data(3 * cs + 1, "frag/split"))
    run("mcopy", "-i", img, p, "::/frag/split")


def dir_clusters(b, g):
    """Returns where directories' first clusters are, by their "." entry."""
    out = []
    for c in range(2, g["max_cluster"]):
        off = g["data_start"] + (c - 2) * g["cs"]
        if off + 32 > len(b):
            break
        if b[off : off + 12] == b".          \x10":
            out.append(off)
    if g["type"] == 32:
        out.append(g["data_start"] + (g["root_cluster"] - 2) * g["cs"])
    return out


def records(b, g):
    """Returns the offsets of the records in use of the root directory and
    of directories' first clusters."""
    areas = [(g["root_start"], g["root_size"])] + [
        (o, g["cs"]) for o in dir_clusters(b, g)
    ]
    out = []
    for start, size in areas:
        for off in range(start, min(start + size, len(b)), 32):
            if b[off] == 0:
                break
            out.append(off)
    return out


def variant(rng, b, g, kind):
    """Returns a damaged variant of b of kind, as its writes, of offsets
    and bytes, and the size it is cut to, or None."""
    used = [
        c for c in range(2, min(g["max_cluster"], 1 << 20)) if fat_get(b, g, c) != 0
    ]
    recs = records(b, g)
    writes, cut = [], None
    eof = {12: 0xFFF, 16: 0xFFFF, 32: 0x0FFFFFFF}[g["type"]]
    bad = {12: 0xFF7, 16: 0xFFF7, 32: 0x0FFFFFF7}[g["type"]]
    if kind == "fatent" and used:
        for _ in range(rng.randint(1, 3)):
            c = rng.choice(used)
            v = rng.choice(
                [
                    0,
                    1,
                    eof,
                    bad,
                    c,
                    rng.choice(used),
                    rng.randrange(2, g["max_cluster"]),
                    g["max_cluster"] + rng.randint(0, 5),
                ]
            )
            writes += fat_put(g, c, v)
    elif kind == "dirent" and recs:
        for _ in range(rng.randint(1, 2)):
            off = rng.choice(recs)
            field = rng.choice(
                [
                    "cluster",
                    "size",
                    "attr",
                    "first",
                    "lcase",
                    "name",
                    "checksum",
                    "ordinal",
                ]
            )
            if field == "cluster":
                v = rng.choice(
                    [
                        0,
                        1,
                        rng.choice(used or [2]),
                        g["max_cluster"],
                        g["root_cluster"],
                        rng.randrange(65536),
                    ]
                )
                writes.append((off + 26, struct.pack("<H", v & 0xFFFF)))
                if g["type"] == 32:
                    writes.append((off + 20, struct.pack("<H", v >> 16)))
            elif field == "size":
                old = struct.unpack_from("<I", b, off + 28)[0]
                v = rng.choice(
                    [
                        0,
                        1,
                        old + 1,
                        max(old - 1, 0),
                        old * 2,
                        0xFFFFFFFF,
                        rng.randrange(1 << 32),
                    ]
                )
                writes.append((off + 28, struct.pack("<I", v & 0xFFFFFFFF)))
            elif field == "attr":
                writes.append(
                    (
                        off + 11,
                        bytes(
                            [
                                rng.choice(
                                    [
                                        b[off + 11] ^ 0x10,
                                        b[off + 11] ^ 0x08,
                                        0x0F,
                                        0x00,
                                        0x3F,
                                        rng.randrange(256),
                                    ]
                                )
                            ]
                        ),
                    )
                )
            elif field == "first":
                writes.append(
                    (off, bytes([rng.choice([0x00, 0xE5, 0x05, 0x2E, 0x20, 0x2F])]))
                )
            elif field == "lcase":
                writes.append(
                    (off + 12, bytes([rng.choice([0x00, 0x08, 0x10, 0x18, 0xFF])]))
                )
            elif field == "name":
                writes.append(
                    (
                        off,
                        rng.choice(
                            [
                                b" " * 11,
                                b"/" + bytes(b[off + 1 : off + 11]),
                                bytes(b[off : off + 7])
                                + b"\x00"
                                + bytes(b[off + 8 : off + 11]),
                            ]
                        ),
                    )
                )
            elif field == "checksum":
                writes.append((off + 13, bytes([rng.randrange(256)])))
            else:
                writes.append(
                    (
                        off,
                        bytes(
                            [rng.choice([0x01, 0x41, 0x42, 0x54, 0x40, b[off] ^ 0x40])]
                        ),
                    )
                )
    elif kind == "flip":
        areas = [(g["fat_start"], min(g["fat_size"], 1 << 20))]
        areas += [(o, g["cs"]) for o in dir_clusters(b, g)] + [
            (g["root_start"], g["root_size"])
        ]
        areas = [a for a in areas if a[1] > 0]
        for _ in range(rng.randint(1, 8)):
            start, size = rng.choice(areas)
            writes.append((start + rng.randrange(size), bytes([rng.randrange(256)])))
    elif kind == "truncate":
        cut = rng.choice(
            [
                rng.randrange(g["data_start"], len(b)),
                g["data_start"]
                + rng.randrange((len(b) - g["data_start"]) // g["cs"] or 1) * g["cs"],
                rng.randrange(512, g["data_start"] + 1),
            ]
        )
    elif kind == "boot":
        field = rng.choice(
            [
                "ss",
                "spc",
                "reserved",
                "fats",
                "rootent",
                "total",
                "fatlen",
                "rootcluster",
                "media",
            ]
        )
        if field == "ss":
            writes.append(
                (11, struct.pack("<H", rng.choice([256, 1024, 2048, 4096, 513])))
            )
        elif field == "spc":
            writes.append((13, bytes([rng.choice([0, 1, 2, 3, 128, 255])])))
        elif field == "reserved":
            writes.append((14, struct.pack("<H", rng.choice([0, 1, 2, 64, 65535]))))
        elif field == "fats":
            writes.append((16, bytes([rng.choice([0, 1, 3, 255])])))
        elif field == "rootent":
            writes.append((17, struct.pack("<H", rng.choice([0, 1, 16, 512, 65535]))))
        elif field == "total":
            v = rng.choice(
                [0, 100, (len(b) // g["ss"]) // 2, len(b) // g["ss"] * 2, 0xFFFFFFFF]
            )
            writes += [(19, struct.pack("<H", 0)), (32, struct.pack("<I", v))]
        elif field == "fatlen":
            off, fmt = (36, "<I") if g["type"] == 32 else (22, "<H")
            writes.append(
                (
                    off,
                    struct.pack(
                        fmt,
                        rng.choice(
                            [
                                1,
                                g["fat_size"] // g["ss"] // 2,
                                g["fat_size"] // g["ss"] + 1,
                            ]
                        ),
                    ),
                )
            )
        elif field == "rootcluster" and g["type"] == 32:
            writes.append(
                (
                    44,
                    struct.pack(
                        "<I", rng.choice([0, 1, 3, g["max_cluster"], 0x0FFFFFF8])
                    ),
                )
            )
        else:
            writes.append((21, bytes([rng.choice([0x00, 0xF0, 0xF8, 0xEF])])))
    if not writes and cut is None:
        return None
    return writes, cut


def corrupt(images, per_kind, seed):
    rng = random.Random(seed)
    variants = []
    for name in sorted(os.listdir(images)):
        if not name.endswith(".img"):
            continue
        with open(os.path.join(images, name), "rb") as f:
            b = f.read()
        g = boot(b)
        for kind in ["fatent", "dirent", "flip", "truncate", "boot"]:
            for i in range(per_kind):
                v = variant(rng, b, g, kind)
                if v is None:
                    continue
                writes, cut = v
                variants.append(
                    {
                        "name": f"{name[:-4]}.{kind}.{i}",
                        "base": name,
                        "writes": [encode_write(b, w) for w in writes],
                        "cut": cut,
                    }
                )
    with open(os.path.join(images, "variants.json"), "w") as f:
        json.dump(variants, f, indent=1)
    print(f"{len(variants)} variants")


def encode_write(b, w):
    """Returns the write w as an offset and hex bytes, of a FAT12 entry the
    bytes that hold it."""
    if w[0] == "fat12":
        _, off, odd, v = w
        old = struct.unpack_from("<H", b, off)[0]
        new = (old & 0x000F | v << 4) if odd else (old & 0xF000 | v)
        return [off, struct.pack("<H", new).hex()]
    return [w[0], w[1].hex()]


def apply(path, v):
    with open(path, "r+b") as f:
        for off, hexed in v["writes"]:
            f.seek(off)
            f.write(bytes.fromhex(hexed))
        if v["cut"] is not None:
            f.truncate(v["cut"])


# statx, for birth times, through libc.
class StatxTimestamp(ctypes.Structure):
    _fields_ = [
        ("tv_sec", ctypes.c_int64),
        ("tv_nsec", ctypes.c_uint32),
        ("reserved", ctypes.c_int32),
    ]


class Statx(ctypes.Structure):
    _fields_ = [
        ("mask", ctypes.c_uint32),
        ("blksize", ctypes.c_uint32),
        ("attributes", ctypes.c_uint64),
        ("nlink", ctypes.c_uint32),
        ("uid", ctypes.c_uint32),
        ("gid", ctypes.c_uint32),
        ("mode", ctypes.c_uint16),
        ("spare0", ctypes.c_uint16),
        ("ino", ctypes.c_uint64),
        ("size", ctypes.c_uint64),
        ("blocks", ctypes.c_uint64),
        ("attributes_mask", ctypes.c_uint64),
        ("atime", StatxTimestamp),
        ("btime", StatxTimestamp),
        ("ctime", StatxTimestamp),
        ("mtime", StatxTimestamp),
        ("rest", ctypes.c_uint8 * 144),
    ]


libc = ctypes.CDLL(None, use_errno=True)
libc.statx.argtypes = [
    ctypes.c_int,
    ctypes.c_char_p,
    ctypes.c_int,
    ctypes.c_uint,
    ctypes.POINTER(Statx),
]
AT_FDCWD, AT_SYMLINK_NOFOLLOW, STATX_ALL = -100, 0x100, 0xFFF


def statx(path):
    st = Statx()
    if (
        libc.statx(AT_FDCWD, path, AT_SYMLINK_NOFOLLOW, STATX_ALL, ctypes.byref(st))
        != 0
    ):
        return None, errno.errorcode.get(ctypes.get_errno(), str(ctypes.get_errno()))
    ns = lambda t: t.tv_sec * 1_000_000_000 + t.tv_nsec
    out = {
        "mode": st.mode,
        "size": st.size,
        "nlink": st.nlink,
        "mtime_ns": ns(st.mtime),
        "atime_ns": ns(st.atime),
        "ctime_ns": ns(st.ctime),
        "attributes": st.attributes,
    }
    if st.mask & 0x800:
        out["btime_ns"] = ns(st.btime)
    return out, None


def errname(e):
    return errno.errorcode.get(e.errno, str(e.errno)) if e.errno else type(e).__name__


def read_file(path):
    h = hashlib.sha256()
    n = 0
    out = {}
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    except OSError as e:
        return {"open_error": errname(e)}
    try:
        while n < READ_CAP:
            try:
                chunk = os.read(fd, min(1 << 20, READ_CAP - n))
            except OSError as e:
                out["error"] = errname(e)
                break
            if not chunk:
                break
            h.update(chunk)
            n += len(chunk)
    finally:
        os.close(fd)
    out.update(bytes=n, sha256=h.hexdigest(), capped=n >= READ_CAP)
    return out


def dump(top):
    """Returns what Linux shows of the tree at top, in directory order."""
    entries = []
    truncated = False
    stack = [(b"", 0)]
    top = os.fsencode(top)
    while stack:
        rel, depth = stack.pop()
        if len(entries) >= MAX_ENTRIES:
            truncated = True
            break
        path = os.path.join(top, rel) if rel else top
        e = {"path": rel.hex(), "name": os.fsdecode(rel)}
        entries.append(e)
        st, err = statx(path)
        if err:
            e["stat_error"] = err
            continue
        e["statx"] = st
        kind = st["mode"] & 0o170000
        if kind == 0o100000:
            e["read"] = read_file(path)
        elif kind == 0o040000:
            if depth >= MAX_DEPTH:
                e["depth_limit"] = True
                continue
            children = []
            try:
                with os.scandir(path) as it:
                    for d in it:
                        children.append(os.fsencode(d.name))
                        if len(children) >= MAX_ENTRIES:
                            e["list_limit"] = True
                            break
            except OSError as ex:
                e["list_error"] = errname(ex)
            e["children"] = [c.hex() for c in children]
            for c in reversed(children):
                stack.append((os.path.join(rel, c) if rel else c, depth + 1))
    return {"entries": entries, "truncated": truncated}


def kernel_log():
    out = subprocess.run(
        ["dmesg"], check=False, capture_output=True, text=True, errors="replace"
    ).stdout
    return [l for l in out.splitlines() if "FAT-fs" in l or "fat" in l.lower()][-50:]


def mount_and_dump(img, out_file, mnt):
    rec = {"image": os.path.basename(img)}
    subprocess.run(["dmesg", "-C"], check=False)
    m = subprocess.run(
        ["timeout", "120", "mount", "-t", "vfat", "-o", MOUNT_OPTIONS, img, mnt],
        check=False,
        capture_output=True,
        text=True,
        errors="replace",
    )
    if m.returncode != 0:
        # Of a status of 124, timeout gave up. Whether Linux refused the
        # file system or the mount failed before is told by the kernel's
        # log, as vfat logs why it refuses one.
        rec["mount_error"] = m.stderr.strip()
        rec["mount_status"] = m.returncode
    else:
        try:
            d = subprocess.run(
                [
                    sys.executable,
                    "-I",
                    os.path.abspath(__file__),
                    "dump",
                    mnt,
                    out_file + ".tree",
                ],
                check=False,
                timeout=DUMP_TIMEOUT,
                capture_output=True,
                text=True,
                errors="replace",
            )
            if d.returncode != 0:
                rec["dump_error"] = d.stderr.strip()[-2000:]
            else:
                with open(out_file + ".tree") as f:
                    rec.update(json.load(f))
        except subprocess.TimeoutExpired:
            rec["dump_error"] = "timeout"
        finally:
            if os.path.exists(out_file + ".tree"):
                os.remove(out_file + ".tree")
            if subprocess.run(["umount", mnt], check=False).returncode != 0:
                subprocess.run(["umount", "-l", mnt], check=False)
    rec["kernel_log"] = kernel_log()
    with open(out_file, "w") as f:
        json.dump(rec, f, indent=1)


def version(*args, err=False):
    # run records the tools build used, but doesn't need them.
    try:
        p = run(*args, capture_output=True, text=True, check=False)
    except FileNotFoundError:
        return ["not installed"]
    return (p.stderr if err else p.stdout).splitlines()[:1]


def tiny_image(path):
    """Writes an empty FAT12 file system of 1 MiB to path, one Linux mounts
    wherever mounting works."""
    b = bytearray(2048 * 512)
    b[0:11] = b"\xeb\x3c\x90test    "
    struct.pack_into("<HBHBHHBH", b, 11, 512, 1, 1, 1, 256, 2048, 0xF8, 6)
    b[38:62] = b"\x29\xcd\xab\x34\x12NO NAME    FAT12   "
    b[510:512] = b"\x55\xaa"
    b[512:515] = b"\xf8\xff\xff"
    with open(path, "wb") as f:
        f.write(b)


def check_mounting(work, mnt):
    """Exits where a valid image can't be mounted, as without loop devices,
    vfat or its code page, which every mount would fail of."""
    try:
        run("modprobe", "vfat", check=False, stderr=subprocess.DEVNULL)
    except FileNotFoundError:
        pass
    img = os.path.join(work, "tiny.img")
    tiny_image(img)
    subprocess.run(["dmesg", "-C"], check=False)
    m = subprocess.run(
        ["timeout", "120", "mount", "-t", "vfat", "-o", MOUNT_OPTIONS, img, mnt],
        check=False,
        capture_output=True,
        text=True,
        errors="replace",
    )
    if m.returncode != 0:
        log = "\n".join(kernel_log())
        sys.exit(f"can't mount a valid image with {MOUNT_OPTIONS}:\n{m.stderr}{log}")
    subprocess.run(["umount", mnt], check=True)
    os.remove(img)


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(1 << 20):
            h.update(chunk)
    return h.hexdigest()


def run_all(images, out, variants_too=True):
    if os.geteuid() != 0:
        sys.exit("run needs root, to mount")
    if os.path.isdir(out) and os.listdir(out):
        sys.exit(f"{out} isn't empty: record into a new directory")
    os.makedirs(out, exist_ok=True)
    os.umask(0o022)
    info = {
        "kernel": os.uname().release,
        "mount_options": MOUNT_OPTIONS,
        "mkfs.fat": version("mkfs.fat", "--help", err=True),
        "mtools": version("mtools", "--version"),
        "started": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }
    # Every file but variants.json, whatever its name ends in, recorded by
    # its name without .img.
    bases = {}
    for n in sorted(os.listdir(images)):
        if n == "variants.json" or not os.path.isfile(os.path.join(images, n)):
            continue
        stem = n.removesuffix(".img")
        if stem == "info":
            sys.exit(f"{n} would be recorded as info.json, which run writes: rename it")
        if stem in bases:
            sys.exit(f"{n} and {bases[stem]} would be recorded by the same name")
        bases[stem] = n
    variants = []
    vpath = os.path.join(images, "variants.json")
    if variants_too and os.path.exists(vpath):
        with open(vpath) as f:
            variants = json.load(f)
        info["variants_sha256"] = sha256_file(vpath)
    for v in variants:
        if v["name"] in bases or v["name"] == "info":
            sys.exit(f"variant {v['name']} has the name of an image or of info.json")
    # Of the images as they were mounted, which compare checks it reads.
    info["images"] = {
        stem: {"file": n, "sha256": sha256_file(os.path.join(images, n))}
        for stem, n in bases.items()
    }
    mnt = tempfile.mkdtemp(prefix="fatkit-mnt.")
    work = tempfile.mkdtemp(prefix="fatkit-work.")
    try:
        check_mounting(work, mnt)
        for i, (stem, name) in enumerate(bases.items()):
            print(f"[{i + 1}/{len(bases)}] {name}", flush=True)
            mount_and_dump(
                os.path.join(images, name), os.path.join(out, stem + ".json"), mnt
            )
        for i, v in enumerate(variants):
            print(f"[{i + 1}/{len(variants)}] {v['name']}", flush=True)
            img = os.path.join(work, "variant.img")
            subprocess.run(
                ["cp", "--sparse=always", os.path.join(images, v["base"]), img],
                check=True,
            )
            apply(img, v)
            mount_and_dump(img, os.path.join(out, v["name"] + ".json"), mnt)
            os.remove(img)
    finally:
        os.rmdir(mnt)
        shutil.rmtree(work)
    # Written last, as compare takes a run without it for unfinished.
    info["variants"] = [v["name"] for v in variants]
    info["finished"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    with open(os.path.join(out, "info.json"), "w") as f:
        json.dump(info, f, indent=1)


def main():
    p = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    sub = p.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("build")
    b.add_argument("images")
    c = sub.add_parser("corrupt")
    c.add_argument("images")
    c.add_argument("--per-kind", type=int, default=25)
    c.add_argument("--seed", type=int, default=1)
    r = sub.add_parser("run")
    r.add_argument("images")
    r.add_argument("out")
    r.add_argument(
        "--no-variants",
        action="store_true",
        help="mount only the images, not their damaged variants",
    )
    d = sub.add_parser("dump")
    d.add_argument("dir")
    d.add_argument("file")
    a = p.parse_args()
    if a.cmd == "build":
        build(a.images)
    elif a.cmd == "corrupt":
        corrupt(a.images, a.per_kind, a.seed)
    elif a.cmd == "run":
        run_all(a.images, a.out, not a.no_variants)
    else:
        with open(a.file, "w") as f:
            json.dump(dump(a.dir), f)


if __name__ == "__main__":
    main()
