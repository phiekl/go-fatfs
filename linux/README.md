<!--
SPDX-FileCopyrightText: 2026 Philip Eklöf

SPDX-License-Identifier: MIT
-->

# Comparing with Linux

`fatkit.py` records what Linux's vfat driver returns for FAT images and
damaged variants. `compare` reads the same inputs with go-fatfs and reports
differences.

## Recording what Linux shows

Use a dedicated Linux VM with root access, loop devices and vfat support.
The recorder clears the kernel log before each mount. Install Python 3,
coreutils, util-linux, dosfstools and mtools. From the `linux` directory,
run these commands as root with a fresh `images` directory and a new or
empty `results` directory.

```
python3 -I fatkit.py build images
python3 -I fatkit.py corrupt images
python3 -I fatkit.py run images results
```

`build` creates FAT12, FAT16 and FAT32 fixtures with different sector and
cluster sizes. `corrupt` writes reproducible variants to
`images/variants.json`, up to 25 per kind per image by default. Place your
own images in `images` before `run`. `corrupt` makes variants only of images
with a `.img` extension that are there before it runs. Avoid the names `info`
and `info.img`, which collide with the recording manifest.

`run` checks that it can mount a valid image, then mounts each input with
`ro,loop,utf8,shortname=mixed,codepage=437,tz=UTC`. It applies each variant
to a temporary copy. Use `--no-variants` to record only original images.

Each result records `statx` metadata, entry order, file hashes and errors.
Hashes cover up to the first 64 MiB of each file. Walks are capped at 50,000
entries, 32 levels and 10 minutes. A completed recording has a
`results/info.json` manifest with the kernel version, inputs and their hashes.

## Comparing

From the repository root, build and run the comparator. It needs no root
access or mounts.

```
make compare
build/compare linux/images linux/results > differences.txt
```

The comparator checks the recording's input hashes and prints up to eight
differences per input, followed by totals. To compare selected inputs, add
their manifest names after the directory arguments. Mount timeouts, missing
code pages or character sets, and mount failures without a vfat diagnostic
count as setup failures.

## Known differences

In December 2026, go-fatfs agreed with Linux 6.18.31 and 7.3.5 on the
unmodified fixtures and 13 images from other FAT readers. It also agreed
with Linux 6.18.31 on 74 more images, including EFI system partitions,
memory cards and forensic test images.

- go-fatfs rejects cluster loops and recursive directory entries. Linux can
  reread clusters in file loops and list recursive entries repeatedly.
- Linux stops listing at an empty name or a name containing a slash with
  `EIO`. go-fatfs skips the entry. The comparator checks the entry on disk
  and the prefix Linux returned before counting the difference.
- A loop device rounds the image size down to a multiple of 512 bytes.
  Linux can fill reads across that boundary with zeros. This can make a
  truncated root directory sector of 4096 bytes readable. A file read past
  the end of the image returns `io.ErrUnexpectedEOF` in go-fatfs.
- Linux may try to read an invalid final cluster, such as cluster 1.
  go-fatfs rejects the chain.
- With logical sectors larger than 512 bytes, Linux requires a complete
  first sector. go-fatfs can open an image with only its first 512 bytes.
- As Linux reads a page at a time, read errors can occur at different
  offsets. The comparator counts those cases.
- With a FAT16 image whose second FAT was made to look like a root
  directory, Linux returned `EIO` on some stat calls and go-fatfs read
  further. Which calls failed depended on Linux's read order.

Before Linux 7.2, vfat could read past a directory's end marker or mount a
volume whose data area starts beyond the declared volume. go-fatfs follows
Linux 7.2 behavior in both cases.

## Checks

Use `ruff check`, `ruff format --check` and `ty check` for `fatkit.py`.
`make test` and `make vet` at the top of the repository also cover the
comparator.
