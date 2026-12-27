# From winvdisks

`wvd.h`, `wvd_int.h`, `wvd.c`, `fmt_vhdx.c`, `strerror.c`: how the Windows driver `winvdisks.sys` reads and writes
VHDX files, with logs and parents. GPL-2.0-or-later; `fmt_vhdx.c` has parts from QEMU (LGPL-2.0-or-later), as it says.

Taken on 2026-12-27 from `core/` of the driver's working tree, which had no commit yet. SHA-256 of the originals:

    855a9d65ed806ce4a41d1540c92443b53b3d1406149c8d7a367d66ff0e2ed5c1  wvd.h
    05483cc098fddd968e80b90d299e47910a3a5dd94e9c5b3d7b4276b238e3a0d3  wvd_int.h
    e36164eb6f35c4b32e7c71982114e95c06e58785384c78d4b2cf99fc71eaea3a  wvd.c
    30ab8b86d496c448711bc332373b0e31ca5a2974f15b54d8816d21793a3f5d00  fmt_vhdx.c
    e58833c4c47a64bddac00ff6fd62479ee38ba9b551168960183a53a0a0c17f0b  strerror.c

Changed here: `wvd.c` knows only VHDX; `keep_id` and `wvd_vhdx_become()` let a parent take over from its child;
`fmt_vhdx.c` collects changes of the BAT and the sector bitmaps until a flush.
The platform functions are in `../vhdx_chain.cpp`.

Not compared yet with differencing disks that Windows itself made: there were no samples.
