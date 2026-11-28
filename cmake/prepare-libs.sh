#!/bin/bash
# Keep Autotools output in the build directory; copy the patched working files.
set -euo pipefail
libs=$1
out=$2
mkdir -p "$out"
cd "$out"
# Autotools version probes must not discover the enclosing wintool repository.
export GIT_CEILING_DIRECTORIES="$out"
for name in ntfs-3g wimlib hivex; do
    rm -rf "./$name"
    mkdir "$name"
    (cd "$libs/$name" && git ls-files -z | xargs -0 -r cp -P --parents -t "$out/$name" --)
done

(cd ntfs-3g && autoreconf -fi && ./configure --disable-ntfs-3g --disable-shared --enable-static --without-uuid &&
    "$MAKE" -C libntfs-3g -j2)
(cd wimlib && autoreconf -fi &&
    LIBNTFS_3G_CFLAGS="-I$out/ntfs-3g/include" LIBNTFS_3G_LIBS="$out/ntfs-3g/libntfs-3g/.libs/libntfs-3g.a" \
    ./configure --without-fuse --enable-static --disable-shared && "$MAKE" -j2 libwim.la)
# Git does not preserve release mtimes. Keep the shipped Autotools outputs
# coeval with their inputs so make does not invoke a different Automake.
(cd hivex && find . -type f -exec touch -r configure {} + &&
    ./configure --disable-shared --enable-static --disable-nls --disable-perl --disable-python --disable-ruby --disable-ocaml &&
    "$MAKE" -C gnulib/lib -j2 && "$MAKE" -C lib -j2 libhivex.la)
touch ready
