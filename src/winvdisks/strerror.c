/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "wvd.h"

const char *wvd_strerror(int err)
{
    switch (err) {
    case WVD_OK: return "ok";
    case WVD_EIO: return "I/O error";
    case WVD_EINVAL: return "invalid argument";
    case WVD_ENOMEM: return "out of memory";
    case WVD_ECORRUPT: return "corrupt image";
    case WVD_EUNSUPP: return "unsupported image feature";
    case WVD_ENOFMT: return "unknown image format";
    case WVD_EAMBIG: return "image matches more than one format";
    case WVD_ENOPARENT: return "parent image cannot be opened";
    case WVD_EROFS: return "not writable";
    case WVD_ENOSPC: return "the image file cannot grow";
    case WVD_ENOENT: return "no such file";
    case WVD_EEXIST: return "the file exists";
    case WVD_EBUSY: return "in use";
    default: return "unknown error";
    }
}
