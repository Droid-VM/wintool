/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Format detection, parent chains and the generic read and write paths. */
#include "wvd_int.h"

static const wvd_format *const formats[] = {
    &wvd_format_vhdx,
};

int wvd_src_read(wvd_source *src, uint64_t offset, void *buf, size_t len)
{
    if (!in_range(offset, len, src->size))
        return WVD_ECORRUPT;
    return len ? src->read(src, offset, buf, len) : WVD_OK;
}

int wvd_src_write(wvd_source *src, uint64_t offset, const void *buf, size_t len)
{
    if (!in_range(offset, len, src->size))
        return WVD_ECORRUPT;
    return len ? src->write(src, offset, buf, len) : WVD_OK;
}

int wvd_src_grow(wvd_source *src, uint64_t size)
{
    if (size <= src->size)
        return WVD_OK;
    return src->resize && size <= INT64_MAX ? src->resize(src, size) : WVD_ENOSPC;
}

bool wvd_ascii_equal(const char *a, const char *b)
{
    while (*a && *a == *b)
        a++, b++;
    return *a == *b;
}

int wvd_set_parent_path(wvd_image *img, const uint8_t *units, uint32_t n, bool big_endian, bool relative)
{
    uint32_t from = 0, at = 0;
    char *p;

#define UNIT(i) (big_endian ? rd_be16(units + (i) * 2) : rd_le16(units + (i) * 2))
    while (n && !UNIT(n - 1))
        n--;
    for (uint32_t i = 0; i < n; i++)
        if (UNIT(i) == '\\' || UNIT(i) == '/') {
            if (!relative || (i - from == 1 && UNIT(from) == '.'))      /* also: "." */
                from = i + 1;
            else if (relative && i == from)
                return WVD_ENOPARENT;   /* not relative after all */
            else
                break;
        }
    if (from >= n || n - from > 1024)
        return WVD_ENOPARENT;
    p = wvd_alloc((size_t)(n - from) * 3 + 1);
    if (!p)
        return WVD_ENOMEM;
    for (uint32_t i = from; i < n; i++) {
        uint32_t c = UNIT(i);

        if (c >= 0xD800 && c < 0xDC00 && i + 1 < n && UNIT(i + 1) >= 0xDC00 && UNIT(i + 1) < 0xE000) {
            c = 0x10000 + ((c & 0x3FF) << 10) + (UNIT(i + 1) & 0x3FF);
            i++;
            p[at++] = (char)(0xF0 | c >> 18);
            p[at++] = (char)(0x80 | (c >> 12 & 63));
            p[at++] = (char)(0x80 | (c >> 6 & 63));
            p[at++] = (char)(0x80 | (c & 63));
        } else if (c >= 0x800) {
            p[at++] = (char)(0xE0 | c >> 12);
            p[at++] = (char)(0x80 | (c >> 6 & 63));
            p[at++] = (char)(0x80 | (c & 63));
        } else if (c >= 0x80) {
            p[at++] = (char)(0xC0 | c >> 6);
            p[at++] = (char)(0x80 | (c & 63));
        } else {
            p[at++] = c == '\\' ? '/' : (char)c;
        }
    }
#undef UNIT
    wvd_free(img->parent_path);
    img->parent_path = p;
    return WVD_OK;
}

uint32_t wvd_crc32c(uint32_t crc, const void *data, size_t len)
{
    static const uint32_t t[16] = {
        0x00000000, 0x105EC76F, 0x20BD8EDE, 0x30E349B1, 0x417B1DBC, 0x5125DAD3, 0x61C69362, 0x7198540D,
        0x82F63B78, 0x92A8FC17, 0xA24BB5A6, 0xB21572C9, 0xC38D26C4, 0xD3D3E1AB, 0xE330A81A, 0xF36E6F75,
    };
    const uint8_t *p = data;

    crc = ~crc;
    while (len--) {
        crc ^= *p++;
        crc = (crc >> 4) ^ t[crc & 15];
        crc = (crc >> 4) ^ t[crc & 15];
    }
    return ~crc;
}

int wvd_cache_init(wvd_cache *c, wvd_image *img, uint32_t unit,
                   int (*read)(wvd_image *img, uint64_t offset, void *buf, size_t len))
{
    c->img = img;
    c->unit = unit;
    c->read = read;
    c->data = wvd_alloc((size_t)unit * WVD_CACHE_SLOTS);
    return c->data ? WVD_OK : WVD_ENOMEM;
}

void wvd_cache_free(wvd_cache *c)
{
    wvd_free(c->data);
    c->data = NULL;
}

int wvd_cache_get(wvd_cache *c, uint64_t offset, uint32_t len, const uint8_t **out)
{
    uint32_t in = (uint32_t)(offset & (c->unit - 1));
    uint32_t pick = 0;
    int r;

    if (len > c->unit - in)
        return WVD_EINVAL;
    offset -= in;
    if (++c->clock == 0) {              /* wrapped: forget the ages, keep nothing */
        memset(c->slot, 0, sizeof(c->slot));
        c->clock = 1;
    }
    for (uint32_t i = 0; i < WVD_CACHE_SLOTS; i++) {
        if (c->slot[i].used && c->slot[i].offset == offset) {
            c->slot[i].used = c->clock;
            *out = c->data + (size_t)i * c->unit + in;
            return WVD_OK;
        }
        if (c->slot[i].used < c->slot[pick].used)
            pick = i;
    }
    c->slot[pick].used = 0;
    r = c->read(c->img, offset, c->data + (size_t)pick * c->unit, c->unit);
    if (r)
        return r;
    c->slot[pick].offset = offset;
    c->slot[pick].used = c->clock;
    *out = c->data + (size_t)pick * c->unit + in;
    return WVD_OK;
}

void wvd_cache_update(wvd_cache *c, uint64_t offset, const void *data, size_t len)
{
    for (uint32_t i = 0; i < WVD_CACHE_SLOTS; i++) {
        uint64_t at = c->slot[i].offset, from = at > offset ? at : offset, to = WVD_MIN(at + c->unit, offset + len);

        if (c->slot[i].used && from < to)
            memcpy(c->data + (size_t)i * c->unit + (from - at), (const uint8_t *)data + (from - offset), (size_t)(to - from));
    }
}

/*
 * The content of a fixed VHD or a raw disk belongs to whoever uses the disk, who could plant the header
 * of another format there and make us follow its parent path. So every format is asked, and two matches
 * are an error rather than a choice. Raw matches everything and must be named.
 */
static int detect(wvd_source *src, const wvd_format **out)
{
    const wvd_format *found = NULL;

    for (size_t i = 0; i < WVD_ARRAY_SIZE(formats); i++) {
        if (!formats[i]->probe || !formats[i]->probe(src))
            continue;
        if (found)
            return WVD_EAMBIG;
        found = formats[i];
    }
    *out = found;
    return found ? WVD_OK : WVD_ENOFMT;
}

static int find_format(const char *name, const wvd_format **out)
{
    for (size_t i = 0; i < WVD_ARRAY_SIZE(formats); i++) {
        if (wvd_ascii_equal(formats[i]->name, name)) {
            *out = formats[i];
            return WVD_OK;
        }
    }
    return WVD_ENOFMT;
}

static int open_one(wvd_source *src, const char *format, bool writable, wvd_image **out)
{
    wvd_image *img;
    int r;

    img = wvd_alloc(sizeof(*img));
    if (!img)
        return WVD_ENOMEM;
    img->src = src;
    img->writable = writable;
    img->sector_size = 512;
    img->physical_sector_size = 512;
    r = writable && (!src->write || !src->flush) ? WVD_EROFS : WVD_OK;
    if (!r)
        r = format && *format ? find_format(format, &img->fmt) : detect(src, &img->fmt);
    if (!r)
        r = img->fmt->open(img);
    if (!r && (!img->size || img->size > INT64_MAX || img->size % img->sector_size))
        r = WVD_ECORRUPT;
    if (r) {
        wvd_close(img);
        return r;
    }
    *out = img;
    return WVD_OK;
}

/* Open the parent of img, which becomes img->parent. */
static int open_parent(wvd_image *img, const wvd_options *opts)
{
    wvd_source *src = NULL;
    int r;

    if (!opts || !opts->open_parent || opts->open_parent(opts->ctx, img->src, img->parent_path, &src) || !src)
        return WVD_ENOPARENT;
    r = open_one(src, img->parent_format, false, &img->parent);
    if (r) {
        if (src->close)
            src->close(src);
        return r;
    }
    img->parent->owns_source = true;
    for (int i = 0; i < 16; i++)        /* changed since the child was made, or another file by the same name */
        if (img->parent_id[i])
            return memcmp(img->parent_id, img->parent->id, 16) ? WVD_ENOPARENT : WVD_OK;
    return WVD_OK;
}

int wvd_open(wvd_source *src, const wvd_options *opts, wvd_image **out)
{
    uint32_t left = opts && opts->max_depth ? opts->max_depth : WVD_MAX_DEPTH;
    wvd_image *top, *img;
    int r;

    if (!src || !src->read || !out)
        return WVD_EINVAL;
    *out = NULL;
    r = open_one(src, opts ? opts->format : NULL, opts && opts->writable, &top);
    if (r)
        return r;
    /* A cycle of parents ends at the depth limit too. */
    for (img = top; img->parent_path; img = img->parent) {
        r = left-- ? open_parent(img, opts) : WVD_EUNSUPP;
        if (r) {
            wvd_close(top);
            return r;
        }
    }
    *out = top;
    return WVD_OK;
}

void wvd_close(wvd_image *img)
{
    while (img) {
        wvd_image *parent = img->parent;

        if (img->fmt)
            img->fmt->close(img);
        wvd_free(img->parent_path);
        if (img->owns_source && img->src->close)
            img->src->close(img->src);
        wvd_free(img);
        img = parent;
    }
}

void wvd_get_info(const wvd_image *img, wvd_info *info)
{
    memset(info, 0, sizeof(*info));
    info->format = img->fmt->name;
    info->size = img->size;
    info->sector_size = img->sector_size;
    info->physical_sector_size = img->physical_sector_size;
    info->block_size = img->block_size;
    info->dirty = img->dirty;
    info->writable = img->writable;
    for (const wvd_image *p = img->parent; p; p = p->parent)
        info->depth++;
}

int wvd_map(wvd_image *img, uint64_t offset, uint64_t length, wvd_extent *ext)
{
    if (!img || !ext || !length || !in_range(offset, length, img->size))
        return WVD_EINVAL;
    memset(ext, 0, sizeof(*ext));
    for (; img; img = img->parent) {
        wvd_map_result m;
        int r;

        if (offset >= img->size)        /* a parent smaller than its child */
            break;
        length = WVD_MIN(length, img->size - offset);
        memset(&m, 0, sizeof(m));
        m.length = length;
        r = img->fmt->map(img, offset, &m);
        if (r)
            return r;
        if (!m.length || m.length > length)
            return WVD_ECORRUPT;
        length = m.length;
        if (m.type == WVD_MAP_NONE)
            continue;
        if (m.type == WVD_MAP_DATA) {
            /*
             * A file may end inside its last block, and the rest reads as zeros. The formats check that
             * the block itself starts inside the file.
             */
            if (m.offset >= img->src->size)
                break;
            length = WVD_MIN(length, img->src->size - m.offset);
            ext->type = WVD_EXT_DATA;
            ext->source = img->src;
            ext->offset = m.offset;
        } else if (m.type == WVD_MAP_INDIRECT) {
            ext->type = WVD_EXT_INDIRECT;
            ext->image = img;
            ext->offset = offset;
        }
        ext->length = length;
        return WVD_OK;
    }
    ext->type = WVD_EXT_ZERO;
    ext->length = length;
    return WVD_OK;
}

int wvd_read(wvd_image *img, uint64_t offset, void *buf, size_t length)
{
    uint8_t *p = buf;

    if (!img || (!buf && length) || !in_range(offset, length, img->size))
        return WVD_EINVAL;
    while (length) {
        wvd_extent e;
        size_t n;
        int r = wvd_map(img, offset, length, &e);

        if (r)
            return r;
        n = (size_t)e.length;
        if (e.type == WVD_EXT_ZERO)
            memset(p, 0, n);
        else if (e.type == WVD_EXT_DATA)
            r = e.source->read(e.source, e.offset, p, n);
        else
            r = e.image->fmt->read(e.image, e.offset, p, n);
        if (r)
            return r;
        p += n;
        offset += n;
        length -= n;
    }
    return WVD_OK;
}

int wvd_map_write(wvd_image *img, uint64_t offset, uint64_t length, wvd_extent *ext)
{
    wvd_map_result m = { .length = length };
    int r;

    if (!img || !ext || !length || !in_range(offset, length, img->size))
        return WVD_EINVAL;
    memset(ext, 0, sizeof(*ext));
    if (!img->writable)
        return WVD_EROFS;
    r = img->fmt->in_place(img, offset, &m);
    if (r)
        return r;
    ext->length = m.length;
    if (m.type != WVD_MAP_DATA || m.offset >= img->src->size || m.length > img->src->size - m.offset) {
        ext->type = WVD_EXT_INDIRECT;
        ext->image = img;
        return WVD_OK;
    }
    ext->type = WVD_EXT_DATA;
    ext->source = img->src;
    ext->offset = m.offset;
    return WVD_OK;
}

int wvd_write(wvd_image *img, uint64_t offset, const void *buf, size_t length)
{
    const uint8_t *p = buf;

    if (!img || (!buf && length) || !in_range(offset, length, img->size) || offset % img->sector_size ||
        length % img->sector_size)
        return WVD_EINVAL;
    if (!img->writable)
        return WVD_EROFS;
    while (length) {
        size_t n = length;
        int r = img->fmt->write(img, offset, p, &n);

        if (r)
            return r;
        p += n;
        offset += n;
        length -= n;
    }
    return WVD_OK;
}

int wvd_flush(wvd_image *img)
{
    int r = WVD_OK;

    if (!img)
        return WVD_EINVAL;
    if (!img->writable)
        return WVD_OK;
    if (img->fmt->flush)
        r = img->fmt->flush(img);
    return r ? r : img->src->flush(img->src);
}

int wvd_discard(wvd_image *img, uint64_t offset, uint64_t length)
{
    wvd_source *src = NULL;
    uint64_t at = 0, len = 0;           /* in one piece in src so far */
    int r = WVD_OK;

    if (!img || !in_range(offset, length, img->size))
        return WVD_EINVAL;
    if (!img->writable)
        return WVD_EROFS;
    while (!r && length) {
        wvd_extent e;

        r = wvd_map_write(img, offset, length, &e);
        if (r)
            break;
        if (e.type == WVD_EXT_DATA && e.source->discard) {
            if (len && (src != e.source || at + len != e.offset)) {
                r = src->discard(src, at, len);
                len = 0;
            }
            if (!len) {
                src = e.source;
                at = e.offset;
            }
            len += e.length;
        }
        offset += e.length;
        length -= e.length;
    }
    if (!r && len)
        r = src->discard(src, at, len);
    return r;
}
