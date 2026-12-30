// SPDX-License-Identifier: GPL-3.0-or-later
// Test-only helper for creating NTFS hardlinks + 8.3 DOS short names and
// inspecting MFT/link/security metadata on a raw NTFS partition image.
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ntfs-3g/attrib.h>
#include <ntfs-3g/dir.h>
#include <ntfs-3g/inode.h>
#include <ntfs-3g/layout.h>
#include <ntfs-3g/reparse.h>
#include <ntfs-3g/security.h>
#include <ntfs-3g/unistr.h>
#include <ntfs-3g/volume.h>

static int cmd_link(const char *part_img, const char *src_path, const char *dest_dir,
                    const char *dest_name, const char *dos_name) {
    ntfs_volume *v = ntfs_mount(part_img, 0);
    if (!v) {
        perror("ntfs_mount");
        return 1;
    }
    ntfs_inode *src = ntfs_pathname_to_inode(v, NULL, src_path);
    ntfs_inode *dir = src ? ntfs_pathname_to_inode(v, NULL, dest_dir) : NULL;
    if (!src || !dir) {
        perror("ntfs_pathname_to_inode");
        if (src) ntfs_inode_close(src);
        if (dir) ntfs_inode_close(dir);
        ntfs_umount(v, FALSE);
        return 1;
    }
    u64 src_mft = src->mft_no, dir_mft = dir->mft_no;
    ntfschar *u = NULL;
    int ulen = ntfs_mbstoucs(dest_name, &u);
    int rc = (ulen > 0 && ulen <= 255) ? ntfs_link(src, dir, u, (u8)ulen) : -1;
    free(u);
    if (rc) perror("ntfs_link");
    if (ntfs_inode_close(dir)) rc = -1;
    if (ntfs_inode_close(src)) rc = -1;
    if (!rc && dos_name && *dos_name) {
        ntfs_inode *ni = ntfs_inode_open(v, src_mft);
        ntfs_inode *di = ni ? ntfs_inode_open(v, dir_mft) : NULL;
        if (!ni || !di) {
            perror("reopen for dos name");
            if (ni) ntfs_inode_close(ni);
            if (di) ntfs_inode_close(di);
            rc = -1;
        } else {
            // ntfs_set_ntfs_dos_name closes both ni and di.
            if (ntfs_set_ntfs_dos_name(ni, di, dos_name, strlen(dos_name), 0) < 0) {
                perror("ntfs_set_ntfs_dos_name");
                rc = -1;
            }
        }
    }
    if (ntfs_umount(v, FALSE)) {
        perror("ntfs_umount");
        rc = -1;
    }
    return rc ? 1 : 0;
}

static int cmd_setdos(const char *part_img, const char *dir_path, const char *name, const char *dos_name) {
    ntfs_volume *v = ntfs_mount(part_img, 0);
    if (!v) {
        perror("ntfs_mount");
        return 1;
    }
    char full[1024];
    snprintf(full, sizeof full, "%s/%s", dir_path, name);
    ntfs_inode *ni = ntfs_pathname_to_inode(v, NULL, full);
    ntfs_inode *di = ni ? ntfs_pathname_to_inode(v, NULL, dir_path) : NULL;
    int rc = 0;
    if (!ni || !di) {
        perror("ntfs_pathname_to_inode");
        if (ni) ntfs_inode_close(ni);
        if (di) ntfs_inode_close(di);
        rc = -1;
    } else if (ntfs_set_ntfs_dos_name(ni, di, dos_name, strlen(dos_name), 0) < 0) {
        perror("ntfs_set_ntfs_dos_name");
        rc = -1;
    }
    if (ntfs_umount(v, FALSE)) {
        perror("ntfs_umount");
        rc = -1;
    }
    return rc ? 1 : 0;
}

static int cmd_stat(const char *part_img, const char *path) {
    ntfs_volume *v = ntfs_mount(part_img, NTFS_MNT_RDONLY);
    if (!v) {
        perror("ntfs_mount");
        return 1;
    }
    ntfs_inode *ni = ntfs_pathname_to_inode(v, NULL, path);
    if (!ni) {
        perror("ntfs_pathname_to_inode");
        ntfs_umount(v, FALSE);
        return 1;
    }
    int dir_links = ntfs_dir_link_cnt(ni);
    int mrec_links = le16_to_cpu(ni->mrec->link_count);
    printf("{\"mft\":%llu,\"dir_links\":%d,\"mrec_links\":%d,\"names\":[",
           (unsigned long long)ni->mft_no, dir_links, mrec_links);
    ntfs_attr_search_ctx *ctx = ntfs_attr_get_search_ctx(ni, NULL);
    int first = 1;
    while (ctx && !ntfs_attr_lookup(AT_FILE_NAME, NULL, 0, CASE_SENSITIVE, 0, NULL, 0, ctx)) {
        const FILE_NAME_ATTR *fn =
            (const FILE_NAME_ATTR *)((const u8 *)ctx->attr + le16_to_cpu(ctx->attr->value_offset));
        ntfschar aligned_name[256];
        size_t nlen = fn->file_name_length;
        if (nlen > 255) nlen = 255;
        memcpy(aligned_name, (const u8 *)fn + offsetof(FILE_NAME_ATTR, file_name), nlen * sizeof(ntfschar));
        char *mbs = NULL;
        if (ntfs_ucstombs(aligned_name, (int)nlen, &mbs, 0) >= 0 && mbs) {
            printf("%s{\"parent\":%llu,\"ns\":%u,\"name\":\"%s\"}",
                   first ? "" : ",", (unsigned long long)MREF_LE(fn->parent_directory),
                   (unsigned)fn->file_name_type, mbs);
            first = 0;
            free(mbs);
        }
    }
    if (ctx) ntfs_attr_put_search_ctx(ctx);
    printf("],\"sd_hex\":\"");
    struct SECURITY_CONTEXT scx = {.vol = v};
    char sd[65536];
    int sd_len = ntfs_get_ntfs_acl(&scx, ni, sd, sizeof sd);
    if (sd_len > 0) {
        for (int i = 0; i < sd_len; ++i)
            printf("%02x", (unsigned char)sd[i]);
    }
    u32 reparse_tag = 0;
    ntfs_attr *ra = ntfs_attr_open(ni, AT_REPARSE_POINT, AT_UNNAMED, 0);
    if (ra) {
        le32 t = 0;
        if (ntfs_attr_pread(ra, 0, (s64)sizeof t, &t) == (s64)sizeof t)
            reparse_tag = le32_to_cpu(t);
        ntfs_attr_close(ra);
    }
    s64 wof_stream_size = -1;
    ntfschar *wname = NULL;
    int wlen = ntfs_mbstoucs("WofCompressedData", &wname);
    if (wlen > 0 && wname) {
        ntfs_attr *wa = ntfs_attr_open(ni, AT_DATA, wname, (u32)wlen);
        if (wa) {
            wof_stream_size = wa->data_size;
            ntfs_attr_close(wa);
        }
        free(wname);
    }
    printf("\",\"reparse_tag\":%u,\"wof_stream_size\":%lld}\n",
           (unsigned)reparse_tag, (long long)wof_stream_size);
    ntfs_inode_close(ni);
    ntfs_umount(v, FALSE);
    return 0;
}

static int cmd_setreparse(const char *part_img, const char *path, const char *kind) {
    ntfs_volume *v = ntfs_mount(part_img, 0);
    if (!v) {
        perror("ntfs_mount");
        return 1;
    }
    ntfs_inode *ni = ntfs_pathname_to_inode(v, NULL, path);
    if (!ni) {
        perror("ntfs_pathname_to_inode");
        ntfs_umount(v, FALSE);
        return 1;
    }
    unsigned char buf[64];
    memset(buf, 0, sizeof buf);
    size_t sz = 0;
    int add_wof_stream = 0;
    size_t wof_stream_bytes = 25;
    int raw_truncated_wof = 0;
    if (!strcmp(kind, "wof") || !strcmp(kind, "wof_large")) {
        // IO_REPARSE_TAG_WOF (0x80000017) + WOF_EXTERNAL_INFO + FILE_PROVIDER_EXTERNAL_INFO_V1
        le32 tag = IO_REPARSE_TAG_WOF;
        le16 dlen = cpu_to_le16(16);
        le32 ver = cpu_to_le32(1), prov = cpu_to_le32(2), fver = cpu_to_le32(1), alg = cpu_to_le32(0);
        memcpy(buf + 0, &tag, 4);
        memcpy(buf + 4, &dlen, 2);
        memcpy(buf + 8, &ver, 4);
        memcpy(buf + 12, &prov, 4);
        memcpy(buf + 16, &fver, 4);
        memcpy(buf + 20, &alg, 4);
        sz = 24;
        add_wof_stream = !(ni->mrec->flags & MFT_RECORD_IS_DIRECTORY);
        if (!strcmp(kind, "wof_large"))
            wof_stream_bytes = 8192;
    } else if (!strcmp(kind, "wof_truncated")) {
        // Malformed 4-byte AT_REPARSE_POINT carrying IO_REPARSE_TAG_WOF without full header
        raw_truncated_wof = 1;
    } else if (!strcmp(kind, "appexeclink")) {
        // IO_REPARSE_TAG_APPEXECLINK (0x8000001B): non-WOF Microsoft reparse tag
        // reported by libntfs-3g as NTFS_DT_REPARSE (not NTFS_DT_LNK).
        le32 tag = const_cpu_to_le32(0x8000001b);
        le16 dlen = cpu_to_le16(12);
        le32 ver = cpu_to_le32(3);
        memcpy(buf + 0, &tag, 4);
        memcpy(buf + 4, &dlen, 2);
        memcpy(buf + 8, &ver, 4);
        sz = 20;
    } else if (!strcmp(kind, "symlink")) {
        // IO_REPARSE_TAG_SYMLINK (0xa000000c) pointing to "\??\C:\Windows"
        le32 tag = IO_REPARSE_TAG_SYMLINK;
        static const unsigned char target_u16[] = {
            '\\',0,'?',0,'?',0,'\\',0,'C',0,':',0,'\\',0,'W',0,'i',0,'n',0,'d',0,'o',0,'w',0,'s',0
        };
        le16 dlen = cpu_to_le16((u16)(12 + sizeof target_u16));
        le16 slen = cpu_to_le16((u16)sizeof target_u16);
        memcpy(buf + 0, &tag, 4);
        memcpy(buf + 4, &dlen, 2);
        memcpy(buf + 10, &slen, 2);
        memcpy(buf + 20, target_u16, sizeof target_u16);
        sz = 20 + sizeof target_u16;
    } else if (!strcmp(kind, "mount")) {
        // IO_REPARSE_TAG_MOUNT_POINT (0xa0000003) junction pointing to "\??\C:\Windows"
        le32 tag = IO_REPARSE_TAG_MOUNT_POINT;
        static const unsigned char target_u16[] = {
            '\\',0,'?',0,'?',0,'\\',0,'C',0,':',0,'\\',0,'W',0,'i',0,'n',0,'d',0,'o',0,'w',0,'s',0
        };
        le16 dlen = cpu_to_le16((u16)(8 + sizeof target_u16 + 4));
        le16 slen = cpu_to_le16((u16)sizeof target_u16);
        le16 poff = cpu_to_le16((u16)(sizeof target_u16 + 2));
        memcpy(buf + 0, &tag, 4);
        memcpy(buf + 4, &dlen, 2);
        memcpy(buf + 10, &slen, 2);
        memcpy(buf + 12, &poff, 2);
        memcpy(buf + 16, target_u16, sizeof target_u16);
        sz = 16 + sizeof target_u16 + 4;
    } else {
        fprintf(stderr, "unknown reparse kind: %s\n", kind);
        ntfs_inode_close(ni);
        ntfs_umount(v, FALSE);
        return 2;
    }
    int rc = 0;
    if (raw_truncated_wof) {
        le32 tag = IO_REPARSE_TAG_WOF;
        if (ntfs_attr_add(ni, AT_REPARSE_POINT, AT_UNNAMED, 0, (const u8 *)&tag, (s64)sizeof tag) < 0) {
            perror("ntfs_attr_add(AT_REPARSE_POINT)");
            rc = -1;
        } else {
            ni->flags |= FILE_ATTR_REPARSE_POINT;
            NInoFileNameSetDirty(ni);
            ntfs_inode_mark_dirty(ni);
        }
    } else {
        rc = ntfs_set_ntfs_reparse_data(ni, (const char *)buf, sz, 0);
        if (rc < 0)
            perror("ntfs_set_ntfs_reparse_data");
    }
    if (!rc && add_wof_stream) {
        ntfschar *sname = NULL;
        int slen = ntfs_mbstoucs("WofCompressedData", &sname);
        if (slen > 0 && sname) {
            unsigned char *payload = malloc(wof_stream_bytes);
            if (!payload) {
                rc = -1;
            } else {
                for (size_t i = 0; i < wof_stream_bytes; ++i)
                    payload[i] = (unsigned char)((i * 37 + 11) & 0xff);
                if (ntfs_attr_add(ni, AT_DATA, sname, (u8)slen, payload, (s64)wof_stream_bytes) < 0) {
                    perror("ntfs_attr_add(WofCompressedData)");
                    rc = -1;
                }
                free(payload);
            }
            free(sname);
        } else {
            perror("ntfs_mbstoucs(WofCompressedData)");
            free(sname);
            rc = -1;
        }
    }
    if (ntfs_inode_close(ni))
        rc = -1;
    if (ntfs_umount(v, FALSE)) {
        perror("ntfs_umount");
        rc = -1;
    }
    return rc ? 1 : 0;
}

int main(int argc, char **argv) {
    if (argc >= 6 && !strcmp(argv[1], "link"))
        return cmd_link(argv[2], argv[3], argv[4], argv[5], argc >= 7 ? argv[6] : NULL);
    if (argc == 6 && !strcmp(argv[1], "setdos"))
        return cmd_setdos(argv[2], argv[3], argv[4], argv[5]);
    if (argc == 4 && !strcmp(argv[1], "stat"))
        return cmd_stat(argv[2], argv[3]);
    if (argc == 5 && !strcmp(argv[1], "setreparse"))
        return cmd_setreparse(argv[2], argv[3], argv[4]);
    fprintf(stderr, "usage: ntfs_hardlink_helper link|setdos|stat|setreparse ...\n");
    return 2;
}
