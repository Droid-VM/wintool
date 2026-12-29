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
    printf("\"}\n");
    ntfs_inode_close(ni);
    ntfs_umount(v, FALSE);
    return 0;
}

int main(int argc, char **argv) {
    if (argc >= 6 && !strcmp(argv[1], "link"))
        return cmd_link(argv[2], argv[3], argv[4], argv[5], argc >= 7 ? argv[6] : NULL);
    if (argc == 6 && !strcmp(argv[1], "setdos"))
        return cmd_setdos(argv[2], argv[3], argv[4], argv[5]);
    if (argc == 4 && !strcmp(argv[1], "stat"))
        return cmd_stat(argv[2], argv[3]);
    fprintf(stderr, "usage: ntfs_hardlink_helper link|setdos|stat ...\n");
    return 2;
}
