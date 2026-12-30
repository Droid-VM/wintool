#pragma once
#include <stdint.h>
#include <stddef.h>
#ifdef __cplusplus
extern "C" {
#endif
enum { WT_ESP = 0, WT_NTFS = 1 };
uint64_t wt_size(int part);
uint64_t wt_start(int part);
/* Logical sector size of the target disk: 512 or 4096. */
uint32_t wt_sector_size(void);
int wt_read(int part, uint64_t offset, void *buf, size_t n);
int wt_write(int part, uint64_t offset, const void *buf, size_t n);
int wt_sync(void);
void wt_ntfs_cache_begin(void);
int wt_ntfs_cache_flush(void);
void wt_ntfs_cache_end(void);
void wt_ntfs_bcache_invalidate(void);
/* `label` is the UTF-8 volume label; NULL or "" for none. */
int wt_format_ntfs(const char *label);
/* Why libntfs-3g would refuse to write to the NTFS volume, from a read-only look at it.
 * Bitmask: hibernated and journal-open can coexist and require separate opt-ins.
 * WT_NTFS_CACHED_LFS2 is a clean $LogFile with a v2.0 restart page (fast startup),
 * which has no un-replayed journal records of its own.
 * WT_NTFS_UNKNOWN means the read-only probe failed (fail closed). */
enum {
    WT_NTFS_CLOSED       = 0,
    WT_NTFS_JOURNAL_OPEN = 1 << 0,
    WT_NTFS_HIBERNATED   = 1 << 1,
    WT_NTFS_UNKNOWN      = 1 << 2,
    WT_NTFS_CACHED_LFS2  = 1 << 3,
};
int wt_ntfs_in_use(void);
int wt_ntfs_refused_write_state(void);
const char *wt_ntfs_refused_write_reason(int state);
struct wt_ntfs_volume {
    int state;            /* WT_NTFS_... */
    int needs_check;      /* chkdsk is due */
    uint32_t sector_size, cluster_size;
    uint64_t bytes, free_bytes; /* of the file system, which can be smaller than its partition */
    char label[256];      /* UTF-8 */
};
int wt_ntfs_describe(struct wt_ntfs_volume *out);
int wt_ntfs_set_label(const char *label); /* "" for none */
int wt_ntfs_mark_root(void);              /* hidden and system, as on every NTFS volume */
int wt_ntfs_clear_dirty_opts(int *previous_state, int *hiberfil_removed, int *journal_reset,
                             int discard_hibernation, int discard_journal);
int wt_ntfs_clear_dirty(int *previous_state, int *hiberfil_removed, int *journal_reset, int discard_journal);
int wt_ntfs_resize_info(int64_t *used_bytes, int64_t *min_bytes,
                        int *is_dirty, int *is_hibernated,
                        char *err, size_t err_cap);
int wt_ntfs_resize(uint64_t new_bytes, char *err, size_t err_cap);
/* When set, wt_ntfs_resize() tells what it does, and how much of that is done, of 10000. */
extern void (*wt_ntfs_resize_progress)(const char *phase, unsigned done);
int wt_format_esp(void);
int wt_format_fat(void);
int wt_fat_open(void);
int wt_fat_dir(const char *name);
int wt_fat_put(const char *name, const void *data, size_t size);
int wt_fat_close(void);
int wt_fat_sync(const char *name, const void *data, size_t size);
int wt_fat_refresh_transport(const char *file,const void *previous,size_t old_size,
                             const void *image,size_t size);
int wt_project_file(const char *store_dir, const char *name, const char *dest_dir, const char *dest_name,
                    const void *data, size_t size, const void *security, size_t security_size,
                    const char **step);
int wt_store_metadata(const char *dir, const char *name, const void *data, size_t size,
                      int component_delta, const void *security, size_t security_size);
int wt_link_metadata(const char *source_dir, const char *source_name, const char *dest_dir,
                     const char *dest_name);
int wt_catalog_times(const char *path, uint64_t *created, uint64_t *modified);
int wt_replace_catalog_db(int map, const void *before, size_t old_size, const void *after,
                          size_t new_size);
int wt_replace_catroot2_file(const char *rel, const void *before, size_t old_size, const void *after,
                             size_t new_size);
int wt_remove_catroot2_log(const char *name);
int wt_replace_sysprep(const char *stage,const void *before, size_t old_size, const void *after, size_t new_size);
int wt_replace_unattend(const void *before, size_t old_size, const void *after, size_t new_size);
int wt_replace_appx_state(const char *path, const void *before, size_t old_size, const void *after,
                          size_t new_size);
int wt_replace_working_copy(const char *path, const void *before, size_t old_size, const void *after,
                            size_t new_size);
int wt_replace_hardlinked_file(const char *dir, const char *name, const void *before, size_t old_size,
                               const void *after, size_t new_size, const void *security, size_t security_size);
int wt_replace_migration_list(const void *before, size_t old_size, const void *after, size_t new_size);
int wt_remove_driver_repository(const char *repository);
int wt_remove_oem_inf(const char *name);
int wt_remove_oem_catalog(const char *name);
int wt_remove_driver_binary(const char *name);
int wt_remove_default_associations(void);
int wt_visit_user_profiles(int (*visit)(const char *, void *), void *ctx);
int wt_hibernation_file(uint64_t *size, int remove);
int wt_remove_store_entry(int kind, const char *name);
int wt_remove_appx_dir(const char *name);
int wt_remove_appx_custom_data(const char *package);
int wt_replace_start_menu(const char *relative, const void *before, size_t old_size, const void *after,
                          size_t new_size);
typedef int (*wt_read_cb)(void *ctx, uint64_t off, void *dst, size_t n);
typedef int (*wt_write_cb)(void *ctx, const void *src, size_t n);
int wt_hive_path(const char *name, char *path, size_t size);
int wt_replace_hive(const char *name, const void *before, size_t old_size, const void *after,
                    size_t new_size);
int wt_replace_hive_cb(const char *name, wt_read_cb before_cb, void *before_ctx, size_t old_size,
                       wt_read_cb after_cb, void *after_ctx, size_t new_size);
int wt_replace_hive_checked_cb(const char *name, size_t old_size, wt_write_cb verify_cb, void *verify_ctx,
                               int (*verify_done)(void *), wt_read_cb after_cb, void *after_ctx,
                               size_t new_size);
int wt_replace_catalog_db_checked_cb(int map, size_t old_size, wt_write_cb verify_cb, void *verify_ctx,
                                     int (*verify_done)(void *), wt_read_cb after_cb, void *after_ctx,
                                     size_t new_size);
int wt_verify_ntfs_file_cb(const char *path, wt_read_cb expected_cb, void *expected_ctx, size_t expected_size);
/* One file of the native WMI repository (INDEX.BTR, OBJECTS.DATA, MAPPING1-3.MAP). */
int wt_replace_wmi(const char *leaf, const void *before, size_t old_size, const void *after,
                   size_t new_size);
int wt_replace_wmi_checked_cb(const char *leaf, size_t old_size, wt_write_cb verify_cb, void *verify_ctx,
                              int (*verify_done)(void *), wt_read_cb after_cb, void *after_ctx,
                              size_t new_size);
int wt_make_csi_dir(const char *path, const void *security, size_t size,int uncompressed, uint32_t attributes);
int wt_check_csi_dir(const char *path,int uncompressed, uint32_t attributes);
// The descriptor of a new file or directory in a parent with this one; its size, or -1.
int wt_inherited_security(const void *parent, size_t size, int directory, void *out, size_t limit);
int wt_pending_servicing_xml(void);
int wt_regular_file_state(const char *parent, const char *leaf);
int wt_csi_file_attributes(const char *path, uint32_t *flags, int set);
int wt_file_descriptor(const char *path, void *buf, size_t limit);
// The descriptor of a WinSxS file that nothing links to yet.
int wt_set_store_file_security(const char *path, const void *security, size_t size);
int wt_check_recovery_stream(const char *path, size_t size);
int wt_same_ntfs_inode(const char *a, const char *b);
int wt_single_named_file(const char *path);
int wt_read_files(const char *const *paths, size_t count, size_t limit,
                  int (*visit)(size_t i, const void *data, size_t size, int err, void *ctx), void *ctx);
int wt_read_dir_files_by_suffix(const char *dir, const char *suffix, size_t limit,
                                int (*visit)(const char *name, const void *data, size_t size, void *ctx),
                                void *ctx);
int wt_link_identical_files(const char *const *paths, size_t count, uint64_t *relinked, uint64_t *freed_bytes,
                            size_t *failed_at);
int wt_unlink_projection(const char *store, const char *dir, const char *name, int copy);
// Replace a single-link store file whose stream is exactly `packed` (CBS's
// compressed form of a staged component's file) with its expanded bytes and,
// when given, the descriptor its manifest declares.
int wt_expand_store_file(const char *store_dir, const char *file, const void *packed, size_t packed_size,
                         const void *data, size_t size, const void *security, size_t security_size);
int wt_check_mutable_template(const char *source, const char *working);
// Enumerate actual NTFS boot resources, rejecting links and names FAT cannot represent.
int wt_visit_boot_dir(const char *path, int (*visit)(const char *, int, void *), void *ctx);
int wt_visit_entries(const char *path, int dirs, int (*visit)(const char *, void *), void *ctx);
int wt_visit_entries_wof(const char *path, int dirs, int include_wof, int (*visit)(const char *, void *), void *ctx);
// Every regular file under an NTFS directory (read-only): its path below the
// directory ("/a/b"), MFT record number, long-name link count and unnamed
// $DATA size. Reparse points and other entry types fail the walk.
int wt_walk_files(const char *path,
                  int (*visit)(const char *rel, uint64_t id, unsigned links, uint64_t size, void *ctx),
                  void *ctx);
int wt_get_ntfs_file(const char *name, void **data, size_t *size, size_t limit);
int wt_ntfs_file_equals(const char *name, const void *expected, size_t expected_size, size_t limit, int *equal);
int wt_ntfs_files_equal(const char *path_a, const char *path_b, size_t limit, int *equal);
int wt_read_repository_page(const char *name, uint32_t physical, uint32_t minimum_pages, void *data);
#ifdef __cplusplus
}
#endif
#ifdef __cplusplus
extern "C" {
#endif
int wt_readonly(void);
int wt_fat_get(const char *name, void **data, size_t *size, size_t limit);
/* attributes: as Windows has them (FILE_ATTRIBUTE_*); of ext a link is a reparse point */
typedef int (*wt_fs_entry_cb)(const char *name, int is_dir, uint64_t size, uint64_t mtime, uint32_t attributes, void *ctx);
int wt_fat_fs_ls(const char *path, wt_fs_entry_cb cb, void *ctx);
int wt_fat_fs_get(const char *path, int out_fd, uint64_t *bytes_out);
int wt_fat_fs_pread(const char *path, uint64_t offset, uint64_t length, int out_fd, uint64_t *bytes_out);
int wt_fat_fs_put(const char *path, int in_fd, int overwrite, int *overwritten_out, uint64_t *bytes_out);
int wt_fat_fs_mkdir(const char *path, int parents, int *created_out);
int wt_fat_fs_rm(const char *path, int recursive, uint64_t *removed_out);
int wt_fat_fs_mv(const char *src, const char *dst);
int wt_fat_fs_df(uint64_t *total_out, uint64_t *free_out);
int wt_fat_fs_pwrite(const char *path, uint64_t offset, int in_fd, uint64_t *bytes_out, uint64_t *size_out);
int wt_fat_fs_truncate(const char *path, uint64_t new_size, uint64_t *size_out);
int wt_ntfs_fs_ls(const char *path, wt_fs_entry_cb cb, void *ctx);
int wt_ntfs_fs_get(const char *path, int out_fd, uint64_t *bytes_out);
int wt_ntfs_fs_pread(const char *path, uint64_t offset, uint64_t length, int out_fd, uint64_t *bytes_out);
int wt_ntfs_fs_get_cb(const char *path, wt_write_cb cb, void *ctx, uint64_t *bytes_out);
int wt_ntfs_fs_put(const char *path, int in_fd, int overwrite, int *overwritten_out, uint64_t *bytes_out);
int wt_ntfs_fs_mkdir(const char *path, int parents, int *created_out);
int wt_ntfs_fs_rm(const char *path, int recursive, uint64_t *removed_out);
int wt_ntfs_fs_mv(const char *src, const char *dst);
int wt_ntfs_fs_df(uint64_t *total_out, uint64_t *free_out);
int wt_ntfs_fs_pwrite(const char *path, uint64_t offset, int in_fd, uint64_t *bytes_out, uint64_t *size_out);
int wt_ntfs_fs_truncate(const char *path, uint64_t new_size, uint64_t *size_out);
// `stop` is asked before every write; when it says so, this ends with EINTR.
int wt_ntfs_zero_free(uint64_t *clusters_zeroed, uint64_t *bytes_zeroed, int (*stop)(void));
/* Read-only snapshot of NTFS $Bitmap (1 bit per cluster; 0 = free, 1 = allocated).
 * Caller frees *bitmap_out with free(). Returns 0 on success, -1 on failure. */
int wt_ntfs_read_bitmap(uint32_t *cluster_size, uint64_t *nr_clusters,
                        uint8_t **bitmap_out, size_t *bitmap_len_out);
int wt_verify_ntfs_file_range(const char *path, int expected_fd, uint64_t expected_off, size_t expected_size);
int wt_verify_ntfs_file_mem(const char *path, const void *expected, size_t expected_size);
int wt_store_metadata_fd(const char *dir, const char *name, int src_fd, uint64_t src_off, size_t size);
int wt_store_metadata_cb_sec(const char *dir, const char *name, wt_read_cb src_cb, void *src_ctx, size_t size,
                             int create_parents, const void *security, size_t security_size);
int wt_project_file_cb(const char *store_dir, const char *file, const char *dest_dir, const char *dest_name,
                       wt_read_cb src_cb, void *src_ctx, size_t size, const void *security, size_t security_size,
                       const char **step);
#ifdef __cplusplus
}
#endif
