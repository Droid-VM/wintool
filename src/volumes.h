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
int wt_format_ntfs(void);
int wt_format_esp(void);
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
int wt_replace_migration_list(const void *before, size_t old_size, const void *after, size_t new_size);
int wt_remove_driver_repository(const char *repository);
int wt_remove_oem_inf(const char *name);
int wt_remove_oem_catalog(const char *name);
int wt_remove_driver_binary(const char *name);
int wt_remove_default_associations(void);
int wt_remove_store_entry(int kind, const char *name);
int wt_remove_appx_dir(const char *name);
int wt_remove_appx_custom_data(const char *package);
int wt_replace_start_menu(const char *relative, const void *before, size_t old_size, const void *after,
                          size_t new_size);
int wt_replace_hive(const char *name, const void *before, size_t old_size, const void *after,
                    size_t new_size);
/* One file of the native WMI repository (INDEX.BTR, OBJECTS.DATA, MAPPING1-3.MAP). */
int wt_replace_wmi(const char *leaf, const void *before, size_t old_size, const void *after,
                   size_t new_size);
int wt_make_csi_dir(const char *path, const void *security, size_t size,int uncompressed, uint32_t attributes);
int wt_check_csi_dir(const char *path,int uncompressed, uint32_t attributes);
int wt_pending_servicing_xml(void);
int wt_regular_file_state(const char *parent, const char *leaf);
int wt_csi_file_attributes(const char *path, uint32_t *flags, int set);
int wt_file_descriptor(const char *path, void *buf, size_t limit);
int wt_check_recovery_stream(const char *path, size_t size);
int wt_same_ntfs_inode(const char *a, const char *b);
int wt_read_files(const char *const *paths, size_t count, size_t limit,
                  int (*visit)(size_t i, const void *data, size_t size, int err, void *ctx), void *ctx);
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
// Every regular file under an NTFS directory (read-only): its path below the
// directory ("/a/b"), MFT record number, long-name link count and unnamed
// $DATA size. Reparse points and other entry types fail the walk.
int wt_walk_files(const char *path,
                  int (*visit)(const char *rel, uint64_t id, unsigned links, uint64_t size, void *ctx),
                  void *ctx);
int wt_get_ntfs_file(const char *name, void **data, size_t *size, size_t limit);
int wt_read_repository_page(const char *name, uint32_t physical, uint32_t minimum_pages, void *data);
#ifdef __cplusplus
}
#endif
#ifdef __cplusplus
extern "C" {
#endif
int wt_readonly(void);
int wt_fat_get(const char *name, void **data, size_t *size, size_t limit);
#ifdef __cplusplus
}
#endif
