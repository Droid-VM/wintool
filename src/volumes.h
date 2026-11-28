#pragma once
#include <stdint.h>
#include <stddef.h>
#ifdef __cplusplus
extern "C" {
#endif
enum { WT_ESP = 0, WT_NTFS = 1 };
uint64_t wt_size(int part);
uint64_t wt_start(int part);
int wt_read(int part, uint64_t offset, void *buf, size_t n);
int wt_write(int part, uint64_t offset, const void *buf, size_t n);
int wt_sync(void);
int wt_format_ntfs(void);
int wt_format_esp(void);
int wt_fat_open(void);
int wt_fat_dir(const char *name);
int wt_fat_put(const char *name, const void *data, size_t size);
int wt_fat_close(void);
int wt_get_ntfs_file(const char *name, void **data, size_t *size, size_t limit);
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
