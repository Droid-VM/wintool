// The linker sends every allocation in wintool and its static libraries through here (--wrap).
// C lets a successful malloc() or free() change errno, and Android's allocator does: it leaves
// EAGAIN behind when madvise() finds a page busy. ntfs-3g and hivex free their buffers between
// setting ENOENT and returning, so a missing file then looked like an I/O error.
#include <errno.h>
#include <stddef.h>

void *__real_malloc(size_t size);
void *__real_calloc(size_t count, size_t size);
void *__real_realloc(void *old, size_t size);
void __real_free(void *old);

void *__wrap_malloc(size_t size) {
    int saved = errno;
    void *p = __real_malloc(size);
    if (p)
        errno = saved;
    return p;
}
void *__wrap_calloc(size_t count, size_t size) {
    int saved = errno;
    void *p = __real_calloc(count, size);
    if (p)
        errno = saved;
    return p;
}
void *__wrap_realloc(void *old, size_t size) {
    int saved = errno;
    void *p = __real_realloc(old, size);
    if (p || !size)
        errno = saved;
    return p;
}
void __wrap_free(void *old) {
    int saved = errno;
    __real_free(old);
    errno = saved;
}
