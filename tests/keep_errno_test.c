// Linked with stand-ins for the C library's allocator that leave EAGAIN behind, as Android's can.
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>

void *__wrap_malloc(size_t size);
void *__wrap_calloc(size_t count, size_t size);
void *__wrap_realloc(void *old, size_t size);
void __wrap_free(void *old);

static char block[64];
static int fail;

static void *answer(void) {
    errno = fail ? ENOMEM : EAGAIN;
    return fail ? NULL : block;
}
void *__real_malloc(size_t size) { (void)size; return answer(); }
void *__real_calloc(size_t count, size_t size) { (void)count; (void)size; return answer(); }
void *__real_realloc(void *old, size_t size) { (void)old; (void)size; return answer(); }
void __real_free(void *old) { (void)old; errno = EAGAIN; }

static int check(int expected, const char *what) {
    if (errno == expected)
        return 0;
    fprintf(stderr, "%s: errno %d, expected %d\n", what, errno, expected);
    return 1;
}

int main(void) {
    int bad = 0;
    errno = ENOENT;
    __wrap_free(block);
    bad += check(ENOENT, "free");
    __wrap_malloc(8);
    bad += check(ENOENT, "malloc");
    __wrap_calloc(2, 4);
    bad += check(ENOENT, "calloc");
    __wrap_realloc(block, 16);
    bad += check(ENOENT, "realloc");
    fail = 1;
    __wrap_malloc(8);
    bad += check(ENOMEM, "failed malloc");
    errno = ENOENT;
    __wrap_realloc(block, 16);
    bad += check(ENOMEM, "failed realloc");
    return bad != 0;
}
