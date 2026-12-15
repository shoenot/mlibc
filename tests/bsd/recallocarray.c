// covers both recallocarray and freezero

#include <assert.h>
#include <errno.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static int all_zero(const unsigned char *p, size_t n) {
    for (size_t i = 0; i < n; i++)
        if (p[i])
            return 0;
    return 1;
}

int main() {
    /* A NULL pointer behaves like calloc. */
    unsigned char *p = recallocarray(NULL, 0, 16, 4);
    assert(p);
    assert(all_zero(p, 64));

    /* Growing keeps the old contents and zeroes the new tail. */
    memset(p, 0xaa, 64);
    unsigned char *q = recallocarray(p, 16, 4096, 4);
    assert(q);
    for (size_t i = 0; i < 64; i++)
        assert(q[i] == 0xaa);
    assert(all_zero(q + 64, 4096 * 4 - 64));

    /* Shrinking a lot moves and keeps the surviving prefix. */
    unsigned char *r = recallocarray(q, 4096, 16, 4);
    assert(r);
    for (size_t i = 0; i < 64; i++)
        assert(r[i] == 0xaa);

    /* Shrinking a little stays in place and zeroes the dropped part. */
    unsigned char *s = recallocarray(NULL, 0, 64, 4);
    assert(s);
    memset(s, 0xbb, 256);
    unsigned char *t = recallocarray(s, 64, 60, 4);
    assert(t == s);
    for (size_t i = 0; i < 240; i++)
        assert(t[i] == 0xbb);
    assert(all_zero(t + 240, 16));

    /* Overflow in the new size fails with ENOMEM and leaves the block alone. */
    errno = 0;
    assert(!recallocarray(t, 60, SIZE_MAX / 2, 4));
    assert(errno == ENOMEM);
    assert(t[0] == 0xbb);

    /* Overflow in the old size is EINVAL. */
    errno = 0;
    assert(!recallocarray(t, SIZE_MAX / 2, 1, 4));
    assert(errno == EINVAL);

    free(r);
    free(t);

    /* freezero accepts NULL, like free. */
    freezero(NULL, 0);
    freezero(NULL, 4096);
    freezero(malloc(32), 32);

    return 0;
}
