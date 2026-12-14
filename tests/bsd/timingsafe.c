#include <assert.h>
#include <string.h>

int main() {
    unsigned char a[] = {1, 2, 3, 4};
    unsigned char b[] = {1, 2, 3, 4};
    unsigned char c[] = {1, 2, 9, 4};
    unsigned char f[] = {1, 3, 0, 0};
    unsigned char hi[] = {0x80, 0, 0, 0};
    unsigned char lo[] = {0x7f, 0, 0, 0};

    /* bcmp is only ever 0 or 1. */
    assert(timingsafe_bcmp(a, b, 4) == 0);
    assert(timingsafe_bcmp(a, c, 4) == 1);
    assert(timingsafe_bcmp(a, c, 2) == 0);
    assert(timingsafe_bcmp(a, c, 0) == 0);

    /* memcmp has the usual sign convention. */
    assert(timingsafe_memcmp(a, b, 4) == 0);
    assert(timingsafe_memcmp(a, c, 4) < 0);
    assert(timingsafe_memcmp(c, a, 4) > 0);
    assert(timingsafe_memcmp(a, c, 0) == 0);

    /* Bytes compare as unsigned. */
    assert(timingsafe_memcmp(hi, lo, 4) > 0);
    assert(timingsafe_memcmp(lo, hi, 4) < 0);

    /* The first difference decides, even if later bytes point the other way. */
    assert(timingsafe_memcmp(a, f, 4) < 0);

    return 0;
}
