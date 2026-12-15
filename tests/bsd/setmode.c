#include <assert.h>
#include <errno.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>

static mode_t apply(const char *spec, mode_t mode) {
    void *set = setmode(spec);
    assert(set);
    mode_t result = getmode(set, mode);
    free(set);
    return result;
}

int main() {
    umask(022);

    /* Absolute modes ignore the old mode. */
    assert(apply("755", 0) == 0755);
    assert(apply("644", 0777) == 0644);

    /* who, operator, permissions. */
    assert(apply("u+x", 0644) == 0744);
    assert(apply("go-w", 0666) == 0644);
    assert(apply("a=r", 0777) == 0444);

    /* Copying another class's bits. */
    assert(apply("g=u", 0750) == 0770);

    /* No who: relative to the umask (022 here), so only the owner gets w. */
    assert(apply("+w", 0444) == 0644);

    /* X adds execute only if something already has it. */
    assert(apply("a+X", 0644) == 0644);
    assert(apply("a+X", 0744) == 0755);

    /* Invalid specs. */
    errno = 0;
    assert(!setmode(""));
    assert(errno == EINVAL);
    assert(!setmode("u+Z"));
    assert(!setmode("8"));
    assert(!setmode("10000"));

    return 0;
}
