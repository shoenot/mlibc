#include <assert.h>
#include <stdlib.h>
#include <string.h>

int main() {
    assert(getprogname() != NULL);

    setprogname("/usr/bin/foo");
    assert(strcmp(getprogname(), "foo") == 0);

    setprogname("bar");
    assert(strcmp(getprogname(), "bar") == 0);

    return 0;
}
