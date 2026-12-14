#ifndef _MLIBC_BSD_UNISTD_H
#define _MLIBC_BSD_UNISTD_H

#include <abi-bits/mode_t.h>

#ifdef __cplusplus
extern "C" {
#endif

#ifndef __MLIBC_ABI_ONLY

#if defined(_DEFAULT_SOURCE)
void *setmode(const char *__mode_str);
mode_t getmode(const void *__set, mode_t __mode);
#endif

#endif /* !__MLIBC_ABI_ONLY */

#ifdef __cplusplus
}
#endif

#endif /* _MLIBC_BSD_UNISTD_H */
