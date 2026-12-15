#ifndef _MLIBC_BSD_STRING_H
#define _MLIBC_BSD_STRING_H

#include <bits/size_t.h>
#include <abi-bits/mode_t.h>

#ifdef __cplusplus
extern "C" {
#endif

#ifndef __MLIBC_ABI_ONLY

void strmode(mode_t __mode, char *__buffer);

#if defined(_DEFAULT_SOURCE)
int timingsafe_bcmp(const void *__b1, const void *__b2, size_t __len);
int timingsafe_memcmp(const void *__b1, const void *__b2, size_t __len);
#endif

#endif /* !__MLIBC_ABI_ONLY */

#ifdef __cplusplus
}
#endif

#endif /* _MLIBC_BSD_STRING_H */
