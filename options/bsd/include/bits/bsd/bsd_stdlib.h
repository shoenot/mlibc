#ifndef _MLIBC_BSD_STDLIB_H
#define _MLIBC_BSD_STDLIB_H

#ifdef __cplusplus
extern "C" {
#endif

#include <bits/size_t.h>
#include <mlibc-config.h>

#ifndef __MLIBC_ABI_ONLY

#if defined(_DEFAULT_SOURCE)
int getloadavg(double *__loadavg, int __count);
void *recallocarray(void *__ptr, size_t __oldnmemb, size_t __newnmemb, size_t __size);
void freezero(void *__ptr, size_t __size);
const char *getprogname(void);
void setprogname(const char *__progname);
#endif

#endif /* !__MLIBC_ABI_ONLY */

#ifdef __cplusplus
}
#endif

#endif /* _MLIBC_BSD_STDLIB_H */

