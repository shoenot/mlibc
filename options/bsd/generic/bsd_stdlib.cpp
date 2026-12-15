
#include <bits/ensure.h>
#include <ctype.h>
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <unistd.h>
#include <mlibc/strings.hpp>

#include <stdlib.h>

#include <mlibc/all-sysdeps.hpp>

int getloadavg(double *samples, int nsample) {
	if (nsample < 0) {
		errno = EINVAL;
		return -1;
	}
	if (nsample > 3) {
		nsample = 3;
	}
	double s[3];
	if (int e = mlibc::sysdep_or_enosys<GetLoadavg>(s); e) {
		errno = e;
		return -1;
	}
	for (int i = 0; i < nsample; i++) {
		samples[i] = s[i];
	}
	return nsample;
}

long long strtonum(const char *nptr, long long minval, long long maxval, const char **errstrp) {
	const char *error = nullptr;
	char *end = nullptr;
	int error_number = 0;
	long long value = 0;

	if (minval > maxval) {
		error = "invalid";
		error_number = EINVAL;
	} else {
		errno = 0;
		value = strtoll(nptr, &end, 10);
		if (nptr == end || *end != '\0') {
			error = "invalid";
			error_number = EINVAL;
		} else if ((value == LLONG_MIN && errno == ERANGE) || value < minval) {
			error = "too small";
			error_number = ERANGE;
		} else if ((value == LLONG_MAX && errno == ERANGE) || value > maxval) {
			error = "too large";
			error_number = ERANGE;
		}
	}

	if (errstrp)
		*errstrp = error;
	if (error) {
		errno = error_number;
		return 0;
	}
	return value;
}

char *getbsize(int *headerlenp, long *blocksizep) {
	static char header[32];
	const char *value = getenv("BLOCKSIZE");
	long blocksize = 512;

	if (value && *value) {
		char *end = nullptr;
		errno = 0;
		long parsed = strtol(value, &end, 10);
		unsigned long multiplier = 1;
		if (end && *end) {
			switch (toupper(static_cast<unsigned char>(*end))) {
				case 'E':
					multiplier *= 1024;
					[[fallthrough]];
				case 'P':
					multiplier *= 1024;
					[[fallthrough]];
				case 'T':
					multiplier *= 1024;
					[[fallthrough]];
				case 'G':
					multiplier *= 1024;
					[[fallthrough]];
				case 'M':
					multiplier *= 1024;
					[[fallthrough]];
				case 'K':
					multiplier *= 1024;
					end++;
					break;
				default:
					multiplier = 0;
					break;
			}
			if ((*end == 'B' || *end == 'b') && multiplier)
				end++;
		}
		if (!errno && parsed > 0 && multiplier && end && !*end
		    && static_cast<unsigned long>(parsed) <= LONG_MAX / multiplier)
			blocksize = parsed * static_cast<long>(multiplier);
	}

	long display = blocksize;
	const char *suffix = "";
	if (blocksize % (1024L * 1024 * 1024) == 0) {
		display = blocksize / (1024L * 1024 * 1024);
		suffix = "G";
	} else if (blocksize % (1024L * 1024) == 0) {
		display = blocksize / (1024L * 1024);
		suffix = "M";
	} else if (blocksize % 1024 == 0) {
		display = blocksize / 1024;
		suffix = "K";
	}
	snprintf(header, sizeof(header), "%ld%s-blocks", display, suffix);
	if (headerlenp)
		*headerlenp = strlen(header);
	if (blocksizep)
		*blocksizep = blocksize;
	return header;
}

/*	$OpenBSD: recallocarray.c,v 1.2 2021/03/18 11:16:58 claudio Exp $	*/
/*
 * Copyright (c) 2008, 2017 Otto Moerbeek <otto@drijf.net>
 *
 * Permission to use, copy, modify, and distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 */

/*
 * This is sqrt(SIZE_MAX+1), as s1*s2 <= SIZE_MAX
 * if both s1 < MUL_NO_OVERFLOW and s2 < MUL_NO_OVERFLOW
 */
#define MUL_NO_OVERFLOW ((size_t)1 << (sizeof(size_t) * 4))

void *
recallocarray(void *ptr, size_t oldnmemb, size_t newnmemb, size_t size)
{
	size_t oldsize, newsize;
	void *newptr;

	if (ptr == NULL)
		return calloc(newnmemb, size);

	if ((newnmemb >= MUL_NO_OVERFLOW || size >= MUL_NO_OVERFLOW) &&
	    newnmemb > 0 && SIZE_MAX / newnmemb < size) {
		errno = ENOMEM;
		return NULL;
	}
	newsize = newnmemb * size;

	if ((oldnmemb >= MUL_NO_OVERFLOW || size >= MUL_NO_OVERFLOW) &&
	    oldnmemb > 0 && SIZE_MAX / oldnmemb < size) {
		errno = EINVAL;
		return NULL;
	}
	oldsize = oldnmemb * size;

	/*
	 * Don't bother too much if we're shrinking just a bit,
	 * we do not shrink for series of small steps, oh well.
	 */
	if (newsize <= oldsize) {
		size_t d = oldsize - newsize;

		if (d < oldsize / 2 && d < (size_t)getpagesize()) {
			memset((char *)ptr + newsize, 0, d);
			return ptr;
		}
	}

	newptr = malloc(newsize);
	if (newptr == NULL)
		return NULL;

	if (newsize > oldsize) {
		memcpy(newptr, ptr, oldsize);
		memset((char *)newptr + oldsize, 0, newsize - oldsize);
	} else
		memcpy(newptr, ptr, newsize);

    mlibc::explicit_bzero(ptr, oldsize);
	free(ptr);

	return newptr;
}

/*	$OpenBSD: malloc.c,v 1.303 2026/11/13 07:13:50 otto Exp $	*/
/*
 * Copyright (c) 2008, 2010, 2011, 2016, 2023 Otto Moerbeek <otto@drijf.net>
 *
 * Permission to use, copy, modify, and distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 */

// this was derived from freezero_p in malloc.c

void
freezero(void *ptr, size_t sz)
{
        /* This is legal. */
        if (ptr == NULL)
                return;
        mlibc::explicit_bzero(ptr, sz);
        free(ptr);
}

/* $OpenBSD: getprogname.c,v 1.4 2016/03/13 18:34:20 guenther Exp $ */
/*
 * Copyright (c) 2013 Antoine Jacoutot <ajacoutot@openbsd.org>
 *
 * Permission to use, copy, modify, and distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 */

// derived from gen/getprogname.c and gen/setprogname.c.

extern "C" char *__progname;

const char *
getprogname(void)
{
	return (__progname);
}

void
setprogname(const char *progname)
{
	char *tmpn;

    tmpn = (char *)strrchr(progname, '/');
	if (tmpn == NULL)
		__progname = (char *)progname;
	else
		__progname = tmpn + 1;
}
