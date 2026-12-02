#include <math.h>
#include "libm.h"

#undef __signgam

int __signgam = 0;

weak_alias(__signgam, signgam);
