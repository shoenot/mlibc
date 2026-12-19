#include <time.h>
#include "sysdeps_shared.hpp"

namespace mlibc {

int local_monotonic_ns(size_t *now) {
    Invocation inv{};
    inv.tag = Invocation::Tag::Invocation_Local;
    inv.local._0.tag = LocalOp::Tag::LocalOp_GetMonotonicTime;
    SyscallResult res = sys_invoke(HandleID_LOCAL, &inv);
    if (res.error != SysError_Success)
        return map_error(res.error);
    *now = res.value;
    return 0;
}

int Sysdeps<ClockGet>::operator()(int clock, time_t *secs, long *nanos) {
    switch (clock) {
        case CLOCK_REALTIME:
        case CLOCK_REALTIME_COARSE: {
            uintptr_t s = 0, ns = 0;
            Invocation inv{};
            inv.tag = Invocation::Tag::Invocation_Local;
            inv.local._0.tag = LocalOp::Tag::LocalOp_GetRealTime;
            inv.local._0.get_real_time = {reinterpret_cast<uintptr_t>(&s), reinterpret_cast<uintptr_t>(&ns)};

            SyscallResult res = sys_invoke(HandleID_LOCAL, &inv);
            if (res.error != SysError_Success)
                return map_error(res.error);
            *secs = static_cast<time_t>(s);
            *nanos = static_cast<long>(ns);
            return 0;
        }
        case CLOCK_MONOTONIC:
        case CLOCK_MONOTONIC_RAW:
        case CLOCK_MONOTONIC_COARSE:
        case CLOCK_BOOTTIME: {
            size_t now;
            if (int error = local_monotonic_ns(&now))
                return error;
            *secs = static_cast<time_t>(now / 1000000000);
            *nanos = static_cast<long>(now % 1000000000);
            return 0;
        }
        default:
            return EINVAL;
    }
}

int Sysdeps<Sleep>::operator()(clockid_t clock, time_t *secs, long *nanos) {
    if (clock != CLOCK_REALTIME && clock != CLOCK_MONOTONIC)
        return EINVAL;
    if (*secs < 0 || *nanos < 0 || *nanos >= 1000000000)
        return EINVAL;

    Invocation inv{};
    inv.tag = Invocation::Tag::Invocation_Local;
    inv.local._0.tag = LocalOp::Tag::LocalOp_Sleep;
    inv.local._0.sleep.ns = static_cast<uintptr_t>(*secs) * 1000000000 + static_cast<uintptr_t>(*nanos);

    SyscallResult res = sys_invoke(HandleID_LOCAL, &inv);
    if (res.error != SysError_Success)
        return map_error(res.error);
    // Sleeps are not interrupted by signals, so nothing remains.
    *secs = 0;
    *nanos = 0;
    return 0;
}

} // namespace mlibc
