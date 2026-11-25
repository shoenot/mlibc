#include <time.h>
#include "sysdeps_shared.hpp"

namespace mlibc {

int Sysdeps<ClockGet>::operator()(int clock, time_t *secs, long *nanos) {
    if (clock != CLOCK_REALTIME) return EINVAL;
    ensure_handles();
    uintptr_t sys_clock = find_capability(CAP_CLOCK);
    const bool borrowed = sys_clock != 0;
    if (!borrowed) {
        int error = request_service("/System/Services/Clock", CAP_CLOCK, AccessRights::READ, &sys_clock);
        if (error) return error;
    }

    ClockOp::ClockOp_GetTimestamp_Body ts_body;
    ts_body.s_ptr = reinterpret_cast<uintptr_t>(secs);
    ts_body.ns_ptr = reinterpret_cast<uintptr_t>(nanos);

    ClockOp op;
    op.tag = ClockOp::Tag::ClockOp_GetTimestamp;
    op.get_timestamp = ts_body;

    Invocation inv;
    inv.tag = Invocation::Tag::Invocation_Clock;
    inv.clock._0 = op;

    SyscallResult res = sys_invoke(sys_clock, &inv);
    if (!borrowed) ::sys_close(sys_clock);
    if (res.error != SysError::Success) return map_error(res.error);

    return 0;
}


} // namespace mlibc
