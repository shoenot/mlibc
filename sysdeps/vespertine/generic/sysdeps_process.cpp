#include "sysdeps_shared.hpp"

namespace mlibc {

static ProcInfo self_info() {
    ensure_handles();
    ProcInfo info{};
    Invocation inv{};
    inv.tag = Invocation::Tag::Invocation_Proc;
    inv.proc._0.tag = ProcOp::Tag::ProcOp_GetInfo;
    inv.proc._0.get_info.info_ptr = reinterpret_cast<uintptr_t>(&info);
    __ensure(sys_invoke(g_self_handle, &inv).error == SysError::Success);
    return info;
}

pid_t Sysdeps<GetPid>::operator()() {
    return self_info().pid;
}

uid_t Sysdeps<GetUid>::operator()() {
    return self_info().user;
}

uid_t Sysdeps<GetEuid>::operator()() {
    return self_info().user;
}

gid_t Sysdeps<GetGid>::operator()() {
    ensure_handles();
    return 0;
}

gid_t Sysdeps<GetEgid>::operator()() {
    ensure_handles();
    return 0;
}


} // namespace mlibc
