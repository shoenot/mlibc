#include <sys/utsname.h>
#include <string.h>
#include "sysdeps_shared.hpp"

namespace mlibc {

static void copy_uts_field(char *dst, size_t dst_size, const uint8_t *src, size_t src_size, size_t len) {
    if (len > src_size)
        len = src_size;
    if (len >= dst_size)
        len = dst_size - 1;

    memcpy(dst, src, len);
    dst[len] = '\0';
}

int Sysdeps<Uname>::operator()(struct utsname *buf) {
    ensure_handles();
    uintptr_t sysinfo_cap = find_capability(CAP_SYSINFO);
    const bool borrowed = sysinfo_cap != 0;
    if (!borrowed) {
        int error = request_service("/System/Services/System", CAP_SYSINFO, AccessRights::READ, &sysinfo_cap);
        if (error) return error;
    }

    SysInfoSnapshot snapshot {};

    InfoOp op;
    op.tag = InfoOp::Tag::InfoOp_GetSnapshot;
    op.get_snapshot = {
        reinterpret_cast<uintptr_t>(&snapshot),
        sizeof(snapshot),
    };
    
    Invocation inv{};
    inv.tag = Invocation::Tag::Invocation_Info;
    inv.info._0 = op;

    SyscallResult res = sys_invoke(sysinfo_cap, &inv);
    if (!borrowed) ::sys_close(sysinfo_cap);
    if (res.error != SysError::Success) return map_error(res.error);

    if (res.value != sizeof(snapshot) || snapshot.struct_size != sizeof(snapshot) || snapshot.abi_version != 1)
        return EIO;

    *buf = {};

    copy_uts_field(buf->sysname, sizeof(buf->sysname),
            snapshot.kernel_name, sizeof(snapshot.kernel_name),
            snapshot.kernel_name_len);
    copy_uts_field(buf->release, sizeof(buf->release),
            snapshot.kernel_version, sizeof(snapshot.kernel_version),
            snapshot.kernel_version_len);
    copy_uts_field(buf->version, sizeof(buf->version),
            snapshot.kernel_commit, sizeof(snapshot.kernel_commit),
            snapshot.kernel_commit_len);
    copy_uts_field(buf->machine, sizeof(buf->machine),
            snapshot.architecture, sizeof(snapshot.architecture),
            snapshot.architecture_len);

    return 0;
}

} // namespace mlibc
