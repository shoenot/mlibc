#include <sys/utsname.h>
#include <string.h>
#include <unistd.h>
#include <mlibc/arch-defs.hpp>
#include "sysdeps_shared.hpp"
#include "vespertine/system.h"

namespace mlibc {

static void copy_uts_field(char *dst, size_t dst_size, const uint8_t *src, size_t src_size, size_t len) {
    if (len > src_size)
        len = src_size;
    if (len >= dst_size)
        len = dst_size - 1;

    memcpy(dst, src, len);
    dst[len] = '\0';
}

static int read_snapshot(SysInfoSnapshot &snapshot) {
    ensure_handles();
    uintptr_t sysinfo_cap = find_capability(CAP_SYSINFO);
    const bool borrowed = sysinfo_cap != 0;
    if (!borrowed) {
        int error = resolve_path("/Services/System", AccessRights::READ, &sysinfo_cap);
        if (error) return error;
    }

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
    return 0;
}

int Sysdeps<Uname>::operator()(struct utsname *buf) {
    SysInfoSnapshot snapshot {};
    if (int error = read_snapshot(snapshot))
        return error;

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

// Values only Vespertine knows. Anything else returns EINVAL, which sends sysconf()
// on to mlibc's static table and defaults.
int Sysdeps<Sysconf>::operator()(int num, long *ret) {
    switch (num) {
        case _SC_SIGSTKSZ:
            *ret = SIGSTKSZ;
            return 0;
        case _SC_MINSIGSTKSZ:
            *ret = MINSIGSTKSZ;
            return 0;
        case _SC_PHYS_PAGES:
        case _SC_AVPHYS_PAGES:
        case _SC_NPROCESSORS_ONLN:
        case _SC_NPROCESSORS_CONF: {
            SysInfoSnapshot snapshot {};
            const bool known = read_snapshot(snapshot) == 0;
            if (num == _SC_NPROCESSORS_ONLN || num == _SC_NPROCESSORS_CONF) {
                // callers size thread pools from this, so never report -1
                *ret = known && snapshot.online_logical_cpus ? snapshot.online_logical_cpus : 1;
            } else if (!known) {
                // indeterminate: not every view holds /Services/System
                *ret = -1;
            } else {
                uint64_t bytes = num == _SC_PHYS_PAGES ? snapshot.managed_memory_bytes : snapshot.free_memory_bytes;
                *ret = static_cast<long>(bytes / mlibc::page_size);
            }
            return 0;
        }
        default:
            return EINVAL;
    }
}

int Sysdeps<GetEntropy>::operator()(void *buffer, size_t length) {
    vespertine_status_t status = vespertine_get_random(buffer, length);
    if (status != VESPERTINE_OK)
        return map_error(static_cast<SysError>(status));
    return 0;
}

} // namespace mlibc
