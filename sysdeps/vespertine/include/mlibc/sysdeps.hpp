#pragma once

#include "mlibc/sysdep-tags.hpp"
#include <mlibc/sysdep-signatures.hpp>

namespace mlibc {

struct VespertineSysdepTags :
    LibcPanic,
    LibcLog,
    Sigaction,
    Sigprocmask,
    Sigpending,
    Tgkill,
    Kill,
    Isatty,
    Write,
    TpSet,
    AnonAllocate,
    AnonFree,
    Seek,
    Exit,
    ThreadExit,
    ManagedThreadCreate,
    ManagedThreadJoin,
    ManagedThreadDetach,
    Close,
    FutexWake,
    FutexWait,
    Poll,
    Pselect,
    GetItimer,
    SetItimer,
    Sigaltstack,
    Sysconf,
    GetRlimit,
    SetRlimit,
    Readlink,
    Readlinkat,
    Stat,
    Access,
    OpenDir,
    ReadEntries,
    Dup,
    Dup2,
    Fcntl,
    Umask,
    Read,
    Open,
    Mkdir,
    Mkdirat,
    Rename,
    Renameat,
    Chmod,
    Fchmod,
    Fchmodat,
    Fchownat,
    Unlinkat,
    Rmdir,
    Chdir,
    Fchdir,
    GetCwd,
    Ftruncate,
    Fsync,
    Fdatasync,
    GetPid,
    GetPpid,
    VmMap,
    VmUnmap,
    VmProtect,
    ClockGet,
    Sleep,
    Tcgetattr,
    Tcsetattr,
    Tcgetwinsize,
    Ioctl,
    GetUid,
    GetEuid,
    GetGid,
    GetEgid,
    Madvise,
    Uname,
    Pipe,
    Waitpid,
    Execve,
    PosixSpawn
{};

template<typename Tag>
using Sysdeps = SysdepOf<VespertineSysdepTags, Tag>;

struct SysdepTraits {
    static constexpr bool usesRtNetlink = false;
};

} // namespace mlibc
