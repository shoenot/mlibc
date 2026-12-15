#include "sysdeps_shared.hpp"

const ProcessInitPackage *g_init_pkg = nullptr;

HandleID g_root_handle = VESPERTINE_HANDLE_ROOT;
HandleID g_cwd_handle = VESPERTINE_HANDLE_CWD;
mode_t g_umask = 022;
HandleID g_self_handle = VESPERTINE_HANDLE_SELF;
HandleID g_sink_handle = VESPERTINE_HANDLE_SINK;
HandleID g_report_handle = HANDLE_NONE;
HandleID g_mem_pool = VESPERTINE_HANDLE_MEMORY_POOL;

static HandleID bootstrap_fds[STATIC_FD_BOOTSTRAP_CAP] = {0, 0, 0};
static size_t bootstrap_fd_dir_offsets[STATIC_FD_BOOTSTRAP_CAP] = {0};

FdTable g_fd_table = { bootstrap_fds, STATIC_FD_BOOTSTRAP_CAP };
size_t *g_fd_dir_offsets = bootstrap_fd_dir_offsets;

int map_error(SysError err) {
    switch(err) {
        case SysError::Success:                 return 0;
        case SysError::OutOfMemory:             return ENOMEM;
        case SysError::PoolExhausted:           return ENOMEM;
        case SysError::BadAddress:              return EFAULT;
        case SysError::InvalidHandle:           return EBADF;
        case SysError::AccessDenied:            return EACCES;
        case SysError::InvalidArgument:         return EINVAL;
        case SysError::WouldBlock:              return EAGAIN;
        case SysError::InvalidPointer:          return EFAULT;
        case SysError::NotFound:                return ENOENT;
        case SysError::NotMapped:               return ENOMEM;
        case SysError::NoSpace:                 return ENOSPC;
        case SysError::Io:                      return EIO;
        case SysError::NameTooLong:             return ENAMETOOLONG;
        case SysError::InvalidEncoding:         return EILSEQ;
        case SysError::UnsupportedOperation:    return ENOTSUP;
        case SysError::UnknownSyscall:          return ENOSYS;
        case SysError::ThreadSpawnFail:         return EAGAIN;
        case SysError::BufferFull:              return ENOBUFS;
        case SysError::IsDirectory:             return EISDIR;
        case SysError::DirectoryNotEmpty:       return ENOTEMPTY;
        case SysError::NotDirectory:            return ENOTDIR;
        case SysError::CrossDeviceLink:         return EXDEV;
        case SysError::BrokenPipe:              return EPIPE;
        case SysError::TypeMismatch:            return EINVAL;
        case SysError::TextBusy:                return ETXTBSY;
        case SysError::NotExecutable:           return ENOEXEC;
        default:                                return EIO;
    }
}

namespace mlibc {

static ProcessInitPackage *find_init_package(uintptr_t *stack) {
    if (!stack)
        return nullptr;

    size_t argc = stack[0];
    size_t env_idx = 1 + argc + 1;

    while (stack[env_idx])
        env_idx++;

    struct AuxEntry {
        uintptr_t type;
        uintptr_t val;
    };

    auto *auxv = reinterpret_cast<AuxEntry *>(&stack[env_idx + 1]);

    for (size_t i = 0; auxv[i].type != 0; i++) {
        if (auxv[i].type == AT_VESPERTINE_INITPKG) {
            return reinterpret_cast<ProcessInitPackage *>(auxv[i].val);
        }
    }

    return nullptr;
}

extern "C" [[gnu::weak]] uintptr_t *entryStack;

static bool present(HandleID handle) {
    return handle != 0 && handle != HANDLE_NONE;
}

void ensure_handles() {
    static bool stack_initialized = false;

    // initialize stack-dependent handles once entrystack is populated by the runtime.
    if (!stack_initialized && &entryStack && entryStack) {
        ProcessInitPackage *pkg = find_init_package(entryStack);

        if (pkg) {
            g_init_pkg = pkg;
            g_self_handle = pkg->self_handle;
            g_root_handle = pkg->root_handle;
            g_cwd_handle = pkg->cwd_handle;
            g_sink_handle = pkg->sink_handle;
            g_report_handle = pkg->report_handle;
            g_mem_pool = pkg->memory_pool_handle;

            // A launch may leave any of the three channels out. stderr goes to the
            // report channel (diagnostics for whoever started us), else to the sink.
            const HandleID report = present(pkg->report_handle) ? pkg->report_handle : pkg->sink_handle;
            const struct { int fd; HandleID handle; int flags; } standard[] = {
                {STDIN_FILENO, pkg->source_handle, O_RDONLY},
                {STDOUT_FILENO, pkg->sink_handle, O_WRONLY},
                {STDERR_FILENO, report, O_WRONLY},
            };
            for (const auto &channel : standard) {
                if (!present(channel.handle) || attach_owned_fd(channel.fd, channel.handle, channel.flags))
                    continue;
#ifndef MLIBC_BUILDING_RTLD
                struct stat st{};
                if (!stat_handle(channel.handle, &st) && is_plain_file(st))
                    continue;
                if (channel.fd == STDIN_FILENO)
                    mark_pipeline_input(channel.fd);
                else
                    mark_pipeline_output(channel.fd);
#endif
            }

            // fds a POSIX parent passed down, tagged CAP_FD_BASE + (kind << 12) + fd
            for (size_t i = 0; i < pkg->capabilities_len; i++) {
                const CapabilityGrant &grant = pkg->capabilities_ptr[i];
                if (grant.capability < CAP_FD_BASE || grant.capability >= CAP_FD_END)
                    continue;
                const size_t offset = grant.capability - CAP_FD_BASE;
                const int fd = static_cast<int>(offset & 0xfff);
                const size_t kind = offset >> 12;
                const bool readable = grant.rights.bits & AccessRights::READ;
                const bool writable = grant.rights.bits & AccessRights::WRITE;
                const int access = readable && writable ? O_RDWR : writable ? O_WRONLY : O_RDONLY;

                close_fd_slot(fd);
                if (attach_owned_fd(fd, grant.id, access))
                    continue;
#ifndef MLIBC_BUILDING_RTLD
                if (kind == FD_PIPELINE_INPUT)
                    mark_pipeline_input(fd);
                else if (kind == FD_PIPELINE_OUTPUT)
                    mark_pipeline_output(fd);
#else
                (void)kind;
#endif
            }
        }

        stack_initialized = true;
  }
}


HandleID find_capability(CapabilityID capability) {
    if (!g_init_pkg) return 0;
    for (size_t i = 0; i < g_init_pkg->capabilities_len; i++) {
        if (g_init_pkg->capabilities_ptr[i].capability == capability) {
            return g_init_pkg->capabilities_ptr[i].id;
        }
    }
    return 0;
}


char *find_last_char(char *string, char character) {
  char *last = nullptr;

  for (; *string; ++string) {
      if (*string == character)
          last = string;
  }

  return last;
}


} // namespace mlibc
