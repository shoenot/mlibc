#include "sysdeps_shared.hpp"
#ifndef MLIBC_BUILDING_RTLD
#include <mlibc/lock.hpp>
#include "vespertine/pipeline.h"
#endif

namespace mlibc {

// A live description can outlast the descriptor slot that originally opened it.
struct OpenDescription {
    HandleID handle;
    size_t refs;
    int status_flags;

#ifndef MLIBC_BUILDING_RTLD
    bool packet_input = false;
    bool packet_output = false;
    bool write_failed = false;
    vespertine_byte_reader_t *reader = nullptr;
#endif
};

static OpenDescription descriptions[STATIC_FD_BOOTSTRAP_CAP]{};
static OpenDescription *fd_descriptions[STATIC_FD_BOOTSTRAP_CAP]{};
static int fd_flags[STATIC_FD_BOOTSTRAP_CAP]{};

#ifndef MLIBC_BUILDING_RTLD
template<typename Lock>
class ScopedLock {
public:
    explicit ScopedLock(Lock &lock) : lock_(lock) { lock_.lock(); }
    ~ScopedLock() { lock_.unlock(); }

    ScopedLock(const ScopedLock &) = delete;
    ScopedLock &operator=(const ScopedLock &) = delete;

private:
    Lock &lock_;
};

static RecursiveFutexLock fd_table_lock;

static FutexLock input_locks[STATIC_FD_BOOTSTRAP_CAP];
static FutexLock output_locks[STATIC_FD_BOOTSTRAP_CAP];
#endif

static bool valid_slot(int fd) {
    return fd >= 0 && static_cast<size_t>(fd) < g_fd_table.capacity;
}

#ifndef MLIBC_BUILDING_RTLD
void mark_pipeline_input(int fd) {
    ScopedLock guard{fd_table_lock};
    if (valid_slot(fd) && fd_descriptions[fd])
        fd_descriptions[fd]->packet_input = true;
}

void mark_pipeline_output(int fd) {
    ScopedLock guard{fd_table_lock};
    if (valid_slot(fd) && fd_descriptions[fd])
        fd_descriptions[fd]->packet_output = true;
}

bool pipeline_stat(int fd, struct stat *out) {
    ScopedLock guard{fd_table_lock};

    if (!valid_slot(fd))
        return false;

    const auto *description = fd_descriptions[fd];
    if (!description || (!description->packet_input && !description->packet_output))
        return false;

    *out = {};
    out->st_mode = S_IFIFO;
    if (description->packet_input)
        out->st_mode |= S_IRUSR;
    if (description->packet_output)
        out->st_mode |= S_IWUSR;

    out->st_nlink = 1;
    out->st_blksize = 4096;
    return true;
}
#endif

int attach_owned_fd(int fd, HandleID handle, int flags) {
#ifndef MLIBC_BUILDING_RTLD
    ScopedLock table_guard{fd_table_lock};
#endif
    if (!valid_slot(fd) || !handle)
        return EBADF;

    if (g_fd_table.entries[fd] == handle)
        return 0;

    if (g_fd_table.entries[fd]) {
        int error = close_fd_slot(fd);
        if (error)
            return error;
    }

    OpenDescription *free = nullptr;
    OpenDescription *description = nullptr;
    for (auto &candidate : descriptions) {
        if (candidate.refs && candidate.handle == handle) {
            description = &candidate;
            break;
        }
        if (!candidate.refs && !free)
            free = &candidate;
    }

    if (!description) {
        if (!free)
            return EMFILE;
        description = free;
        *description = {handle, 0, flags & (O_ACCMODE | O_NONBLOCK)};
    }

    ++description->refs;
    g_fd_table.entries[fd] = handle;
    fd_descriptions[fd] = description;
    fd_flags[fd] = (flags & O_CLOEXEC) ? FD_CLOEXEC : 0;
    g_fd_dir_offsets[fd] = 0;
    return 0;
}

static int release_description(OpenDescription *description) {
    if (description->refs == 1) {
        auto result = ::sys_close(description->handle);
        if (result.error != SysError::Success)
            return map_error(result.error);

#ifndef MLIBC_BUILDING_RTLD
        vespertine_byte_reader_destroy(description->reader);
        description->reader = nullptr;
#endif
    }

    --description->refs;
    return 0;
}

#ifndef MLIBC_BUILDING_RTLD

// a null result with error == 0 means an ordinary descriptor
static OpenDescription *pin_pipeline(int fd, bool writing, int &error) {
    ScopedLock guard{fd_table_lock};
    error = 0;

    if (!valid_slot(fd) || !fd_descriptions[fd]) {
        error = EBADF;
        return nullptr;
    }

    auto *description = fd_descriptions[fd];
    if (!description->packet_input && !description->packet_output)
        return nullptr;

    if (writing ? !description->packet_output : !description->packet_input) {
        error = EBADF;
        return nullptr;
    }

    ++description->refs;
    return description;
}

static void unpin_pipeline(OpenDescription *description, int &error) {
    ScopedLock guard{fd_table_lock};
    int close_error = release_description(description);
    if (!error)
        error = close_error;
}

bool pipeline_read(int fd, void *buf, size_t count,
                   ssize_t *bytes_read, int &error) {
    auto *description = pin_pipeline(fd, false, error);
    if (!description)
        return error != 0;

    *bytes_read = 0;
    if (count && !buf) {
        error = EFAULT;
    } else if (count) {
        ScopedLock guard{input_locks[description - descriptions]};
        vespertine_status_t status = VESPERTINE_OK;

        if (!description->reader) {
            status = vespertine_byte_reader_create(
                description->handle, &description->reader);
        }

        if (status == VESPERTINE_OK) {
            size_t received = 0;
            status = vespertine_byte_reader_read(
                description->reader, static_cast<uint8_t *>(buf),
                count, &received);
            if (status == VESPERTINE_OK)
                *bytes_read = static_cast<ssize_t>(received);
        }

        error = map_error(static_cast<SysError>(status));
    }

    unpin_pipeline(description, error);
    return true;
}

bool pipeline_write(int fd, const void *buf, size_t count,
                    ssize_t *bytes_written, int &error) {
    auto *description = pin_pipeline(fd, true, error);
    if (!description)
        return error != 0;

    *bytes_written = 0;
    if (count && !buf) {
        error = EFAULT;
    } else if (count) {
        ScopedLock guard{output_locks[description - descriptions]};

        if (description->write_failed) {
            error = EIO;
        } else {
            size_t accepted = 0;
            auto status = vespertine_write_bytes(
                description->handle, static_cast<const uint8_t *>(buf),
                count, &accepted);

            if (status == VESPERTINE_OK) {
                *bytes_written = static_cast<ssize_t>(accepted);
            } else {
                // a prefix of the frame may already be visible to the peer
                description->write_failed = true;
                error = map_error(static_cast<SysError>(status));
            }
        }
    }

    unpin_pipeline(description, error);
    return true;
}

#endif

int close_fd_slot(int fd) {
#ifndef MLIBC_BUILDING_RTLD
    ScopedLock table_guard{fd_table_lock};
#endif
    if (!valid_slot(fd) || !fd_descriptions[fd])
        return EBADF;

    int error = release_description(fd_descriptions[fd]);
    if (error)
        return error;

    g_fd_table.entries[fd] = 0;
    g_fd_dir_offsets[fd] = 0;
    fd_descriptions[fd] = nullptr;
    fd_flags[fd] = 0;
    return 0;
}

int install_fd(HandleID handle, int *fd, int flags) {
#ifndef MLIBC_BUILDING_RTLD
    ScopedLock table_guard{fd_table_lock};
#endif
    for (size_t candidate = 3; candidate < g_fd_table.capacity; candidate++) {
        if (!g_fd_table.entries[candidate]) {
            int error = attach_owned_fd(static_cast<int>(candidate), handle, flags);
            if (!error) {
                *fd = static_cast<int>(candidate);
                return 0;
            }
            ::sys_close(handle);
            return error;
        }
    }

    ::sys_close(handle);
    return EMFILE;
}

int duplicate_fd_to(int oldfd, int newfd, int flags) {
#ifndef MLIBC_BUILDING_RTLD
    ScopedLock table_guard{fd_table_lock};
#endif
    if (!valid_slot(oldfd) || !fd_descriptions[oldfd] || !valid_slot(newfd))
        return EBADF;
    if (oldfd == newfd)
        return 0;

    int error = attach_owned_fd(newfd, g_fd_table.entries[oldfd], flags);
    if (error)
        return error;
    fd_flags[newfd] = (flags & O_CLOEXEC) ? FD_CLOEXEC : 0;
    g_fd_dir_offsets[newfd] = g_fd_dir_offsets[oldfd];
    return 0;
}

int duplicate_fd_from(int oldfd, int minimum, int flags, int *newfd) {
#ifndef MLIBC_BUILDING_RTLD
    ScopedLock table_guard{fd_table_lock};
#endif
    if (!valid_slot(oldfd) || !fd_descriptions[oldfd])
        return EBADF;
    if (!valid_slot(minimum))
        return EINVAL;

    for (size_t candidate = minimum; candidate < g_fd_table.capacity; ++candidate) {
        if (!g_fd_table.entries[candidate]) {
            const int fd = static_cast<int>(candidate);
            int error = duplicate_fd_to(oldfd, fd, flags);
            if (!error)
                *newfd = fd;
            return error;
        }
    }

    return EMFILE;
}

int Sysdeps<Fcntl>::operator()(int fd, int request, va_list args, int *result) {
    ensure_handles();
    if (!valid_slot(fd) || !fd_descriptions[fd])
        return EBADF;

    *result = 0;
    auto &description = *fd_descriptions[fd];
    switch (request) {
        case F_GETFD:
            *result = fd_flags[fd];
            return 0;
        case F_SETFD:
            fd_flags[fd] = va_arg(args, int) & FD_CLOEXEC;
            return 0;
        case F_DUPFD:
        case F_DUPFD_CLOEXEC:
            return duplicate_fd_from(fd, va_arg(args, int),
                    request == F_DUPFD_CLOEXEC ? O_CLOEXEC : 0, result);
        case F_GETFL:
            *result = description.status_flags;
            return 0;
        case F_SETFL: {
            const int requested = va_arg(args, int);
            if (requested & ~(O_ACCMODE | O_NONBLOCK))
                return ENOTSUP;

            const int nonblocking = requested & O_NONBLOCK;
            if (nonblocking == (description.status_flags & O_NONBLOCK))
                return 0;

            // This backend treats nonblocking as a status flag on regular files.
            // Inherited stream handles carry no authority to change their mode.
            struct stat st{};
            int error = stat_handle(description.handle, &st);
            if (error && error != ENOTSUP)
                return error;
            if (error || !S_ISREG(st.st_mode))
                return ENOTSUP;

            description.status_flags = (description.status_flags & O_ACCMODE) | nonblocking;
            return 0;
        }
        default:
            return EINVAL;
    }
}

int resolve_path_from(const char *path, HandleID start, AccessRights rights, HandleID *handle) {
    if (!handle)
        return EINVAL;

    *handle = 0;

    if (!path || *path == '\0')
        return ENOENT;

    DirectoryOp op{};
    op.tag = DirectoryOp::Tag::DirectoryOp_Resolve;
    op.resolve.start = start;
    op.resolve.path_ptr = reinterpret_cast<uintptr_t>(path);
    op.resolve.path_len = strlen(path);
    op.resolve.rights = rights;

    Invocation invocation{};
    invocation.tag = Invocation::Tag::Invocation_Directory;
    invocation.directory._0 = op;

    SyscallResult result = ::sys_invoke(g_root_handle, &invocation);
    if (result.error != SysError::Success)
        return map_error(result.error);

    *handle = result.value;
    return 0;
}

int request_service(const char *path, CapabilityID capability, AccessRights rights, HandleID *out) {
    HandleID broker;
    int error = resolve_path(path, AccessRights::READ, &broker);
    if (error)
        return error;

    BrokerOp broker_op{};
    broker_op.tag = BrokerOp::Tag::BrokerOp_Request;
    broker_op.request.capability = capability;
    broker_op.request.requested_rights = rights;

    Invocation invocation{};
    invocation.tag = Invocation::Tag::Invocation_Broker;
    invocation.broker._0 = broker_op;

    SyscallResult result = ::sys_invoke(broker, &invocation);
    ::sys_close(broker);

    if (result.error != SysError::Success)
        return map_error(result.error);

    *out = result.value;
    return 0;
}

int create_socket_pair(HandleID *read_end, HandleID *write_end) {
    HandleID factory = 0;
    const HandleID inherited = find_capability(CAP_SOCKFAC);
    factory = inherited;
    int error = inherited ? 0 : request_service("/System/Services/Socket", CAP_SOCKFAC, AccessRights::CREATE, &factory);
    if (error)
        return error;

    SocketOp socket_op{};
    socket_op.tag = SocketOp::Tag::SocketOp_Create;
    socket_op.create.sourceproc = g_self_handle;
    socket_op.create.sinkproc = g_self_handle;

    Invocation invocation{};
    invocation.tag = Invocation::Tag::Invocation_Socket;
    invocation.socket._0 = socket_op;

    SyscallResult result = ::sys_invoke(factory, &invocation);

    if (!inherited)
        ::sys_close(factory);

    if (result.error != SysError::Success)
        return map_error(result.error);

    *read_end = result.value & 0xFFFFFFFFu;
    *write_end = result.value >> 32;
    return 0;
}

int stat_handle(HandleID handle, struct stat *statbuf) {
    FileStat native_stat{};

    FileOp file_op{};
    file_op.tag = FileOp::Tag::FileOp_Stat;
    file_op.stat.stat_ptr = reinterpret_cast<uintptr_t>(&native_stat);

    Invocation invocation{};
    invocation.tag = Invocation::Tag::Invocation_File;
    invocation.file._0 = file_op;

    SyscallResult result = ::sys_invoke(handle, &invocation);
    if (result.error != SysError::Success)
        return map_error(result.error);

    memset(statbuf, 0, sizeof(*statbuf));
    statbuf->st_dev = native_stat.device;
    statbuf->st_ino = native_stat.inode;
    statbuf->st_nlink = native_stat.nlink;
    statbuf->st_mode = native_stat.mode;
    statbuf->st_uid = native_stat.user;
    statbuf->st_gid = native_stat._group;
    statbuf->st_rdev = 0;
    statbuf->st_size = native_stat.size;
    statbuf->st_blksize = native_stat.block_size;
    statbuf->st_blocks = native_stat.blocks;
    statbuf->st_atim.tv_sec = native_stat.atime_sec;
    statbuf->st_atim.tv_nsec = native_stat.atime_nsec;
    statbuf->st_mtim.tv_sec = native_stat.mtime_sec;
    statbuf->st_mtim.tv_nsec = native_stat.mtime_nsec;
    statbuf->st_ctim.tv_sec = native_stat.ctime_sec;
    statbuf->st_ctim.tv_nsec = native_stat.ctime_nsec;

    if ((statbuf->st_mode & S_IFMT) == 0) {
        switch (static_cast<ObjectType>(native_stat.object_type)) {
            case ObjectType::Directory:
                statbuf->st_mode |= S_IFDIR;
                break;
            case ObjectType::File:
                statbuf->st_mode |= S_IFREG;
                break;
            default:
                break;
        }
    }

    return 0;
}

int read_exact_handle(HandleID handle, void *buffer, size_t size, bool *eof) {
    *eof = false;
    size_t total = 0;

    while (total < size) {
        FileOp file_op{};
        file_op.tag = FileOp::Tag::FileOp_Read;
        file_op.read.offset = static_cast<uintptr_t>(-1);
        file_op.read.buffer_ptr = reinterpret_cast<uintptr_t>(buffer) + total;
        file_op.read.len = size - total;

        Invocation invocation{};
        invocation.tag = Invocation::Tag::Invocation_File;
        invocation.file._0 = file_op;

        SyscallResult result = ::sys_invoke(handle, &invocation);
        if (result.error != SysError::Success)
            return map_error(result.error);
        if (result.value == 0) {
            *eof = total == 0;
            return total == 0 ? 0 : EIO;
        }

        total += result.value;
    }

    return 0;
}

int resolve_path(const char *path, AccessRights rights, HandleID *handle) {
    return resolve_path_from(path, g_cwd_handle, rights, handle);
}

int resolve_parent(const char *path, AccessRights rights, HandleID *parent, const char **name, char *storage, size_t storage_size) {
    size_t length = strlen(path);
    if (!length || length >= storage_size)
        return length ? ENAMETOOLONG : EINVAL;

    memcpy(storage, path, length + 1);
    while (length > 1 && storage[length - 1] == '/')
        storage[--length] = '\0';

    char *slash = find_last_char(storage, '/');
    *name = slash ? slash + 1 : storage;
    if (!**name)
        return EINVAL;

    const char *parent_path = ".";
    if (slash == storage)
        parent_path = "/";
    else if (slash) {
        *slash = '\0';
        parent_path = storage;
    }

    return resolve_path(parent_path, rights, parent);
}




} // namespace mlibc
