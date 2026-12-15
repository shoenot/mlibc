#include "sysdeps_shared.hpp"
#ifndef MLIBC_BUILDING_RTLD
#include <mlibc/lock.hpp>
#include <poll.h>
#include "vespertine/pipeline.h"

extern "C" vespertine_status_t vespertine_byte_reader_try_item(
        vespertine_byte_reader_t *, vespertine_packet_t **, vespertine_reader_state_t *);
extern "C" vespertine_status_t vespertine_publish_item(
        uintptr_t, const vespertine_packet_t *, uint8_t);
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
    HandleID cursor_event = 0;
    uint32_t cursor_signals = 0;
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

bool describe_fd(int fd, FdView *out) {
    ScopedLock guard{fd_table_lock};
    if (!valid_slot(fd) || !fd_descriptions[fd])
        return false;
    const auto *description = fd_descriptions[fd];
    *out = {description->handle, description->status_flags, (fd_flags[fd] & FD_CLOEXEC) != 0,
            description->packet_input, description->packet_output};
    return true;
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
        if (description->cursor_event)
            ::sys_close(description->cursor_event);
#endif
    }

    --description->refs;
    return 0;
}

#ifndef MLIBC_BUILDING_RTLD

// a null result with error == 0 means an ordinary descriptor
static OpenDescription *pin_pipeline(int fd, bool writing, int &error, bool *nonblocking = nullptr) {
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

    if (nonblocking)
        *nonblocking = description->status_flags & O_NONBLOCK;
    ++description->refs;
    return description;
}

static void unpin_pipeline(OpenDescription *description, int &error) {
    ScopedLock guard{fd_table_lock};
    int close_error = release_description(description);
    if (!error)
        error = close_error;
}

void pin_poll_fd(int fd, PollFdState &state) {
    ScopedLock guard{fd_table_lock};
    state = {};
    if (!valid_slot(fd) || !fd_descriptions[fd])
        return;

    auto *description = fd_descriptions[fd];
    state.handle = description->handle;
    state.input = description->packet_input;
    state.output = description->packet_output;
    if (state.input || state.output) {
        ++description->refs;
        state.description = description;
    }
}

void unpin_poll_fd(const PollFdState &state) {
    if (state.description) {
        int error = 0;
        unpin_pipeline(state.description, error);
    }
}

// Called under the input lock, before another alias can observe the cursor.
static int publish_cursor_state(OpenDescription &description, vespertine_reader_state_t state) {
    uint32_t signals = cursor_empty;
    if (state == VESPERTINE_READER_READABLE)
        signals = cursor_readable;
    else if (state == VESPERTINE_READER_ERROR)
        signals = cursor_error;
    if (description.cursor_signals == signals)
        return 0;

    Invocation inv{};
    inv.tag = Invocation::Tag::Invocation_SetEvent;
    inv.set_event.signals = signals;
    auto result = sys_invoke(description.cursor_event, &inv);
    if (result.error == SysError::Success)
        description.cursor_signals = signals;
    return map_error(result.error);
}

static int ensure_packet_input(OpenDescription &description) {
    if (!description.reader) {
        auto status = vespertine_byte_reader_create(description.handle, &description.reader);
        if (status != VESPERTINE_OK)
            return map_error(static_cast<SysError>(status));
    }
    if (!description.cursor_event) {
        Invocation inv{};
        inv.tag = Invocation::Tag::Invocation_Local;
        inv.local._0.tag = LocalOp::Tag::LocalOp_CreateEvent;
        auto result = sys_invoke(HANDLE_LOCAL, &inv);
        if (result.error != SysError::Success)
            return map_error(result.error);
        description.cursor_event = result.value;
    }
    return 0;
}

int probe_poll_input(OpenDescription *description, HandleID &wake, short &events, bool &retry) {
    ScopedLock guard{input_locks[description - descriptions]};
    if (int error = ensure_packet_input(*description))
        return error;

    size_t received = 0;
    vespertine_reader_state_t state{};
    auto status = vespertine_byte_reader_try(description->reader, nullptr, 0, &received, &state);
    if (int error = publish_cursor_state(*description, state))
        return error;

    wake = description->cursor_event;
    retry = state == VESPERTINE_READER_RETRY;
    if (status == VESPERTINE_OK)
        events = POLLIN | POLLRDNORM;
    else if (status == static_cast<vespertine_status_t>(SysError::WouldBlock))
        events = 0;
    else
        events = POLLERR;
    return 0;
}

template<typename TryRead>
static int read_packet_input(OpenDescription &description, bool nonblocking, TryRead try_read) {
    bool retried_immediately = false;
    for (;;) {
        WaitItem waits[2]{};
        bool retry;
        {
            ScopedLock guard{input_locks[&description - descriptions]};
            if (int error = ensure_packet_input(description))
                return error;

            vespertine_reader_state_t state{};
            bool consumed = false;
            auto status = try_read(description.reader, state, consumed);
            int error = map_error(static_cast<SysError>(status));
            int wake_error = publish_cursor_state(description, state);
            if (!consumed && (!error || error == EAGAIN) && wake_error)
                return wake_error;
            if (error != EAGAIN)
                return error;

            waits[0].handle = description.handle;
            waits[0].signal = Signal::READABLE | Signal::PEER_CLOSED;
            waits[1].handle = description.cursor_event;
            waits[1].signal = cursor_readable | cursor_error;
            retry = state == VESPERTINE_READER_RETRY;
        }
        if (nonblocking) {
            if (!retry || retried_immediately)
                return EAGAIN;
            retried_immediately = true;
        }
        if (retry)
            continue;
        if (int error = wait_poll_handles(waits, 2, false, 0))
            return error;
    }
}

bool pipeline_read(int fd, void *buf, size_t count, ssize_t *bytes_read, int &error) {
    bool nonblocking = false;
    auto *description = pin_pipeline(fd, false, error, &nonblocking);
    if (!description)
        return error != 0;

    *bytes_read = 0;
    if (count && !buf) {
        error = EFAULT;
    } else if (count) {
        error = read_packet_input(*description, nonblocking,
                [&](auto *reader, auto &state, bool &consumed) {
            size_t received = 0;
            auto status = vespertine_byte_reader_try(reader,
                    static_cast<uint8_t *>(buf), count, &received, &state);
            *bytes_read = static_cast<ssize_t>(received);
            consumed = received != 0;
            return status;
        });
    }

    unpin_pipeline(description, error);
    return true;
}

extern "C" int vespertine_packet_read(int fd, vespertine_packet_t **out) {
    if (!out)
        return EFAULT;
    *out = nullptr;
    ensure_handles();

    int error;
    bool nonblocking;
    auto *description = pin_pipeline(fd, false, error, &nonblocking);
    if (!description)
        return error ? error : ENOTSUP;

    error = read_packet_input(*description, nonblocking,
            [&](auto *reader, auto &state, bool &consumed) {
        auto status = vespertine_byte_reader_try_item(reader, out, &state);
        consumed = *out != nullptr;
        return status;
    });
    unpin_pipeline(description, error);
    if (error && *out) {
        vespertine_packet_destroy(*out);
        *out = nullptr;
    }
    return error;
}

extern "C" int vespertine_packet_write(int fd, const vespertine_packet_t *packet) {
    if (!packet)
        return EFAULT;
    ensure_handles();

    int error;
    bool nonblocking;
    auto *description = pin_pipeline(fd, true, error, &nonblocking);
    if (!description)
        return error ? error : ENOTSUP;

    auto status = vespertine_publish_item(description->handle, packet, nonblocking);
    error = map_error(static_cast<SysError>(status));
    unpin_pipeline(description, error);
    return error;
}

bool pipeline_write(int fd, const void *buf, size_t count,
                    ssize_t *bytes_written, int &error) {
    bool nonblocking = false;
    auto *description = pin_pipeline(fd, true, error, &nonblocking);
    if (!description)
        return error != 0;

    *bytes_written = 0;
    if (count) {
        size_t accepted = 0;
        auto status = vespertine_publish_bytes(
                description->handle, static_cast<const uint8_t *>(buf),
                count, nonblocking, &accepted);
        error = map_error(static_cast<SysError>(status));
        *bytes_written = static_cast<ssize_t>(accepted);
    }

    unpin_pipeline(description, error);
    return true;
}

#endif

#ifndef MLIBC_BUILDING_RTLD

// Each vfork parent's fd table while its child runs. The saved copy holds its own reference
// to every description, so the child closing an fd it inherited never closes the handle.
static HandleID vfork_entries[VFORK_DEPTH_MAX][STATIC_FD_BOOTSTRAP_CAP];
static OpenDescription *vfork_descriptions[VFORK_DEPTH_MAX][STATIC_FD_BOOTSTRAP_CAP];
static int vfork_fd_flags[VFORK_DEPTH_MAX][STATIC_FD_BOOTSTRAP_CAP];
static size_t vfork_dir_offsets[VFORK_DEPTH_MAX][STATIC_FD_BOOTSTRAP_CAP];

void vfork_save_fds(size_t level) {
    // Held until vfork_restore_fds: other threads' fd changes wait for the parent, where
    // they belong, instead of landing in the child's table and being thrown away. The
    // lock is recursive, so a nested child takes it again.
    fd_table_lock.lock();
    __ensure(g_fd_table.capacity == STATIC_FD_BOOTSTRAP_CAP);
    __ensure(level < VFORK_DEPTH_MAX);

    for (size_t fd = 0; fd < STATIC_FD_BOOTSTRAP_CAP; fd++) {
        vfork_entries[level][fd] = g_fd_table.entries[fd];
        vfork_descriptions[level][fd] = fd_descriptions[fd];
        vfork_fd_flags[level][fd] = fd_flags[fd];
        vfork_dir_offsets[level][fd] = g_fd_dir_offsets[fd];
        if (fd_descriptions[fd])
            ++fd_descriptions[fd]->refs;
    }
}

void vfork_restore_fds(size_t level) {
    // Drops the child's references. Descriptions only the child opened close here; a
    // spawned program holds its own copies of whatever it inherited.
    for (size_t fd = 0; fd < STATIC_FD_BOOTSTRAP_CAP; fd++) {
        if (fd_descriptions[fd])
            close_fd_slot(static_cast<int>(fd));
    }

    for (size_t fd = 0; fd < STATIC_FD_BOOTSTRAP_CAP; fd++) {
        g_fd_table.entries[fd] = vfork_entries[level][fd];
        fd_descriptions[fd] = vfork_descriptions[level][fd];
        fd_flags[fd] = vfork_fd_flags[level][fd];
        g_fd_dir_offsets[fd] = vfork_dir_offsets[level][fd];
    }

    fd_table_lock.unlock();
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
    for (size_t candidate = 0; candidate < g_fd_table.capacity; candidate++) {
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
#ifndef MLIBC_BUILDING_RTLD
    ScopedLock guard{fd_table_lock};
#endif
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
            if (requested & ~(O_ACCMODE | O_NONBLOCK | O_APPEND))
                return ENOTSUP;

            const int nonblocking = requested & O_NONBLOCK;
            const int append = requested & O_APPEND;
            const bool nonblocking_changed = nonblocking != (description.status_flags & O_NONBLOCK);
            const bool append_changed = append != (description.status_flags & O_APPEND);
            if (!nonblocking_changed && !append_changed)
                return 0;

            bool pipeline = false;
#ifndef MLIBC_BUILDING_RTLD
            pipeline = description.packet_input || description.packet_output;
#endif

            if (!pipeline) {
               if (nonblocking_changed) {
                    struct stat st{};
                    int error = stat_handle(description.handle, &st);
                    if (error && error != ENOTSUP)
                        return error;
                    if (error || !is_plain_file(st))
                        return ENOTSUP;
                }

                if (append_changed) {
                    if (int error = set_append(description.handle, append != 0))
                        return error;
                }
            }

            description.status_flags = (description.status_flags & O_ACCMODE) | nonblocking | append;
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

int create_socket_pair(HandleID *read_end, HandleID *write_end) {
    Invocation invocation{};
    invocation.tag = Invocation::Tag::Invocation_Local;
    invocation.local._0.tag = LocalOp::Tag::LocalOp_CreateSocketPair;

    SyscallResult result = ::sys_invoke(HANDLE_LOCAL, &invocation);
    if (result.error != SysError::Success)
        return map_error(result.error);

    *read_end = result.value & 0xFFFFFFFFu;
    *write_end = result.value >> 32;
    return 0;
}

int set_append(HandleID handle, bool enabled) {
    Invocation invocation{};
    invocation.tag = Invocation::Tag::Invocation_File;
    invocation.file._0.tag = FileOp::Tag::FileOp_SetAppend;
    invocation.file._0.set_append.enabled = enabled;
    return map_error(::sys_invoke(handle, &invocation).error);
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
            case ObjectType::Device:
                statbuf->st_mode |= S_IFCHR;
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

int resolve_parent(const char *path, HandleID start, AccessRights rights, HandleID *parent, const char **name, char *storage, size_t storage_size) {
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

    return resolve_path_from(parent_path, start, rights, parent);
}




#ifndef MLIBC_BUILDING_RTLD
// A pipe is a packet pipe with both ends marked as pipelines: bytes travel as byte
// packets, the same as on a launch's std channels, so it can be handed to a child.
int Sysdeps<Pipe>::operator()(int *fds, int flags) {
    ensure_handles();
    if (flags & ~(O_CLOEXEC | O_NONBLOCK))
        return EINVAL;

    Invocation invocation{};
    invocation.tag = Invocation::Tag::Invocation_Local;
    invocation.local._0.tag = LocalOp::Tag::LocalOp_CreatePacketPipe;
    SyscallResult result = ::sys_invoke(HANDLE_LOCAL, &invocation);
    if (result.error != SysError::Success)
        return map_error(result.error);

    const HandleID read_end = result.value & 0xFFFFFFFFu;
    const HandleID write_end = result.value >> 32;

    // install_fd closes the handle it was given when it fails
    if (int error = install_fd(read_end, &fds[0], O_RDONLY | flags)) {
        ::sys_close(write_end);
        return error;
    }
    if (int error = install_fd(write_end, &fds[1], O_WRONLY | flags)) {
        close_fd_slot(fds[0]);
        return error;
    }
    mark_pipeline_input(fds[0]);
    mark_pipeline_output(fds[1]);
    return 0;
}
#endif

} // namespace mlibc
