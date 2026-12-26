#include "sysdeps_shared.hpp"
#include "directory_stream.hpp"
#include <frg/vector.hpp>
#include <mlibc/allocator.hpp>
#include <unistd.h>
#include <stdint.h>
#include <sys/statvfs.h>
#include <sys/uio.h>
#include <sys/file.h>
#include <limits.h>

namespace mlibc {

static int fd_handle(int fd, HandleID *handle) {
    if (fd < 0 || static_cast<size_t>(fd) >= g_fd_table.capacity || !g_fd_table.entries[fd])
        return EBADF;
    *handle = g_fd_table.entries[fd];
    return 0;
}

static int path_start(int dirfd, const char *path, HandleID *start) {
    if (!path)
        return EFAULT;
    if (!*path)
        return ENOENT;
    if (*path == '/' || dirfd == AT_FDCWD) {
        *start = g_cwd_handle;
        return 0;
    }

    int error = fd_handle(dirfd, start);
    if (error)
        return error;
    struct stat st{};
    error = stat_handle(*start, &st);
    if (error)
        return error;
    return S_ISDIR(st.st_mode) ? 0 : ENOTDIR;
}

static int open_path(HandleID start, const char *path, AccessRights rights, AccessRights optional,
        bool directory_ok, HandleID *handle) {
    const uint8_t accept = directory_ok ? ACCEPT_ANY : static_cast<uint8_t>(ACCEPT_ANY & ~ACCEPT_DIRECTORY);
    Invocation inv{};
    inv.tag = Invocation::Tag::Invocation_Directory;
    inv.directory._0.tag = DirectoryOp::Tag::DirectoryOp_OpenAny;
    inv.directory._0.open_any = {
        start, reinterpret_cast<uintptr_t>(path), strlen(path), accept,
        rights, optional,
        AccessRights_LIST | AccessRights_TRAVERSE, AccessRights(0),
    };
    SyscallResult result = ::sys_invoke(g_root_handle, &inv);
    // no descendant rights are asked for on objects, so the mask is the only TypeMismatch left
    if (result.error == SysError_TypeMismatch && !directory_ok)
        return EISDIR;
    if (result.error != SysError_Success)
        return map_error(result.error);
    *handle = result.value;
    return 0;
}

// Creates and removals go through the namespace by path rather than through a parent
// directory handle: a create slot or a synthetic directory has no parent to act on.
static int edit_path(HandleID start, const char *path, PathOp edit, HandleID *created) {
    Invocation inv{};
    inv.tag = Invocation::Tag::Invocation_Directory;
    inv.directory._0.tag = DirectoryOp::Tag::DirectoryOp_EditPath;
    inv.directory._0.edit_path = {start, reinterpret_cast<uintptr_t>(path), strlen(path), edit};

    SyscallResult result = ::sys_invoke(g_root_handle, &inv);
    if (result.error != SysError_Success) {
        const bool creating = edit == PathOp_CreateFile || edit == PathOp_CreateDirectory;
        return creating && result.error == SysError_AlreadyExists ? EEXIST : map_error(result.error);
    }

    if (created)
        *created = result.value;
    else if (result.value)
        ::sys_close(result.value);
    return 0;
}

int Sysdeps<Write>::operator()(int fd, const void *buf, size_t count, ssize_t *bytes_written) {
#ifndef MLIBC_BUILDING_RTLD
    ensure_handles();
    int error;
    if (pipeline_write(fd, buf, count, bytes_written, error))
        return error;
#endif
    if (fd < 0 || (size_t)fd >= g_fd_table.capacity) return EBADF;
    HandleID handle = g_fd_table.entries[fd];
    if (handle == 0) return EBADF;

    size_t total = 0;
    while (total < count) {
        const char *chunk = static_cast<const char *>(buf) + total;
        SyscallResult res = sys_write(handle, CURSOR, chunk, count - total);
        if (res.error == SysError_InvalidArgument || res.error == SysError_UnsupportedOperation)
            res = sys_write(handle, 0, chunk, count - total);

        if (res.error != SysError_Success) {
            if (total != 0) break;
            return map_error(res.error);
        }
        if (res.value == 0) break;
        total += res.value;
    }

    *bytes_written = total;
    return 0;
}

int Sysdeps<Read>::operator()(int fd, void *buf, size_t count, ssize_t *bytes_read) {
#ifndef MLIBC_BUILDING_RTLD
    ensure_handles();
    int error;
    if (pipeline_read(fd, buf, count, bytes_read, error))
        return error;
#endif
    if (fd < 0 || (size_t)fd >= g_fd_table.capacity) return EBADF;
    HandleID handle = g_fd_table.entries[fd];
    if (handle == 0) return EBADF;

    SyscallResult res = sys_read(handle, CURSOR, buf, count);
    if (res.error == SysError_InvalidArgument || res.error == SysError_UnsupportedOperation)
        res = sys_read(handle, 0, buf, count);

    if (res.error != SysError_Success) return map_error(res.error);

    *bytes_read = res.value;
    return 0;
}

int Sysdeps<Stat>::operator()(fsfd_target fsfdt, int fd, const char *path, int flags, struct stat *statbuf) {
    ensure_handles();

    if (!statbuf)
        return EINVAL;

    if (flags & ~(AT_EMPTY_PATH | AT_SYMLINK_NOFOLLOW))
        return EINVAL;

    HandleID handle = 0;
    bool close_handle = false;

#ifndef MLIBC_BUILDING_RTLD
    const bool stat_fd = fsfdt == fsfd_target::fd
        || (fsfdt == fsfd_target::fd_path
            && (flags & AT_EMPTY_PATH)
            && (!path || !*path));

    if (stat_fd && pipeline_stat(fd, statbuf))
        return 0;
#endif

    switch (fsfdt) {
        case fsfd_target::fd:
            if (fd < 0 || static_cast<size_t>(fd) >= g_fd_table.capacity)
                return EBADF;
            handle = g_fd_table.entries[fd];
            if (!handle)
                return EBADF;
            break;
        case fsfd_target::path:
            if (!path || !*path)
                return ENOENT;
            {
                int error = resolve_path(path, AccessRights(0), &handle);
                if (error)
                    return error;
            }
            close_handle = true;
            break;
        case fsfd_target::fd_path:
            if ((flags & AT_EMPTY_PATH) && (!path || !*path)) {
                if (fd < 0 || static_cast<size_t>(fd) >= g_fd_table.capacity)
                    return EBADF;
                handle = g_fd_table.entries[fd];
                if (!handle)
                    return EBADF;
            } else {
                if (!path || !*path)
                    return ENOENT;

                HandleID start = g_cwd_handle;
                if (fd != AT_FDCWD) {
                    if (fd < 0 || static_cast<size_t>(fd) >= g_fd_table.capacity)
                        return EBADF;
                    start = g_fd_table.entries[fd];
                    if (!start)
                        return EBADF;
                }

                int error = resolve_path_from(path, start, AccessRights(0), &handle);
                if (error)
                    return error;
                close_handle = true;
            }
            break;
        default:
            return EINVAL;
    }


    int error = stat_handle(handle, statbuf);
    if (close_handle)
        ::sys_close(handle);
    return error;
}

int Sysdeps<OpenDir>::operator()(const char *path, int *handle) {
    ensure_handles();

    if (!path || !*path || !handle)
        return EINVAL;

    HandleID dir;
    int error = resolve_path(path, AccessRights_LIST | AccessRights_TRAVERSE, &dir);
    if (error)
        return error;

    struct stat statbuf{};
    error = stat_handle(dir, &statbuf);
    if (error) {
        ::sys_close(dir);
        return error;
    }

    if (!S_ISDIR(statbuf.st_mode)) {
        ::sys_close(dir);
        return ENOTDIR;
    }

    return install_fd(dir, handle);
}

int Sysdeps<ReadEntries>::operator()(int fd, void *buffer, size_t max_size, size_t *bytes_read) {
    ensure_handles();

    if (!buffer || !bytes_read)
        return EINVAL;

    *bytes_read = 0;

    if (fd < 0 || static_cast<size_t>(fd) >= g_fd_table.capacity)
        return EBADF;

    HandleID dir = g_fd_table.entries[fd];
    if (!dir)
        return EBADF;

    struct stat statbuf{};
    int error = stat_handle(dir, &statbuf);
    if (error)
        return error;
    if (!S_ISDIR(statbuf.st_mode))
        return ENOTDIR;

    HandleID read_end = 0;
    HandleID write_end = 0;
    error = create_socket_pair(&read_end, &write_end);
    if (error)
        return error;

    DirectoryOp dir_op{};
    dir_op.tag = DirectoryOp::Tag::DirectoryOp_List;
    constexpr uint32_t request_id = 1;
    size_t cursor = g_fd_dir_offsets[fd];
    dir_op.list.offset = cursor;
    dir_op.list.request_id = request_id;
    dir_op.list.sink = write_end;

    Invocation invocation{};
    invocation.tag = Invocation::Tag::Invocation_Directory;
    invocation.directory._0 = dir_op;

    SyscallResult result = ::sys_invoke(dir, &invocation);
    ::sys_close(write_end);

    if (result.error != SysError_Success) {
        ::sys_close(read_end);
        return map_error(result.error);
    }

    size_t emitted = 0;
    directory_stream::Schema schema;
#ifdef MLIBC_BUILDING_RTLD
    frg::vector<uint8_t, LdsoAllocator> payload{getLdsoAllocator()};
#else
    frg::vector<uint8_t, MemoryAllocator> payload{getAllocator()};
#endif
    auto read_exact = [read_end](void *data, size_t size) -> int {
        bool eof = false;
        int error = read_exact_handle(read_end, data, size, &eof);
        return error ? error : (eof ? EIO : 0);
    };
    for (;;) {
        uint16_t kind;
        error = directory_stream::read_packet(payload, kind, read_exact);
        if (error)
            break;

        directory_stream::Cursor body{payload.data(), payload.size()};
        if (kind == directory_stream::description) {
            if (!schema.declare(body)) {
                error = EIO;
                break;
            }
            continue;
        }
        uint32_t id;
        if (!body.integer(id) || id != request_id) {
            error = EIO;
            break;
        }
        if (kind == directory_stream::reply) {
            uint32_t status;
            if (!body.integer(status) || (!status && body.remaining))
                error = EIO;
            else if (status)
                error = map_error(static_cast<SysError>(status));
            break;
        }
        directory_stream::Entry native_entry{};
        if (kind != directory_stream::item || !schema.decode(body, native_entry)) {
            error = EIO;
            break;
        }

        size_t name_len = native_entry.name.size;
        if (name_len >= sizeof(((struct dirent *)nullptr)->d_name)) {
            error = EIO;
            break;
        }
        bool contains_nul = false;
        for (size_t i = 0; i < name_len; ++i) {
            if (native_entry.name.data[i] == 0) {
                contains_nul = true;
                break;
            }
        }
        if (contains_nul) {
            error = EIO;
            break;
        }
        size_t reclen = offsetof(struct dirent, d_name) + name_len + 1;
        size_t align = alignof(struct dirent);
        reclen = (reclen + align - 1) & ~(align - 1);

        if (reclen > max_size - emitted) {
            if (!emitted)
                error = EINVAL;
            break;
        }

        auto *entry = reinterpret_cast<struct dirent *>(static_cast<char *>(buffer) + emitted);
        memset(entry, 0, reclen);
        entry->d_ino = cursor + 1;
        entry->d_off = cursor + 1;
        entry->d_reclen = reclen;

        switch (native_entry.kind) {
            case 1:
                entry->d_type = DT_DIR;
                break;
            case 2:
                entry->d_type = DT_REG;
                break;
            default:
                entry->d_type = DT_UNKNOWN;
                break;
        }

        memcpy(entry->d_name, native_entry.name.data, name_len);
        entry->d_name[name_len] = '\0';

        emitted += reclen;
        cursor++;

    }

    ::sys_close(read_end);
    if (error)
        return error;
    g_fd_dir_offsets[fd] = cursor;
    *bytes_read = emitted;
    return 0;
}

int Sysdeps<Seek>::operator()(int fd, off_t offset, int whence, off_t *new_offset) {
    if (fd < 0 || (size_t)fd >= g_fd_table.capacity) return EBADF;
    HandleID handle = g_fd_table.entries[fd];
    if (handle == 0) return EBADF;

    if (whence != SEEK_SET && whence != SEEK_CUR && whence != SEEK_END)
        return EINVAL;

    FileOp::FileOp_Seek_Body seek_body{};
    seek_body.offset = offset;
    seek_body.whence = static_cast<uint8_t>(whence);

    FileOp file_op;
    file_op.tag = FileOp::Tag::FileOp_Seek;
    file_op.seek = seek_body;

    Invocation inv;
    inv.tag = Invocation::Tag::Invocation_File;
    inv.file._0 = file_op;

    SyscallResult res = sys_invoke(handle, &inv);
    if (res.error == SysError_UnsupportedOperation) {
        if (whence != SEEK_SET || offset < 0)
            return ESPIPE;

        struct stat st{};
        int error = stat_handle(handle, &st);
        if (error == ENOTSUP)
            return ESPIPE;
        if (error)
            return error;
        if (!S_ISDIR(st.st_mode))
            return ESPIPE;

        g_fd_dir_offsets[fd] = static_cast<size_t>(offset);
        if (new_offset)
            *new_offset = offset;
        return 0;
    }
    if (res.error != SysError_Success) return map_error(res.error);

    if (new_offset) {
        *new_offset = res.value;
    }
    return 0;
}

int Sysdeps<Dup>::operator()(int fd, int flags, int *newfd) {
    if (!newfd)
        return EINVAL;
    if (flags & ~O_CLOEXEC)
        return EINVAL;
    ensure_handles();
    return duplicate_fd_from(fd, 0, flags, newfd);
}

int Sysdeps<Dup2>::operator()(int fd, int flags, int newfd) {
    if (flags & ~O_CLOEXEC)
        return EINVAL;
    ensure_handles();
    return duplicate_fd_to(fd, newfd, flags);
}

int Sysdeps<Close>::operator()(int fd) {
    return close_fd_slot(fd);
}

// Mode bits are a label for POSIX tools; nothing enforces them. A new file gets the
// requested mode less the umask, as far as the label can hold it (owner and other).
// Best effort: setting it needs MUTATE on the new handle, which the parent may not grant.
static void label_created(HandleID handle, mode_t mode) {
    Invocation invocation{};
    invocation.tag = Invocation::Tag::Invocation_File;
    invocation.file._0.tag = FileOp::Tag::FileOp_ChangePermissions;
    invocation.file._0.change_permissions.new_ = static_cast<uint16_t>(mode & ~g_umask & 0707);
    (void)::sys_invoke(handle, &invocation);
}

static int open_existing(HandleID start, const char *path, int flags, HandleID *handle) {
    if (flags & O_DIRECTORY)
        return resolve_path_from(path, start, AccessRights_LIST | AccessRights_TRAVERSE, handle);

    const int access = flags & O_ACCMODE;
    AccessRights required = AccessRights_READ;
    if (access == O_WRONLY)
        required = AccessRights_WRITE;
    else if (access == O_RDWR)
        required = AccessRights_READ | AccessRights_WRITE;

    AccessRights optional = AccessRights_MUTATE;
    if (access == O_RDONLY)
        optional = optional | AccessRights_EXECUTE;

    const bool directory_ok = access == O_RDONLY && !(flags & (O_CREAT | O_TRUNC));
    return open_path(start, path, required, optional, directory_ok, handle);
}

static int create_at(HandleID start, const char *path, mode_t mode, HandleID *handle) {
    if (int error = edit_path(start, path, PathOp_CreateFile, handle))
        return error;
    label_created(*handle, mode);
    return 0;
}

int Sysdeps<Open>::operator()(const char *path, int flags, mode_t mode, int *fd) {
    return sysdep<Openat>(AT_FDCWD, path, flags, mode, fd);
}

int Sysdeps<Openat>::operator()(int dirfd, const char *path, int flags, mode_t mode, int *fd) {
    ensure_handles();
    if (!fd)
        return EINVAL;

    HandleID start;
    if (int error = path_start(dirfd, path, &start))
        return error;

    HandleID file_handle;
    int error;
    if ((flags & O_CREAT) && (flags & O_EXCL)) {
        // Never opens an existing name, so EEXIST wins over EACCES and EISDIR.
        error = create_at(start, path, mode, &file_handle);
    } else {
        error = open_existing(start, path, flags, &file_handle);
        if (error == ENOENT && (flags & O_CREAT)) {
            error = create_at(start, path, mode, &file_handle);
            // Someone else created it in between: open theirs.
            if (error == EEXIST)
                error = open_existing(start, path, flags, &file_handle);
        }
    }
    if (error)
        return error;

    if (flags & O_NONBLOCK) {
        struct stat st{};
        const int error = stat_handle(file_handle, &st);
        if (error || !mlibc::is_plain_file(st)) {
            ::sys_close(file_handle);
            return error ? error : ENOTSUP;
        }
    }

    if (flags & O_TRUNC) {
        int access_mode = flags & O_ACCMODE;
        if (access_mode != O_WRONLY && access_mode != O_RDWR) {
            ::sys_close(file_handle);
            return EINVAL;
        }
    
        SyscallResult result = ::sys_set_size(file_handle, 0);
        if (result.error != SysError_Success) {
            ::sys_close(file_handle);
            return map_error(result.error);
        }
    }
    
    if (flags & O_APPEND) {
        if (int error = set_append(file_handle, true)) {
            ::sys_close(file_handle);
            return error;
        }
    }

    return install_fd(file_handle, fd, flags);
}

int Sysdeps<Mkdir>::operator()(const char *path, mode_t mode) {
    return sysdep<Mkdirat>(AT_FDCWD, path, mode);
}

int Sysdeps<Mkdirat>::operator()(int dirfd, const char *path, mode_t mode) {
    // dirs keep the filesystem's default label, vespertine doesn't do modes
    (void)mode;
    ensure_handles();

    HandleID start;
    int error = path_start(dirfd, path, &start);
    if (error)
        return error;

    return edit_path(start, path, PathOp_CreateDirectory, nullptr);
}

int Sysdeps<Unlinkat>::operator()(int dirfd, const char *path, int flags) {
    if (flags & ~AT_REMOVEDIR)
        return EINVAL;
    ensure_handles();

    HandleID start;
    int error = path_start(dirfd, path, &start);
    if (error)
        return error;

    if (!(flags & AT_REMOVEDIR) && path[strlen(path) - 1] == '/') {
        // Never strip a trailing slash and then unlink a regular file.
        HandleID target;
        error = resolve_path_from(path, start, AccessRights(0), &target);
        if (error)
            return error;
        struct stat st{};
        error = stat_handle(target, &st);
        ::sys_close(target);
        return error ? error : (S_ISDIR(st.st_mode) ? EISDIR : ENOTDIR);
    }

    return edit_path(start, path, (flags & AT_REMOVEDIR) ? PathOp_RemoveDirectory : PathOp_Unlink, nullptr);
}

int Sysdeps<Rmdir>::operator()(const char *path) {
    return sysdep<Unlinkat>(AT_FDCWD, path, AT_REMOVEDIR);
}

int Sysdeps<Rename>::operator()(const char *path, const char *new_path) {
    return sysdep<Renameat>(AT_FDCWD, path, AT_FDCWD, new_path);
}

int Sysdeps<Renameat>::operator()(int olddirfd, const char *old_path,
        int newdirfd, const char *new_path) {
    ensure_handles();

    HandleID old_start, new_start;
    int error = path_start(olddirfd, old_path, &old_start);
    if (error)
        return error;
    error = path_start(newdirfd, new_path, &new_start);
    if (error)
        return error;

    // A path rename takes one starting directory. It covers every case except two
    // relative paths that start from different directories.
    const bool old_relative = *old_path != '/';
    const bool new_relative = *new_path != '/';
    if (!old_relative || !new_relative || old_start == new_start) {
        Invocation inv{};
        inv.tag = Invocation::Tag::Invocation_Directory;
        inv.directory._0.tag = DirectoryOp::Tag::DirectoryOp_RenamePath;
        inv.directory._0.rename_path = {
            old_relative ? old_start : new_start,
            reinterpret_cast<uintptr_t>(old_path), strlen(old_path),
            reinterpret_cast<uintptr_t>(new_path), strlen(new_path),
        };
        return map_error(::sys_invoke(g_root_handle, &inv).error);
    }

    // The by-name rename has no directory-only flag.
    if (old_path[strlen(old_path) - 1] == '/' || new_path[strlen(new_path) - 1] == '/')
        return ENOTSUP;

    char old_storage[4096], new_storage[4096];
    const char *old_name, *new_name;
    HandleID old_parent, new_parent;
    error = resolve_parent(old_path, old_start, AccessRights_REMOVE,
            &old_parent, &old_name, old_storage, sizeof(old_storage));
    if (error)
        return error;

    error = resolve_parent(new_path, new_start, AccessRights_CREATE | AccessRights_REMOVE,
            &new_parent, &new_name, new_storage, sizeof(new_storage));
    if (error == EACCES)
        error = resolve_parent(new_path, new_start, AccessRights_CREATE,
                &new_parent, &new_name, new_storage, sizeof(new_storage));
    if (!error) {
        Invocation inv{};
        inv.tag = Invocation::Tag::Invocation_Directory;
        inv.directory._0.tag = DirectoryOp::Tag::DirectoryOp_Rename;
        inv.directory._0.rename = {
            reinterpret_cast<uintptr_t>(old_name), strlen(old_name), new_parent,
            reinterpret_cast<uintptr_t>(new_name), strlen(new_name),
        };
        error = map_error(::sys_invoke(old_parent, &inv).error);
        ::sys_close(new_parent);
    }
    ::sys_close(old_parent);
    return error;
}

static int metadata_at(int dirfd, const char *path, int flags, const FileOp *op) {
    if (flags & ~(AT_EMPTY_PATH | AT_SYMLINK_NOFOLLOW))
        return EINVAL;
    if (!path)
        return EFAULT;
    ensure_handles();

    HandleID handle;
    const bool by_fd = !*path && (flags & AT_EMPTY_PATH);
    int error;
    if (by_fd) {
        if (dirfd == AT_FDCWD) {
            handle = g_cwd_handle;
            error = 0;
        } else {
            error = fd_handle(dirfd, &handle);
        }
    } else {
        HandleID start;
        error = path_start(dirfd, path, &start);
        if (error)
            return error;
        error = resolve_path_from(path, start, op ? AccessRights_MUTATE : AccessRights(0), &handle);
    }
    if (error)
        return error;

    if (!by_fd && path[strlen(path) - 1] == '/') {
        struct stat st{};
        error = stat_handle(handle, &st);
        if (error || !S_ISDIR(st.st_mode)) {
            ::sys_close(handle);
            return error ? error : ENOTDIR;
        }
    }

    if (op) {
        Invocation inv{};
        inv.tag = Invocation::Tag::Invocation_File;
        inv.file._0 = *op;
        error = map_error(::sys_invoke(handle, &inv).error);
    } else {
        // A no-op chown still validates its target.
        struct stat st{};
        error = stat_handle(handle, &st);
    }
    if (!by_fd)
        ::sys_close(handle);
    return error;
}

int Sysdeps<Chmod>::operator()(const char *path, mode_t mode) {
    return sysdep<Fchmodat>(AT_FDCWD, path, mode, 0);
}

int Sysdeps<Fchmod>::operator()(int fd, mode_t mode) {
    if (fd < 0)
        return EBADF;
    return sysdep<Fchmodat>(fd, "", mode, AT_EMPTY_PATH);
}

int Sysdeps<Fchmodat>::operator()(int dirfd, const char *path, mode_t mode, int flags) {
    if (mode & (S_ISUID | S_ISGID | S_ISVTX))
        return ENOTSUP;

    FileOp op{};
    op.tag = FileOp::Tag::FileOp_ChangePermissions;
    // Vespertine models owner and other permissions.
    op.change_permissions.new_ = static_cast<uint16_t>(mode & 0707);
    return metadata_at(dirfd, path, flags, &op);
}

int Sysdeps<Fchownat>::operator()(int dirfd, const char *path, uid_t owner, gid_t group, int flags) {
    // The kernel exposes group zero and has no group ownership operation.
    if (group != static_cast<gid_t>(-1) && group != 0)
        return ENOTSUP;
    if (owner == static_cast<uid_t>(-1))
        return metadata_at(dirfd, path, flags, nullptr);
    if (owner > UINT16_MAX)
        return EINVAL;

    FileOp op{};
    op.tag = FileOp::Tag::FileOp_ChangeOwner;
    op.change_owner.new_ = static_cast<UserID>(owner);
    return metadata_at(dirfd, path, flags, &op);
}

static_assert(TIME_NOW == UTIME_NOW && TIME_OMIT == UTIME_OMIT);

static int fs_stat_handle(HandleID handle, struct statvfs *out) {
    FsStats fs{};
    if (int error = map_error(::sys_describe(handle, View_FsStats, &fs, sizeof(fs)).error))
        return error;

    *out = {};
    out->f_bsize = fs.block_size;
    out->f_frsize = fs.block_size;
    out->f_blocks = fs.total_blocks;
    out->f_bfree = fs.free_blocks;
    out->f_bavail = fs.available_blocks;
    out->f_files = fs.total_inodes;
    out->f_ffree = fs.free_inodes;
    out->f_favail = fs.free_inodes;
    out->f_fsid = fs.filesystem_id;
    out->f_namemax = fs.maximum_name_length;
    // Vespertine has no setuid bits.
    out->f_flag = ST_NOSUID;
    if (fs.flags & FilesystemFlags_READ_ONLY)
        out->f_flag |= ST_RDONLY;
    if (!(fs.flags & FilesystemFlags_RECORDS_ATIME))
        out->f_flag |= ST_NOATIME;
    return 0;
}

int Sysdeps<Statvfs>::operator()(const char *path, struct statvfs *out) {
    if (!path || !out)
        return EFAULT;
    if (!*path)
        return ENOENT;
    ensure_handles();

    HandleID handle;
    if (int error = resolve_path(path, AccessRights(0), &handle))
        return error;
    int error = fs_stat_handle(handle, out);
    ::sys_close(handle);
    return error;
}

int Sysdeps<Fstatvfs>::operator()(int fd, struct statvfs *out) {
    if (!out)
        return EFAULT;
    ensure_handles();

    HandleID handle;
    if (int error = fd_handle(fd, &handle))
        return error;
    return fs_stat_handle(handle, out);
}

static bool valid_time(const struct timespec &time) {
    return time.tv_nsec == UTIME_NOW
        || time.tv_nsec == UTIME_OMIT
        || (time.tv_nsec >= 0 && time.tv_nsec < 1000000000);
}

int Sysdeps<Utimensat>::operator()(int dirfd, const char *pathname, const struct timespec times[2], int flags) {
    FileOp op{};
    op.tag = FileOp::Tag::FileOp_SetTimes;
    if (times) {
        if (!valid_time(times[0]) || !valid_time(times[1]))
            return EINVAL;
        op.set_times = {
            times[0].tv_sec, times[0].tv_nsec,
            times[1].tv_sec, times[1].tv_nsec,
        };
    } else {
        op.set_times = { 0, TIME_NOW, 0, TIME_NOW };
    }

    // futimens passes a null path to mean dirfd itself.
    if (!pathname) {
        if (dirfd < 0)
            return EBADF;
        pathname = "";
        flags |= AT_EMPTY_PATH;
    }
    return metadata_at(dirfd, pathname, flags, &op);
}

static int change_cwd(HandleID start, const char *path) {
    SyscallResult result = ::sys_open_any(g_root_handle, start, path, strlen(path), ACCEPT_DIRECTORY,
            AccessRights{0}, AccessRights{0}, AccessRights_TRAVERSE, AccessRights{0});
    if (result.error != SysError_Success)
        return map_error(result.error);
    HandleID next = result.value;

    bool keep = g_cwd_handle == VESPERTINE_HANDLE_CWD;
#ifndef MLIBC_BUILDING_RTLD
    keep = keep || vfork_holds_cwd(g_cwd_handle);
#endif
    if (!keep)
        ::sys_close(g_cwd_handle);
    g_cwd_handle = next;
    return 0;
}

int Sysdeps<Chdir>::operator()(const char *path) {
    ensure_handles();
    if (!path)
        return EFAULT;
    if (!*path)
        return ENOENT;
    return change_cwd(g_cwd_handle, path);
}

int Sysdeps<Fchdir>::operator()(int fd) {
    ensure_handles();
    HandleID dir;
    if (int error = fd_handle(fd, &dir))
        return error;
    struct stat st{};
    if (int error = stat_handle(dir, &st))
        return error;
    if (!S_ISDIR(st.st_mode))
        return ENOTDIR;
    // reopen through the namespace rather than share the fd's handle: closing the fd
    // (fts does, right after) must not take the cwd with it
    return change_cwd(dir, ".");
}

int Sysdeps<GetCwd>::operator()(char *buffer, size_t size) {
    if (!buffer)
        return EFAULT;
    if (size < 2)
        return ERANGE;
    ensure_handles();

    // The namespace knows the path of a directory in this view, bindings included.
    Invocation inv{};
    inv.tag = Invocation::Tag::Invocation_Directory;
    inv.directory._0.tag = DirectoryOp::Tag::DirectoryOp_ViewPath;
    inv.directory._0.view_path = {reinterpret_cast<uintptr_t>(buffer), size - 1};

    SyscallResult result = ::sys_invoke(g_cwd_handle, &inv);
    if (result.error == SysError_BufferFull)
        return ERANGE;
    if (result.error != SysError_Success)
        return map_error(result.error);

    buffer[result.value] = '\0';
    return 0;
}

int Sysdeps<Fsync>::operator()(int fd) {
    ensure_handles();
    if (fd < 0 || static_cast<size_t>(fd) >= g_fd_table.capacity || !g_fd_table.entries[fd])
        return EBADF;
    Invocation inv{};
    inv.tag = Invocation::Tag::Invocation_File;
    inv.file._0.tag = FileOp::Tag::FileOp_Sync;
    return map_error(sys_invoke(g_fd_table.entries[fd], &inv).error);
}

int Sysdeps<Fdatasync>::operator()(int fd) {
    return Sysdeps<Fsync>()(fd);
}

int Sysdeps<Ftruncate>::operator()(int fd, off_t size) {
    if (fd < 0 || static_cast<size_t>(fd) >= g_fd_table.capacity)
        return EBADF;
    if (size < 0)
        return EINVAL;

    HandleID handle = g_fd_table.entries[fd];
    if (handle == 0)
        return EBADF;

    return map_error(::sys_set_size(handle, static_cast<size_t>(size)).error);
}

int Sysdeps<Truncate>::operator()(const char *path, off_t length) {
    if (!path)
        return EFAULT;
    if (!*path)
        return ENOENT;
    if (length < 0)
        return EINVAL;
    ensure_handles();

    HandleID handle;
    if (int error = resolve_path(path, AccessRights_WRITE, &handle))
        return error;

    struct stat st{};
    int error = stat_handle(handle, &st);
    if (!error && S_ISDIR(st.st_mode))
        error = EISDIR;
    if (!error) {
        error = map_error(::sys_set_size(handle, static_cast<size_t>(length)).error);
    }
    ::sys_close(handle);
    return error;
}

int Sysdeps<Access>::operator()(const char *path, int mode) {
    return Sysdeps<Faccessat>()(AT_FDCWD, path, mode, 0);
}

int Sysdeps<Faccessat>::operator()(int dirfd, const char *path, int mode, int flags) {
    if (!path)
        return EFAULT;
    if (mode & ~(R_OK | W_OK | X_OK))
        return EINVAL;
    // One identity per process and no symlinks: neither flag changes the answer.
    if (flags & ~(AT_EACCESS | AT_SYMLINK_NOFOLLOW))
        return EINVAL;

    ensure_handles();
    HandleID start;
    if (int error = path_start(dirfd, path, &start))
        return error;
    AccessRights rights(0);

    if (mode != F_OK) {
        struct stat info {};
        int error = Sysdeps<Stat>()(fsfd_target::fd_path, dirfd, path, 0, &info);
        if (error)
            return error;

        const bool directory = S_ISDIR(info.st_mode);
        if (mode & R_OK)
            rights = rights | (directory ? AccessRights_LIST : AccessRights_READ);
        if (mode & W_OK)
            rights = rights | (directory
                ? AccessRights_CREATE | AccessRights_REMOVE
                : AccessRights_WRITE);
        if (mode & X_OK)
            rights = rights | (directory ? AccessRights_TRAVERSE : AccessRights_EXECUTE);
    }

    HandleID handle = 0;
    int error = resolve_path_from(path, start, rights, &handle);
    if (error)
        return error;

    auto result = ::sys_close(handle);
    return result.error == SysError_Success ? 0 : map_error(result.error);
}

namespace {
// no umask in vespertine. mode bits are dumb
mode_t g_umask = 022;
}

int Sysdeps<Umask>::operator()(mode_t mode, mode_t *old) {
    *old = g_umask;
    g_umask = mode & 0777;
    return 0;
}


#ifndef MLIBC_BUILDING_RTLD
// no symlinks in vespertine
int Sysdeps<Readlink>::operator()(const char *path, void *, size_t, ssize_t *) {
    struct stat st;
    if (int error = Sysdeps<Stat>()(fsfd_target::path, AT_FDCWD, path, 0, &st))
        return error;
    return EINVAL;
}

int Sysdeps<Readlinkat>::operator()(int dirfd, const char *path, void *, size_t, ssize_t *) {
    struct stat st;
    if (int error = Sysdeps<Stat>()(fsfd_target::fd_path, dirfd, path, 0, &st))
        return error;
    return EINVAL;
}

int Sysdeps<Symlink>::operator()(const char *, const char *) {
    return EPERM;
}

int Sysdeps<Symlinkat>::operator()(const char *, int, const char *) {
    return EPERM;
}

int Sysdeps<Link>::operator()(const char *, const char *) { 
    return EPERM; 
}

int Sysdeps<Linkat>::operator()(int, const char *, int, const char *, int) { 
    return EPERM; 
}
// Positioned I/O: FileOp Read and Write with an explicit offset leave the description's
// cursor alone. Packet pipelines have no offsets.
static int file_at(int fd, bool writing, uintptr_t buffer, size_t count, off_t offset, ssize_t *done) {
    if (offset < 0)
        return EINVAL;
    ensure_handles();
    HandleID handle;
    if (int error = fd_handle(fd, &handle))
        return error;
    struct stat st{};
    if (pipeline_stat(fd, &st))
        return ESPIPE;

    size_t total = 0;
    do {
        const uintptr_t at = static_cast<uintptr_t>(offset) + total;
        void *chunk = reinterpret_cast<void *>(buffer + total);
        SyscallResult res = writing ? sys_write(handle, at, chunk, count - total) : sys_read(handle, at, chunk, count - total);
        if (res.error != SysError_Success) {
            if (total)
                break;
            // a socket or another object without offsets
            return res.error == SysError_UnsupportedOperation ? ESPIPE : map_error(res.error);
        }
        if (!res.value)
            break;
        total += res.value;
    } while (writing && total < count); // like read() and write(): a short read is an answer

    *done = static_cast<ssize_t>(total);
    return 0;
}

int Sysdeps<Pread>::operator()(int fd, void *buf, size_t n, off_t off, ssize_t *bytes_read) {
    return file_at(fd, false, reinterpret_cast<uintptr_t>(buf), n, off, bytes_read);
}

int Sysdeps<Flock>::operator()(int fd, int options) {
    ensure_handles();
    HandleID handle;
    if (int error = fd_handle(fd, &handle))
        return error;

    Invocation inv{};
    inv.tag = Invocation::Tag::Invocation_File;
    const int operation = options & ~LOCK_NB;
    switch (operation) {
        case LOCK_SH:
        case LOCK_EX:
            inv.file._0.tag = FileOp::Tag::FileOp_Lock;
            inv.file._0.lock = {operation == LOCK_EX, !(options & LOCK_NB)};
            break;
        case LOCK_UN:
            inv.file._0.tag = FileOp::Tag::FileOp_Unlock;
            break;
        default:
            return EINVAL;
    }
    return map_error(::sys_invoke(handle, &inv).error);
}

int Sysdeps<Pwrite>::operator()(int fd, const void *buf, size_t n, off_t off, ssize_t *bytes_written) {
    return file_at(fd, true, reinterpret_cast<uintptr_t>(buf), n, off, bytes_written);
}

static int check_iovs(const struct iovec *iovs, int iovc, size_t *total) {
    if (iovc < 0 || iovc > IOV_MAX)
        return EINVAL;
    if (iovc && !iovs)
        return EFAULT;
    size_t sum = 0;
    for (int i = 0; i < iovc; i++) {
        if (iovs[i].iov_len > static_cast<size_t>(SSIZE_MAX) - sum)
            return EINVAL;
        sum += iovs[i].iov_len;
    }
    *total = sum;
    return 0;
}

// Vectors this small are copied through one buffer, so they make a single read or write: one
// packet on a pipeline, one append to a file.
constexpr size_t IOV_BOUNCE = 4096;

int Sysdeps<Readv>::operator()(int fd, const struct iovec *iovs, int iovc, ssize_t *bytes_read) {
    size_t total;
    if (int error = check_iovs(iovs, iovc, &total))
        return error;
    if (!total) {
        HandleID handle;
        if (int error = fd_handle(fd, &handle))
            return error;
        *bytes_read = 0;
        return 0;
    }

    // One read, as read() makes: a second could block on a pipeline that already gave us data.
    int first = 0;
    while (!iovs[first].iov_len)
        first++;
    if (iovs[first].iov_len >= IOV_BOUNCE || iovs[first].iov_len == total)
        return Sysdeps<Read>()(fd, iovs[first].iov_base, iovs[first].iov_len, bytes_read);

    char bounce[IOV_BOUNCE];
    ssize_t got = 0;
    if (int error = Sysdeps<Read>()(fd, bounce, total < IOV_BOUNCE ? total : IOV_BOUNCE, &got))
        return error;

    size_t left = static_cast<size_t>(got);
    const char *from = bounce;
    for (int i = first; i < iovc && left; i++) {
        size_t n = iovs[i].iov_len < left ? iovs[i].iov_len : left;
        memcpy(iovs[i].iov_base, from, n);
        from += n;
        left -= n;
    }
    *bytes_read = got;
    return 0;
}

int Sysdeps<Writev>::operator()(int fd, const struct iovec *iovs, int iovc, ssize_t *bytes_written) {
    size_t total;
    if (int error = check_iovs(iovs, iovc, &total))
        return error;
    if (!total) {
        HandleID handle;
        if (int error = fd_handle(fd, &handle))
            return error;
        *bytes_written = 0;
        return 0;
    }

    if (total <= IOV_BOUNCE) {
        char bounce[IOV_BOUNCE];
        char *to = bounce;
        for (int i = 0; i < iovc; i++) {
            memcpy(to, iovs[i].iov_base, iovs[i].iov_len);
            to += iovs[i].iov_len;
        }
        return Sysdeps<Write>()(fd, bounce, total, bytes_written);
    }

    size_t done = 0;
    for (int i = 0; i < iovc; i++) {
        if (!iovs[i].iov_len)
            continue;
        ssize_t n = 0;
        if (int error = Sysdeps<Write>()(fd, iovs[i].iov_base, iovs[i].iov_len, &n)) {
            if (done)
                break;
            return error;
        }
        done += static_cast<size_t>(n);
        if (static_cast<size_t>(n) < iovs[i].iov_len)
            break;
    }
    *bytes_written = static_cast<ssize_t>(done);
    return 0;
}

static int vector_at(int fd, bool writing, const struct iovec *iovs, int iovc, off_t offset, ssize_t *done) {
    size_t total;
    if (int error = check_iovs(iovs, iovc, &total))
        return error;
    if (!total)
        return file_at(fd, writing, 0, 0, offset, done);

    size_t moved = 0;
    for (int i = 0; i < iovc; i++) {
        if (!iovs[i].iov_len)
            continue;
        ssize_t n = 0;
        if (int error = file_at(fd, writing, reinterpret_cast<uintptr_t>(iovs[i].iov_base),
                iovs[i].iov_len, offset + static_cast<off_t>(moved), &n)) {
            if (moved)
                break;
            return error;
        }
        moved += static_cast<size_t>(n);
        if (static_cast<size_t>(n) < iovs[i].iov_len)
            break;
    }
    *done = static_cast<ssize_t>(moved);
    return 0;
}

int Sysdeps<Preadv>::operator()(int fd, const struct iovec *iovs, int iovc, off_t off, ssize_t *bytes_read) {
    return vector_at(fd, false, iovs, iovc, off, bytes_read);
}

int Sysdeps<Pwritev>::operator()(int fd, const struct iovec *iovs, int iovc, off_t off, ssize_t *bytes_written) {
    return vector_at(fd, true, iovs, iovc, off, bytes_written);
}

#endif // !MLIBC_BUILDING_RTLD

} // namespace mlibc
