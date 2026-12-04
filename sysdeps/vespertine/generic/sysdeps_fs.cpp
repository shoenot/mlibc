#include "sysdeps_shared.hpp"
#include "directory_stream.hpp"
#include <frg/vector.hpp>
#include <mlibc/allocator.hpp>
#include <unistd.h>
#include <stdint.h>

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

static int resolve_open_file(const char *path, AccessRights rights, HandleID *handle) {
    int error = resolve_path(path, rights | AccessRights::MUTATE, handle);
    if (error == EACCES)
        return resolve_path(path, rights, handle);
    return error;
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
        FileOp::FileOp_Write_Body write_body;
        write_body.offset = (uintptr_t)-1; // Request kernel-side cursor
        write_body.buffer_ptr = reinterpret_cast<uintptr_t>(buf) + total;
        write_body.len = count - total;

        FileOp file_op;
        file_op.tag = FileOp::Tag::FileOp_Write;
        file_op.write = write_body;

        Invocation inv;
        inv.tag = Invocation::Tag::Invocation_File;
        inv.file._0 = file_op;

        SyscallResult res = sys_invoke(handle, &inv);
        if (res.error == SysError::InvalidArgument || res.error == SysError::UnsupportedOperation) {
            inv.file._0.write.offset = 0;
            res = sys_invoke(handle, &inv);
        }

        if (res.error != SysError::Success) {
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

    FileOp::FileOp_Read_Body read_body;
    read_body.offset = (uintptr_t)-1; // Request kernel-side cursor
    read_body.buffer_ptr = reinterpret_cast<uintptr_t>(buf);
    read_body.len = count;

    FileOp file_op;
    file_op.tag = FileOp::Tag::FileOp_Read;
    file_op.read = read_body;

    Invocation inv;
    inv.tag = Invocation::Tag::Invocation_File;
    inv.file._0 = file_op;

    SyscallResult res = sys_invoke(handle, &inv);
    if (res.error == SysError::InvalidArgument || res.error == SysError::UnsupportedOperation) {
        inv.file._0.read.offset = 0;
        res = sys_invoke(handle, &inv);
    }

    if (res.error != SysError::Success) return map_error(res.error);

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
    int error = resolve_path(path, AccessRights::LIST | AccessRights::TRAVERSE, &dir);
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

    if (result.error != SysError::Success) {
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
    if (res.error == SysError::UnsupportedOperation) {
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
    if (res.error != SysError::Success) return map_error(res.error);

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

#ifdef MLIBC_BUILDING_RTLD
static bool is_system_libc_path(const char *path) {
    constexpr char expected[] = "/System/Libraries/libc.so";
    for (size_t i = 0; i < sizeof(expected); ++i) {
        if (path[i] != expected[i])
            return false;
    }
    return true;
}
#endif

int Sysdeps<Open>::operator()(
        const char *path,
        int flags,
        unsigned int mode,
        int *fd) {
    (void)mode;
    ensure_handles();
    
    if (!path || !*path || !fd)
        return EINVAL;
    
#ifdef MLIBC_BUILDING_RTLD
    // Give the loader a disposable handle and keep the startup grant alive.
    if (flags == O_RDONLY && is_system_libc_path(path)) {
        if (HandleID libc = find_capability(CAP_LIBC)) {
            Invocation inv{};
            inv.tag = Invocation::Tag::Invocation_Proc;
            inv.proc._0.tag = ProcOp::Tag::ProcOp_InsertHandle;
            inv.proc._0.insert_handle.source_handle = libc;
            inv.proc._0.insert_handle.rights = AccessRights::READ | AccessRights::EXECUTE;

            SyscallResult result = ::sys_invoke(g_self_handle, &inv);
            if (result.error != SysError::Success)
                return map_error(result.error);
            return install_fd(result.value, fd);
        }
    }
#endif

    char local_path[256];
    size_t length = strlen(path);
    
    if (length >= sizeof(local_path))
        return ENAMETOOLONG;
    
    memcpy(local_path, path, length + 1);
    
    AccessRights requested_rights = AccessRights::READ;
    switch (flags & O_ACCMODE) {
        case O_WRONLY:
            requested_rights = AccessRights::WRITE;
            break;
        case O_RDWR:
            requested_rights = AccessRights::READ | AccessRights::WRITE;
            break;
    }
    if (flags & O_DIRECTORY)
        requested_rights = AccessRights::LIST | AccessRights::TRAVERSE;

    HandleID file_handle;
    int resolve_error;
    if (!(flags & O_DIRECTORY) && (flags & O_ACCMODE) == O_RDONLY) {
        // Preserve execute authority for private mappings of executable files.
        resolve_error = resolve_open_file(local_path, requested_rights | AccessRights::EXECUTE, &file_handle);
        if (resolve_error == EACCES)
            resolve_error = resolve_open_file(local_path, requested_rights, &file_handle);
    } else {
        resolve_error = flags & O_DIRECTORY
            ? resolve_path(local_path, requested_rights, &file_handle)
            : resolve_open_file(local_path, requested_rights, &file_handle);
    }
    
    if (!resolve_error) {
        // O_CREAT | O_EXCL must fail when the file already exists.
        if ((flags & O_CREAT) && (flags & O_EXCL)) {
            ::sys_close(file_handle);
            return EEXIST;
        }
    } else {
        if (resolve_error != ENOENT)
            return resolve_error;

        if (!(flags & O_CREAT))
            return ENOENT;
    
        const char *filename;
        HandleID parent_handle;
        int e = resolve_parent(path, g_cwd_handle, AccessRights::CREATE | AccessRights::MUTATE,
                &parent_handle, &filename, local_path, sizeof(local_path));
        if (e == EACCES)
            e = resolve_parent(path, g_cwd_handle, AccessRights::CREATE,
                    &parent_handle, &filename, local_path, sizeof(local_path));
        if (e)
            return e;
    
        DirectoryOp dir_op;
        dir_op.tag = DirectoryOp::Tag::DirectoryOp_CreateFile;
        dir_op.create_file.name =
            reinterpret_cast<uintptr_t>(filename);
        dir_op.create_file.name_len = strlen(filename);
    
        Invocation invocation;
        invocation.tag = Invocation::Tag::Invocation_Directory;
        invocation.directory._0 = dir_op;
    
        SyscallResult result = ::sys_invoke(parent_handle, &invocation);
    
        ::sys_close(parent_handle);
    
        if (result.error != SysError::Success) {
            // The kernel reports an existing filename as InvalidArgument.
            if (result.error == SysError::InvalidArgument)
                return EEXIST;
    
            return map_error(result.error);
        }
    
        file_handle = result.value;
    }


    if (flags & O_NONBLOCK) {
        struct stat st{};
        const int error = stat_handle(file_handle, &st);
        if (error || !S_ISREG(st.st_mode)) {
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
    
        FileOp file_op;
        file_op.tag = FileOp::Tag::FileOp_Truncate;
        file_op.truncate.size = 0;
    
        Invocation invocation;
        invocation.tag = Invocation::Tag::Invocation_File;
        invocation.file._0 = file_op;
    
        SyscallResult result = ::sys_invoke(file_handle, &invocation);
        if (result.error != SysError::Success) {
            ::sys_close(file_handle);
            return map_error(result.error);
        }
    }
    
    return install_fd(file_handle, fd, flags);
}

int Sysdeps<Mkdir>::operator()(const char *path, mode_t mode) {
    return sysdep<Mkdirat>(AT_FDCWD, path, mode);
}

int Sysdeps<Mkdirat>::operator()(int dirfd, const char *path, mode_t mode) {
    // The kernel supplies the directory creation mode.
    (void)mode;
    ensure_handles();

    HandleID start;
    int error = path_start(dirfd, path, &start);
    if (error)
        return error;

    char storage[4096];
    const char *name;
    HandleID parent;
    int e = resolve_parent(path, start, AccessRights::CREATE, &parent, &name, storage, sizeof(storage));
    if (e)
        return e;

    DirectoryOp op{};
    op.tag = DirectoryOp::Tag::DirectoryOp_CreateDir;
    op.create_dir.name = reinterpret_cast<uintptr_t>(name);
    op.create_dir.name_len = strlen(name);

    Invocation invocation{};
    invocation.tag = Invocation::Tag::Invocation_Directory;
    invocation.directory._0 = op;

    SyscallResult result = ::sys_invoke(parent, &invocation);
    ::sys_close(parent);
    if (result.error == SysError::Success)
        ::sys_close(result.value);
    if (result.error == SysError::InvalidArgument)
        return EEXIST;
    return map_error(result.error);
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

    char storage[4096];
    const char *name;
    HandleID parent;
    int e = resolve_parent(path, start, AccessRights::REMOVE, &parent, &name, storage, sizeof(storage));
    if (e)
        return e;

    DirectoryOp op{};
    if (flags & AT_REMOVEDIR) {
        op.tag = DirectoryOp::Tag::DirectoryOp_RemoveDir;
        op.remove_dir = {reinterpret_cast<uintptr_t>(name), strlen(name)};
    } else {
        op.tag = DirectoryOp::Tag::DirectoryOp_Unlink;
        op.unlink = {reinterpret_cast<uintptr_t>(name), strlen(name)};
    }

    Invocation invocation{};
    invocation.tag = Invocation::Tag::Invocation_Directory;
    invocation.directory._0 = op;

    SyscallResult result = ::sys_invoke(parent, &invocation);
    ::sys_close(parent);
    return map_error(result.error);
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

    // The rename operation takes bare names and has no directory-only flag.
    if (old_path[strlen(old_path) - 1] == '/' || new_path[strlen(new_path) - 1] == '/')
        return ENOTSUP;

    char old_storage[4096], new_storage[4096];
    const char *old_name, *new_name;
    HandleID old_parent, new_parent;
    error = resolve_parent(old_path, old_start, AccessRights::REMOVE,
            &old_parent, &old_name, old_storage, sizeof(old_storage));
    if (error)
        return error;

    error = resolve_parent(new_path, new_start, AccessRights::CREATE | AccessRights::REMOVE,
            &new_parent, &new_name, new_storage, sizeof(new_storage));
    if (error == EACCES)
        error = resolve_parent(new_path, new_start, AccessRights::CREATE,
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
        error = resolve_path_from(path, start, op ? AccessRights::MUTATE : AccessRights(0), &handle);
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

int Sysdeps<Chdir>::operator()(const char *path) {
    ensure_handles();
    HandleID next;
    int error = resolve_path(path, AccessRights::TRAVERSE, &next);
    if (error)
        return error;

    if (g_cwd_handle != VESPERTINE_HANDLE_CWD)
        ::sys_close(g_cwd_handle);
    g_cwd_handle = next;
    return 0;
}

static bool same_directory(const struct stat &a, const struct stat &b) {
    return S_ISDIR(a.st_mode) && S_ISDIR(b.st_mode)
            && a.st_dev == b.st_dev && a.st_ino == b.st_ino;
}

static int prepend_child_name(int parent_fd, const struct stat &child,
        char *buffer, size_t *position) {
    alignas(struct dirent) char entries[4096];

    for (;;) {
        size_t size;
        int error = sysdep<ReadEntries>(parent_fd, entries, sizeof(entries), &size);
        if (error)
            return error;
        if (!size)
            return ENOENT;

        for (size_t offset = 0; offset < size;) {
            const auto *entry = reinterpret_cast<const struct dirent *>(entries + offset);
            offset += entry->d_reclen;
            // This file is also built into ld.so. Keep it free of libc imports.
            const char *name = entry->d_name;
            const bool dot = name[0] == '.' &&
                    (!name[1] || (name[1] == '.' && !name[2]));
            if (entry->d_type == DT_REG || dot)
                continue;

            struct stat candidate{};
            error = sysdep<Stat>(fsfd_target::fd_path, parent_fd,
                    entry->d_name, AT_SYMLINK_NOFOLLOW, &candidate);
            if (error == ENOENT || error == EACCES || error == ENOTSUP)
                continue;
            if (error)
                return error;
            if (!same_directory(candidate, child))
                continue;

            const size_t length = strlen(entry->d_name);
            if (length >= *position)
                return ERANGE;
            *position -= length;
            memcpy(buffer + *position, entry->d_name, length);
            buffer[--*position] = '/';
            return 0;
        }
    }
}

int Sysdeps<GetCwd>::operator()(char *buffer, size_t size) {
    if (!size)
        return ERANGE;

    ensure_handles();
    const HandleID cwd = g_cwd_handle;
    struct stat root{}, child{};
    int error = stat_handle(g_root_handle, &root);
    if (!error)
        error = stat_handle(cwd, &child);
    if (error)
        return error;
    if (!S_ISDIR(root.st_mode) || !S_ISDIR(child.st_mode))
        return ENOTDIR;
    if (!root.st_ino || !child.st_ino)
        return ENOTSUP;

    const struct stat original = child;
    size_t position = size - 1;
    buffer[position] = '\0';
    HandleID current = cwd;
    int current_fd = -1;

    while (!same_directory(child, root)) {
        HandleID parent;
        error = resolve_path_from("..", current,
                AccessRights::LIST | AccessRights::TRAVERSE, &parent);
        if (error)
            break;

        struct stat parent_stat{};
        error = stat_handle(parent, &parent_stat);
        if (!error && same_directory(parent_stat, child))
            error = ENOENT;
        if (!error && (!parent_stat.st_ino || !S_ISDIR(parent_stat.st_mode)))
            error = ENOTSUP;
        if (error) {
            ::sys_close(parent);
            break;
        }

        int parent_fd;
        error = install_fd(parent, &parent_fd);
        if (error)
            break;

        error = prepend_child_name(parent_fd, child, buffer, &position);
        if (current_fd >= 0)
            close_fd_slot(current_fd);
        current_fd = parent_fd;
        current = parent;
        child = parent_stat;
        if (error)
            break;
    }

    if (current_fd >= 0)
        close_fd_slot(current_fd);
    if (error)
        return error;

    if (position == size - 1) {
        if (!position)
            return ERANGE;
        buffer[--position] = '/';
    }

    // A directory can disappear while the namespace is being walked.
    HandleID resolved;
    error = resolve_path_from(buffer + position, cwd, AccessRights(0), &resolved);
    if (error)
        return error;
    struct stat verified{};
    error = stat_handle(resolved, &verified);
    ::sys_close(resolved);
    if (error)
        return error;
    if (!same_directory(original, verified))
        return ENOENT;

    memmove(buffer, buffer + position, size - position);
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

int Sysdeps<Ftruncate>::operator()(int fd, size_t size) {
    if (fd < 0 || static_cast<size_t>(fd) >= g_fd_table.capacity)
        return EBADF;

    HandleID handle = g_fd_table.entries[fd];
    if (handle == 0)
        return EBADF;

    FileOp file_op;
    file_op.tag = FileOp::Tag::FileOp_Truncate;
    file_op.truncate.size = size;

    Invocation invocation;
    invocation.tag = Invocation::Tag::Invocation_File;
    invocation.file._0 = file_op;

    SyscallResult result = ::sys_invoke(handle, &invocation);
    return map_error(result.error);
}

int Sysdeps<Access>::operator()(const char *path, int mode) {
    if (!path)
        return EFAULT;
    if (mode & ~(R_OK | W_OK | X_OK))
        return EINVAL;

    ensure_handles();
    AccessRights rights(0);

    if (mode != F_OK) {
        struct stat info {};
        int error = Sysdeps<Stat>()(fsfd_target::path, AT_FDCWD, path, 0, &info);
        if (error)
            return error;

        const bool directory = S_ISDIR(info.st_mode);
        if (mode & R_OK)
            rights = rights | (directory ? AccessRights::LIST : AccessRights::READ);
        if (mode & W_OK)
            rights = rights | (directory
                ? AccessRights::CREATE | AccessRights::REMOVE
                : AccessRights::WRITE);
        if (mode & X_OK)
            rights = rights | (directory ? AccessRights::TRAVERSE : AccessRights::EXECUTE);
    }

    HandleID handle = 0;
    int error = resolve_path(path, rights, &handle);
    if (error)
        return error;

    auto result = ::sys_close(handle);
    return result.error == SysError::Success ? 0 : map_error(result.error);
}


} // namespace mlibc
