sysdep_supported_options = {
  'posix': true,
  'glibc': true,
  'bsd': true,
}

inc = include_directories('include')

rtld_sources += files(
    'generic/sysdeps_common.cpp',
    'generic/sysdeps_thread.cpp',
    'generic/sysdeps_memory.cpp',
    'generic/sysdeps_fs.cpp',
    'generic/sysdeps_fd_helpers.cpp',
    'generic/sysdeps_time.cpp',
    'generic/sysdeps_process.cpp',
    'generic/sysdeps_signal.cpp',
    'generic/syscall.cpp',
)
rtld_include_dirs += inc

libc_sources += files(
    'generic/entry.cpp',
    'generic/sysdeps_pthread.cpp',
    'generic/sysdeps_poll.cpp',
    'generic/syscall.cpp',
    'generic/sysdeps_common.cpp',
    'generic/sysdeps_thread.cpp',
    'generic/sysdeps_memory.cpp',
    'generic/sysdeps_fs.cpp',
    'generic/sysdeps_fd_helpers.cpp',
    'generic/sysdeps_time.cpp',
    'generic/sysdeps_terminal.cpp',
    'generic/sysdeps_process.cpp',
    'generic/sysdeps_system.cpp',
    'generic/sysdeps_signal.cpp',
    'generic/bsd_compat.cpp'
)
libc_include_dirs += inc

if not headers_only
    vespertine_root = get_option('vespertine_sysroot')
    if vespertine_root == ''
        error('Set -Dvespertine_sysroot to the staged Vespertine filesystem')
    endif

    custom_target('crt1',
        input: 'generic/crt1.S',
        output: 'crt1.o',
        command: c_compiler.cmd_array() + ['--target=x86_64-unknown-elf', '-c', '@INPUT@', '-o', '@OUTPUT@'],
        build_by_default: true,
        install: true,
        install_dir: get_option('libdir'),
    )

    vespertine_libdir = vespertine_root / 'System' / 'Libraries'
    libc_deps += declare_dependency(compile_args: [
        '-iquote', vespertine_root / 'System' / 'Headers',
    ])
    libc_deps += c_compiler.find_library(
        'vespertine',
        dirs: [vespertine_libdir],
        static: true,
        required: true,
    )
endif

if not no_headers
	install_headers(
		'include/sys/sysmacros.h',
		subdir: 'sys',
	)
	install_headers(
		'include/abi-bits/auxv.h',
		'include/abi-bits/blkcnt_t.h',
		'include/abi-bits/blksize_t.h',
		'include/abi-bits/clockid_t.h',
		'include/abi-bits/dev_t.h',
		'include/abi-bits/errno.h',
		'include/abi-bits/fcntl.h',
		'include/abi-bits/gid_t.h',
		'include/abi-bits/ino_t.h',
		'include/abi-bits/limits.h',
		'include/abi-bits/mode_t.h',
		'include/abi-bits/nlink_t.h',
		'include/abi-bits/pid_t.h',
		'include/abi-bits/seek-whence.h',
		'include/abi-bits/signal.h',
		'include/abi-bits/stat.h',
		'include/abi-bits/uid_t.h',
		'include/abi-bits/vm-flags.h',
		'include/abi-bits/wait.h',
		'include/abi-bits/riscv-hwprobe.h',
		'include/abi-bits/sigevent.h',
		'include/abi-bits/sigval.h',
		'include/abi-bits/sa_family_t.h',
		'include/abi-bits/sockaddr_storage.h',
        'include/abi-bits/ioctls.h',
		'include/abi-bits/sig-limits.h',
		'include/abi-bits/suseconds_t.h',
		'include/abi-bits/access.h',
        'include/abi-bits/aio.h',
        'include/abi-bits/sched_param.h',
		'include/abi-bits/socklen_t.h',
		'include/abi-bits/socket.h',
		'include/abi-bits/poll.h',
		'include/abi-bits/resource.h',
		'include/abi-bits/in.h',
		'include/abi-bits/rlim_t.h',
		'include/abi-bits/utsname.h',
		'include/abi-bits/fd_set.h',
		'include/abi-bits/sem.h',
		'include/abi-bits/time.h',
		'include/abi-bits/ipc.h',
		'include/abi-bits/statvfs.h',
		'include/abi-bits/fsblkcnt_t.h',
		'include/abi-bits/fsfilcnt_t.h',
		'include/abi-bits/shm.h',
		'include/abi-bits/termios.h',
		'include/abi-bits/msg.h',
		'include/abi-bits/mqueue.h',
		'include/abi-bits/utmp-defines.h',
		'include/abi-bits/utmpx.h',
		'include/abi-bits/sigset_t.h',
		subdir: 'abi-bits',
		follow_symlinks: true
	)
endif
