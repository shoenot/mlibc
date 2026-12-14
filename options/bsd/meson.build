if not bsd_option
	subdir_done()
endif

libc_sources += files(
	'generic/arpa-nameser.cpp',
	'generic/ether.cpp',
	'generic/err.cpp',
	'generic/fts.cpp',
	'generic/getopt.cpp',
	'generic/bsd_stdlib.cpp',
	'generic/bsd_string.cpp',
	'generic/pty.cpp',
	'generic/user_group.cpp',
	'generic/util.cpp',
    'generic/setmode.cpp',
    'generic/freezero.cpp',
    'generic/progname.cpp',
    'generic/recallocarray.cpp',
    'generic/timingsafe_bcmp.cpp',
    'generic/timingsafe_memcmp.cpp',
)

if not no_headers
	# These functions conflict with Linux APIs; ABI 7 shipped the header with pthread_attr_get_np only.
	if not linux_option or mlibc_abi < 8
		install_headers('include/pthread_np.h')
	endif
	
	install_headers(
		'include/fstab.h',
		'include/fts.h',
		'include/pty.h',
		'include/util.h',
		'include/utmp.h',
	)
	install_headers(
		'include/arpa/nameser.h',
		'include/arpa/nameser_compat.h',
		'include/arpa/telnet.h',
		subdir: 'arpa'
	)
	install_headers(
		'include/sys/queue.h',
		subdir: 'sys'
	)
	install_headers(
		'include/netinet/ether.h',
		subdir: 'netinet'
	)
	install_headers(
		'include/bits/bsd/bsd_grp.h',
		'include/bits/bsd/bsd_pwd.h',
		'include/bits/bsd/bsd_string.h',
		'include/bits/bsd/bsd_stdlib.h',
        'include/bits/bsd/err.h',
        'include/bits/bsd/bsd_unistd.h',
		subdir: 'bits/bsd'
	)
endif
