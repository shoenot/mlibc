#include "sysdeps_shared.hpp"
#include <mlibc/lock.hpp>

extern "C" uint32_t vespertine_tcgetattr(uintptr_t, uintptr_t, uint32_t *, Termios *);
extern "C" uint32_t vespertine_tcsetattr(uintptr_t, uintptr_t, uint32_t *, const Termios *);
extern "C" uint32_t vespertine_tcgetwinsize(uintptr_t, uintptr_t, uint32_t *, WinSize *);

namespace mlibc {

static FutexLock control_lock;
static uint32_t next_control_id = 1;

template<typename Call, typename Value>
static int terminal_call(Call call, Value *value) {
    ensure_handles();
    auto tx = find_capability(CAP_APP_TERM_REQUEST);
    auto rx = find_capability(CAP_APP_TERM_REPLY);
    if (!tx || !rx)
        return ENOTTY;

    control_lock.lock();
    auto status = call(tx, rx, &next_control_id, value);
    control_lock.unlock();
    return map_error(static_cast<SysError>(status));
}

int Sysdeps<Tcgetattr>::operator()(int fd, struct termios *attr) {
    (void)fd;

    Termios value{};
    if (int error = terminal_call(vespertine_tcgetattr, &value))
        return error;

    attr->c_iflag = value.c_iflag;
    attr->c_oflag = value.c_oflag;
    attr->c_cflag = value.c_cflag;
    attr->c_lflag = value.c_lflag;
    attr->c_line = value.c_line;
    memcpy(attr->c_cc, value.c_cc, sizeof(value.c_cc));
    attr->c_ibaud = value.c_ispeed;
    attr->c_obaud = value.c_ospeed;
    return 0;
}

int Sysdeps<Tcsetattr>::operator()(int fd, int optional_actions, const struct termios *attr) {
    (void)fd;
    (void)optional_actions;

    Termios value{};
    value.c_iflag = attr->c_iflag;
    value.c_oflag = attr->c_oflag;
    value.c_cflag = attr->c_cflag;
    value.c_lflag = attr->c_lflag;
    value.c_line = attr->c_line;
    memcpy(value.c_cc, attr->c_cc, sizeof(value.c_cc));
    value.c_ispeed = attr->c_ibaud;
    value.c_ospeed = attr->c_obaud;
    return terminal_call(vespertine_tcsetattr, &value);
}

int Sysdeps<Tcgetwinsize>::operator()(int fd, struct winsize *winsz) {
    (void)fd;

    WinSize value{};
    if (int error = terminal_call(vespertine_tcgetwinsize, &value))
        return error;

    winsz->ws_row = value.ws_row;
    winsz->ws_col = value.ws_col;
    winsz->ws_xpixel = value.ws_xpixel;
    winsz->ws_ypixel = value.ws_ypixel;
    return 0;
}

int Sysdeps<Isatty>::operator()(int fd) {
    ensure_handles();
    if (fd >= 0 && fd <= 2
            && find_capability(CAP_APP_TERM_REQUEST)
            && find_capability(CAP_APP_TERM_REPLY))
        return 0;
    return ENOTTY;
}

int Sysdeps<Ioctl>::operator()(int fd, unsigned long request, void *arg, int *result) {
    if (request != TIOCGWINSZ)
        return ENOTSUP;
    if (!arg)
        return EFAULT;

    int error = Sysdeps<Tcgetwinsize>()(fd, static_cast<struct winsize *>(arg));
    if (!error)
        *result = 0;
    return error;
}

} // namespace mlibc
