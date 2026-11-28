#include "sysdeps_shared.hpp"

namespace mlibc {

int Sysdeps<Sigaction>::operator()(
      int signal,
      const struct sigaction *action,
      struct sigaction *old_action) {
  if (signal <= 0 || signal >= _NSIG)
      return EINVAL;

  (void)action;
  (void)old_action;
  return ENOSYS;
}

int Sysdeps<Sigprocmask>::operator()(
    int, const sigset_t *, sigset_t *) {
    return ENOSYS;
}

} // namespace mlibc
