#include <stdint.h>
#include <stdlib.h>
#include "sysdeps_shared.hpp"

extern "C" void __dlapi_enter(uintptr_t *stack);
extern "C" uintptr_t *__dlapi_entrystack();
extern "C" int main(int argc, char **argv, char **envp);
extern "C" uintptr_t *entryStack = nullptr;

extern "C" void __mlibc_entry(uintptr_t *stack) {
    if (auto *saved = __dlapi_entrystack())
        stack = saved;
    entryStack = stack;
    mlibc::ensure_handles();
    __dlapi_enter(stack);
    // after the runtime is up, since it may start the signal thread
    mlibc::restore_startup_state();

    int argc = static_cast<int>(stack[0]);
    auto **argv = reinterpret_cast<char **>(stack + 1);
    exit(main(argc, argv, argv + argc + 1));
}
