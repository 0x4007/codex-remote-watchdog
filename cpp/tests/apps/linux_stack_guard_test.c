#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/auxv.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <unistd.h>

extern volatile uintptr_t __stack_chk_guard[];
static uintptr_t guard_seen_at_init;

__attribute__((constructor)) static void observe_guard(void) {
    guard_seen_at_init = __stack_chk_guard[0];
}

int main(void) {
    const void *entropy = (const void *)getauxval(AT_RANDOM);
    uintptr_t guard = __stack_chk_guard[0];
    if (guard == 0 || (guard & 0xff) != 0 || guard_seen_at_init != guard) {
        fputs("stack guard was not initialized before constructors\n", stderr);
        return 1;
    }
    if (entropy != NULL) {
        uintptr_t expected;
        memcpy(&expected, entropy, sizeof(expected));
        if ((expected & ~(uintptr_t)0xff) != guard) {
            fputs("stack guard differs from the kernel canary\n", stderr);
            return 1;
        }
    }

    // Attempt a write in a disposable child with core dumps disabled.
    const struct rlimit no_dump = {0, 0};
    if (setrlimit(RLIMIT_CORE, &no_dump) != 0) {
        perror("setrlimit");
        return 1;
    }
    pid_t child = fork();
    if (child == 0) {
        __stack_chk_guard[0] = guard;
        _exit(0);
    }
    int status;
    if (child < 0 || waitpid(child, &status, 0) != child) {
        perror("stack guard write probe");
        return 1;
    }
    if (!WIFSIGNALED(status) || WTERMSIG(status) != SIGSEGV) {
        fputs("stack guard page accepted a write\n", stderr);
        return 1;
    }
    return 0;
}
