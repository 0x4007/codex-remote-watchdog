#include <stdint.h>
#include <sys/auxv.h>
#include <sys/mman.h>
#include <sys/random.h>
#include <unistd.h>

// The executable supplies this hidden symbol to its own code and static archives.
// Reserve a full, aligned region for all Linux ARM64 base page sizes (4, 16, 64 KiB).
enum { guard_mapping_size = 64 * 1024 };
__attribute__((aligned(guard_mapping_size), visibility("hidden")))
uintptr_t __stack_chk_guard[guard_mapping_size / sizeof(uintptr_t)];

static void initialize_stack_guard(void) {
    const unsigned char *entropy = (const unsigned char *)getauxval(AT_RANDOM);
    // Match glibc on little-endian ARM64: the first word with its low byte cleared.
    uintptr_t guard = 0;
    if (entropy != 0) {
        for (unsigned int i = 1; i < sizeof(guard); ++i) {
            guard |= (uintptr_t)entropy[i] << (8 * i);
        }
    } else if (getrandom(__stack_chk_guard, sizeof(guard), GRND_NONBLOCK) == (ssize_t)sizeof(guard)) {
        // Invoking older ARM64 loaders directly can lose AT_RANDOM during argument adjustment.
        guard = __stack_chk_guard[0] & ~(uintptr_t)0xff;
    }
    if (guard == 0) {
        _exit(127);
    }
    __stack_chk_guard[0] = guard;
    if (mprotect(__stack_chk_guard, guard_mapping_size, PROT_READ) != 0) {
        _exit(127);
    }
}

// Run before the executable's C++ constructors enter protected frames.
__attribute__((section(".preinit_array"), used))
static void (*const preinitialize_stack_guard)(void) = initialize_stack_guard;
