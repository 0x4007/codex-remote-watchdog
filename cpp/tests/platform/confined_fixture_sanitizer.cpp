#if defined(__has_feature)
#if __has_feature(address_sanitizer)
#define WATCHDOG_FIXTURE_ASAN 1
#endif
#endif

#if defined(WATCHDOG_FIXTURE_ASAN) || defined(__SANITIZE_ADDRESS__)
#include <sanitizer/lsan_interface.h>

// Linux LSan's exit-time scan uses ptrace to stop threads. The worker's real
// seccomp filter denies ptrace, so that scan fails before a fixture can exit.
// This constant hook is linked only into the three instrumented fixture
// workers. Their AddressSanitizer and UndefinedBehaviorSanitizer checks stay
// active, and the unconfined CTest executables retain leak checking.
extern "C" [[gnu::used]] int __lsan_is_turned_off() {
    return 1;
}
#endif
