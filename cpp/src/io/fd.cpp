#include "watchdog/io/fd.hpp"

#include <unistd.h>

namespace watchdog::io {

void UniqueFd::reset(int descriptor) noexcept {
    if (descriptor_ != descriptor && descriptor_ >= 0) {
        static_cast<void>(::close(descriptor_));
    }
    descriptor_ = descriptor;
}

}  // namespace watchdog::io
