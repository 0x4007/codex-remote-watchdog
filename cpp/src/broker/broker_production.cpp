#include "watchdog/platform/broker.hpp"

namespace watchdog::platform {

core::Result<Supervisor, core::RuntimeError> Supervisor::production(
    WorkerGrant grant, core::NativeRelease release) {
    auto transport = Transport::production();
    if (!transport) {
        return transport.error();
    }
    return Supervisor(std::move(grant), std::move(release),
                      std::make_unique<Transport>(std::move(*transport)));
}

}  // namespace watchdog::platform
