#include "shadow_store.hpp"

#include "detail.hpp"  // watchdog::state's private persistence boundary
#include "shadow_runtime.hpp"

#include <stdexcept>

namespace {

namespace core = watchdog::core;
namespace state = watchdog::state;
namespace fs = std::filesystem;

constexpr std::size_t sidecar_limit = 256 * 1024;
constexpr std::array members{"state", "ledger", "validation"};
const fs::path root("shadow");
const state::WatchdogPaths paths{root, root / "state.json", root / "lock.d"};
const std::array leaves{paths.state_file, root / "notification-cooldowns.json", root / "validation.json"};

// NotificationCooldown is a concrete production type. Link just this
// executable against RAM-backed state::detail operations so its locking,
// migration, deduplication and codec all follow the production code.
using Files = std::array<std::optional<std::string>, leaves.size()>;
thread_local Files* active_files = nullptr;

std::optional<std::string>& leaf(const fs::path& path) {
    if (active_files) {
        for (std::size_t i = 0; i < leaves.size(); ++i) {
            if (path == leaves[i]) return active_files->at(i);
        }
    }
    throw std::logic_error("unknown shadow sidecar");
}

void put(std::optional<std::string>& file, std::string_view bytes) {
    if (bytes.size() > sidecar_limit) throw std::length_error("shadow sidecar too large");
    file.emplace(bytes);
}

}  // namespace

namespace shadow {

MemoryStore::MemoryStore(const core::Json& initial) {
    if (active_files) throw std::logic_error("shadow store already in use");
    if (!initial.as_object() || initial.as_object()->size() != members.size()) {
        throw std::invalid_argument("invalid initial sidecars");
    }
    for (std::size_t i = 0; i < members.size(); ++i) {
        const auto* value = initial.get(members[i]);
        if (!value || !(value->is_null() || value->as_object())) {
            throw std::invalid_argument("invalid initial sidecar");
        }
        if (!value->is_null()) put(files_[i], core::serialize_json(*value));
    }
    active_files = &files_;
}

MemoryStore::~MemoryStore() { active_files = nullptr; }

core::Json MemoryStore::sidecars() const {
    core::JsonObject result;
    for (std::size_t i = 0; i < members.size(); ++i) {
        core::Json value;
        if (files_[i]) {
            auto parsed = core::parse_json(*files_[i]);
            if (!parsed) throw std::logic_error("unreadable shadow sidecar");
            value = std::move(*parsed);
        }
        result.emplace_back(members[i], std::move(value));
    }
    return result;
}

core::Result<state::WatchdogState, state::StateError> MemoryStore::load(std::int64_t now_ms) const {
    return state::load_watchdog_state(paths, now_ms);
}

core::Result<void, state::StateError> MemoryStore::save(const state::WatchdogState& watchdog) const {
    put(leaf(paths.state_file), core::serialize_json(state::to_json(watchdog), core::JsonFormat::pretty));
    return {};
}

void MemoryStore::set_lock(bool busy) {
    finish_lock();
    busy_ = busy;
}

void MemoryStore::finish_lock() const {
    if (busy_.has_value()) throw Divergence("/lock", "unconsumed-observation");
}

core::Result<state::WatchdogLock, state::StateError> MemoryStore::acquire_lock(std::int64_t) const {
    if (!busy_.has_value()) throw Divergence("/lock", "missing-observation");
    const bool busy = *busy_;
    busy_.reset();
    return busy ? state::WatchdogLock::busy() : state::WatchdogLock::unlocked();
}

core::Result<state::ValidationCache, state::StateError> MemoryStore::load_validation_cache() const {
    return state::read_validation_cache(root);
}

core::Result<void, state::StateError>
MemoryStore::save_validation_cache(const state::ValidationCache& cache) const {
    return state::write_validation_cache(root, cache);
}

std::optional<state::NotificationCooldown> MemoryStore::notification_cooldown() const {
    return state::NotificationCooldown(leaves[1], paths.state_file);
}

}  // namespace shadow

// These symbols satisfy the static state archive's filesystem dependencies.
// The legacy peer and the production binaries still link filesystem.cpp.
namespace watchdog::state::detail {

Descriptor::~Descriptor() = default;
std::error_code last_error() { throw std::logic_error("unexpected shadow filesystem operation"); }
fs::path parent_directory(const fs::path& path) { return path.parent_path(); }

IoResult<void> create_private_directory(const fs::path& path) {
    if (path != root || !active_files) throw std::logic_error("unknown shadow directory");
    return {};
}

IoResult<std::string> read_file(const fs::path& path, bool require_utf8) {
    const auto& bytes = leaf(path);
    if (!bytes) return std::make_error_code(std::errc::no_such_file_or_directory);
    if (require_utf8 && !core::valid_utf8(*bytes)) {
        return std::make_error_code(std::errc::illegal_byte_sequence);
    }
    return *bytes;
}

IoResult<void> atomic_write(const fs::path& path, std::string_view bytes, std::string_view, bool) {
    put(leaf(path), bytes);
    return {};
}

IoResult<Descriptor> lock_ledger(const fs::path& path) {
    if (path != leaves[1] || !active_files) throw std::logic_error("unknown shadow lock");
    return Descriptor(-1);
}

}  // namespace watchdog::state::detail
