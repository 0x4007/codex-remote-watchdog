#pragma once

#include "watchdog/helper/helper.hpp"
#include "watchdog/io/rpc.hpp"

#include <functional>
#include <future>

namespace watchdog::helper::test {

class FixtureClock final : public core::Clock {
public:
    explicit FixtureClock(std::uint64_t ticks = 0) : ticks_(ticks) {}
    std::int64_t wall_ms() const override { return 1'800'000'000'000; }
    std::uint64_t monotonic_ms() const override { return ticks_; }

private:
    std::uint64_t ticks_;
};

class TempHome {
public:
    explicit TempHome(std::string_view prefix);
    ~TempHome();
    TempHome(const TempHome&) = delete;
    TempHome& operator=(const TempHome&) = delete;

    [[nodiscard]] const std::filesystem::path& path() const { return path_; }

private:
    std::filesystem::path path_;
};

class FixtureRuntime : public core::RuntimePort {
public:
    core::Result<core::HelperRun, core::RuntimeError> run_helper(core::ExecutionTarget,
        const core::HelperRequest&, std::chrono::milliseconds) override;
    core::Result<core::HttpReply, core::RuntimeError> network(const core::NetworkRequest&) override;
};

// Independent WebSocket fixture over a real, exclusively local Unix stream.
class Peer {
public:
    explicit Peer(io::UniqueFd socket);
    void upgrade();
    [[nodiscard]] std::optional<core::Json> next_request();
    [[nodiscard]] core::Json expect_method(std::string_view method);
    void send(const core::Json& value);
    void respond(const core::Json& request, core::Json result);
    void expect_close();

private:
    [[nodiscard]] std::pair<std::uint8_t, std::string> frame();
    [[nodiscard]] std::string receive_bytes(std::size_t size);
    void send_bytes(std::string_view bytes);
    io::UniqueFd socket_;
};

using PeerHandler = std::function<void(Peer&)>;

struct RpcPair {
    std::future<void> server;
    io::UniqueFd client;
};

[[nodiscard]] RpcPair rpc_pair(PeerHandler handler);
[[nodiscard]] io::UniqueFd bind_socket(const std::filesystem::path& path);
[[nodiscard]] RpcPair listen_socket(const std::filesystem::path& path, PeerHandler handler);
[[nodiscard]] core::Result<std::unique_ptr<core::RpcPort>, core::RuntimeError> open_rpc(io::UniqueFd stream);
[[nodiscard]] std::string encode_base64(std::span<const std::uint8_t> bytes);
[[nodiscard]] std::vector<std::uint8_t> bytes(std::string_view text);
[[nodiscard]] core::ProcessOutput output(int code, std::string_view stdout_text = {});
[[nodiscard]] core::Json parse(std::string_view input);
[[nodiscard]] const core::Json& field(const core::JsonObject& object, std::string_view key);
[[nodiscard]] const core::Json& field(const core::Json& value, std::string_view key);
[[nodiscard]] std::filesystem::path published_socket(const std::filesystem::path& home);
void expect(bool condition, const char* detail);
void write_fixture(const std::filesystem::path& path, std::string_view text);
[[nodiscard]] std::string read_fixture(const std::filesystem::path& path);

}  // namespace watchdog::helper::test
