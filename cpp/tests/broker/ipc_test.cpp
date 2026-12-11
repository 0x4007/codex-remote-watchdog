#include "watchdog/platform/wire.hpp"

#include <doctest.h>

#include <array>
#include <chrono>
#include <cstring>
#include <fcntl.h>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>

namespace watchdog::platform {
namespace {

using namespace std::chrono_literals;

int small_send_buffer(int stream) {
    const int size = 4096;
    REQUIRE(::setsockopt(stream, SOL_SOCKET, SO_SNDBUF, &size, sizeof(size)) == 0);
    int actual = 0;
    socklen_t length = sizeof(actual);
    REQUIRE(::getsockopt(stream, SOL_SOCKET, SO_SNDBUF, &actual, &length) == 0);
    return actual;
}

TEST_CASE("bounded_frame_round_trip_and_descriptor_contract") {
    auto pair = FdChannel::pair();
    REQUIRE(pair);
    auto& [sender, receiver] = *pair;
    const core::Json value = core::JsonObject{{"id", 7}, {"value", "worker"}};
    REQUIRE(sender.send(value));
    auto received = receiver.recv_json();
    REQUIRE(received);
    CHECK(received->value == value);
    CHECK_FALSE(received->descriptor);

    io::UniqueFd file(::open("/dev/null", O_RDONLY));
    REQUIRE(file);
    REQUIRE(sender.send(value, file.get()));
    received = receiver.recv_json();
    REQUIRE(received);
    CHECK(received->value.get("id")->as_u64() == 7);
    CHECK(received->descriptor);

    constexpr auto too_big = MAX_FRAME_BYTES + 1;
    const std::array<unsigned char, 4> oversized{
        static_cast<unsigned char>(too_big >> 24), static_cast<unsigned char>(too_big >> 16),
        static_cast<unsigned char>(too_big >> 8), static_cast<unsigned char>(too_big)};
    REQUIRE(::write(sender.native_handle(), oversized.data(), oversized.size()) == 4);
    const auto rejected = receiver.recv_json();
    REQUIRE_FALSE(rejected);
    CHECK(rejected.error().kind == IpcErrorKind::frame_too_large);
}

template <std::size_t Count>
void send_descriptors(const FdChannel& sender, std::string_view body,
                      const std::array<int, Count>& files) {
    std::array<unsigned char, 4> header{0, 0, 0, static_cast<unsigned char>(body.size())};
    std::array<iovec, 2> parts{{{header.data(), header.size()},
                                {const_cast<char*>(body.data()), body.size()}}};
    alignas(cmsghdr) std::array<unsigned char, CMSG_SPACE(sizeof(files))> control{};
    msghdr message{};
    message.msg_iov = parts.data();
    message.msg_iovlen = 2;
    message.msg_control = control.data();
    message.msg_controllen = static_cast<decltype(message.msg_controllen)>(control.size());
    auto* descriptor = CMSG_FIRSTHDR(&message);
    descriptor->cmsg_level = SOL_SOCKET;
    descriptor->cmsg_type = SCM_RIGHTS;
    descriptor->cmsg_len = CMSG_LEN(sizeof(files));
    std::memcpy(CMSG_DATA(descriptor), files.data(), sizeof(files));
    REQUIRE(::sendmsg(sender.native_handle(), &message, MSG_NOSIGNAL)
            == static_cast<ssize_t>(header.size() + body.size()));
}

TEST_CASE("wrong_descriptor_count_is_rejected_without_leaking") {
    auto pair = FdChannel::pair();
    REQUIRE(pair);
    auto& [sender, receiver] = *pair;
    const auto body = core::serialize_json(core::JsonObject{{"id", 1}, {"value", "x"}});
    io::UniqueFd f1(::open("/dev/null", O_RDONLY));
    io::UniqueFd f2(::open("/dev/null", O_RDONLY));
    REQUIRE(f1);
    REQUIRE(f2);
    send_descriptors(sender, body, std::array{f1.get(), f2.get()});
    const auto received = receiver.recv_json();
    REQUIRE_FALSE(received);
    CHECK(received.error().kind == IpcErrorKind::descriptor_contract);
    // The next opens reuse exactly the slots that would hold the received FDs.
    io::UniqueFd next(::open("/dev/null", O_RDONLY));
    io::UniqueFd after(::open("/dev/null", O_RDONLY));
    REQUIRE(next);
    REQUIRE(after);
    CHECK(next.get() == f2.get() + 1);
    CHECK(after.get() == next.get() + 1);
}

TEST_CASE("truncated_control_drops_installed_descriptors") {
    auto pair = FdChannel::pair();
    REQUIRE(pair);
    auto& [sender, receiver] = *pair;
    io::UniqueFd file(::open("/dev/null", O_RDONLY | O_CLOEXEC));
    REQUIRE(file);
    std::array<int, 32> files{};
    files.fill(file.get());
    send_descriptors(sender, "true", files);
    const auto received = receiver.recv_json();
    REQUIRE_FALSE(received);
    CHECK(received.error().kind == IpcErrorKind::descriptor_contract);
    io::UniqueFd next(::open("/dev/null", O_RDONLY));
    REQUIRE(next);
    CHECK(next.get() == file.get() + 1);
}

TEST_CASE("json_failure_drops_the_transferred_descriptor") {
    auto pair = FdChannel::pair();
    REQUIRE(pair);
    auto& [sender, receiver] = *pair;
    io::UniqueFd file(::open("/dev/null", O_RDONLY | O_CLOEXEC));
    REQUIRE(file);
    REQUIRE(sender.send_encoded("{", file.get()));
    const auto received = receiver.recv_json();
    REQUIRE_FALSE(received);
    CHECK(received.error().kind == IpcErrorKind::json);
    io::UniqueFd next(::open("/dev/null", O_RDONLY));
    REQUIRE(next);
    CHECK(next.get() == file.get() + 1);
}

TEST_CASE("directional_request_and_reply_limits_are_exact_and_directional") {
    auto transmit = [](FdChannel& sender, FdChannel& receiver, std::size_t size, char byte) {
        REQUIRE(sender.set_deadline(10s));
        REQUIRE(receiver.set_deadline(10s));
        const core::Json exact(std::string(size - 2, byte));
        std::optional<core::Json> read;
        std::jthread reader([&] {
            auto received = receiver.recv_json();
            if (received) {
                read = std::move(received->value);
            }
        });
        CHECK(sender.send(exact));
        reader.join();
        REQUIRE(read);
        CHECK((*read == exact));
        const auto rejected = sender.send(core::Json(std::string(size - 1, byte)));
        REQUIRE_FALSE(rejected);
        CHECK(rejected.error().kind == IpcErrorKind::frame_too_large);
    };
    {
        auto pair = FdChannel::broker_pair();
        REQUIRE(pair);
        transmit(pair->second, pair->first, MAX_FRAME_BYTES, 'r');
    }
    {
        auto pair = FdChannel::broker_pair();
        REQUIRE(pair);
        transmit(pair->first, pair->second, MAX_SUPERVISOR_REPLY_FRAME_BYTES, 's');
    }
}

TEST_CASE("typed_process_and_http_replies_preserve_bytes_and_flags") {
    auto round_trip = [](wire::Reply reply) {
        auto pair = FdChannel::broker_pair();
        REQUIRE(pair);
        REQUIRE(pair->first.set_deadline(10s));
        REQUIRE(pair->second.set_deadline(10s));
        const auto encoded = wire::encode(reply);
        REQUIRE(encoded);
        std::optional<wire::Reply> decoded;
        std::jthread reader([&] {
            auto frame = pair->second.recv_encoded();
            if (frame) {
                auto value = wire::decode_reply(frame->value);
                if (value) {
                    decoded = std::move(*value);
                }
            }
        });
        CHECK(pair->first.send_encoded(*encoded));
        reader.join();
        REQUIRE(decoded);
        return std::move(*decoded);
    };

    const core::ProcessOutput process{0, false, std::vector<std::uint8_t>(1024 * 1024, 255),
        std::vector<std::uint8_t>(1024 * 1024, 255), false, false, 7};
    const auto received = round_trip(wire::Reply{41, wire::Process{process}});
    CHECK(received.id == 41);
    const auto& output = std::get<wire::Process>(received.response).output;
    CHECK((output == process));

    const core::HttpReply http{200, std::vector<std::uint8_t>(256 * 1024, 255),
        {{core::SafeHeader::content_type, "application/json"}}, false};
    auto reply = round_trip(wire::Reply{42, wire::Http::from_reply(http)});
    CHECK(reply.id == 42);
    const auto received_http = std::move(std::get<wire::Http>(reply.response)).into_reply();
    REQUIRE(received_http);
    CHECK((*received_http == http));
}

TEST_CASE("fragmented_header_and_large_concurrent_reader_preserve_payload") {
    {
        auto pair = FdChannel::pair();
        REQUIRE(pair);
        auto& [sender, receiver] = *pair;
        REQUIRE(receiver.set_deadline(10s));
        const std::string body = R"({"fragmented":true})";
        std::string frame{0, 0, 0, static_cast<char>(body.size())};
        frame += body;
        std::optional<core::Json> read;
        std::jthread reader([&] {
            auto received = receiver.recv_json();
            if (received) {
                read = std::move(received->value);
            }
        });
        for (const auto byte : frame) {
            CHECK(::write(sender.native_handle(), &byte, 1) == 1);
            std::this_thread::sleep_for(1ms);
        }
        reader.join();
        REQUIRE(read);
        REQUIRE(read->get("fragmented"));
        CHECK(read->get("fragmented")->as_bool() == true);
    }
    {
        auto pair = FdChannel::pair();
        REQUIRE(pair);
        auto& [sender, receiver] = *pair;
        REQUIRE(sender.set_deadline(10s));
        REQUIRE(receiver.set_deadline(10s));
        const auto actual = small_send_buffer(sender.native_handle());
        const core::Json large(std::string(200 * 1024, 'x'));
        const auto bytes = core::serialize_json(large);
        REQUIRE(bytes.size() + 4 > static_cast<std::size_t>(actual));
        std::optional<core::Json> read;
        std::jthread reader([&] {
            auto received = receiver.recv_json();
            if (received) {
                read = std::move(received->value);
            }
        });
        CHECK(sender.send_encoded(bytes));
        reader.join();
        REQUIRE(read);
        CHECK((*read == large));
    }
}

TEST_CASE("descriptor_is_transferred_once_with_cloexec_under_partial_send") {
    auto pair = FdChannel::pair();
    REQUIRE(pair);
    auto& [sender, receiver] = *pair;
    REQUIRE(sender.set_deadline(10s));
    REQUIRE(receiver.set_deadline(10s));
    const auto actual = small_send_buffer(sender.native_handle());
    auto filename = std::string("/tmp/wd-ipc-XXXXXX");
    io::UniqueFd file(::mkstemp(filename.data()));
    REQUIRE(file);
    REQUIRE(::unlink(filename.c_str()) == 0);
    const core::Json value(std::string(200 * 1024, 'd'));
    const auto encoded = core::serialize_json(value);
    REQUIRE(encoded.size() + 4 > static_cast<std::size_t>(actual));
    std::optional<Received<core::Json>> read;
    std::jthread reader([&] {
        auto received = receiver.recv_json();
        if (received) {
            read = std::move(*received);
        }
    });
    CHECK(sender.send_encoded(encoded, file.get()));
    reader.join();
    REQUIRE(read);
    CHECK((read->value == value));
    REQUIRE(read->descriptor);
    const auto flags = ::fcntl(read->descriptor.get(), F_GETFD);
    REQUIRE(flags >= 0);
    CHECK((flags & FD_CLOEXEC) != 0);
}

}  // namespace
}  // namespace watchdog::platform
