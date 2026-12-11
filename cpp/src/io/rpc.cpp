#include "watchdog/io/rpc.hpp"

#include "websocket.hpp"

#include <algorithm>
#include <array>
#include <limits>

namespace watchdog::io {
namespace {

using core::ClientInfo;
using core::InitializeResult;
using core::Json;
using core::JsonObject;
using core::Result;
using core::RpcError;
using core::RpcErrorKind;
using core::RpcNotification;
using detail::Deadline;
using detail::Opcode;
using detail::SteadyClock;
using detail::WebSocket;
using detail::deadline_after;

// Serde's struct decoder accepts a named object or a positional sequence.
// Known names may occur only once, with unknown extensions ignored.
template <std::size_t Size>
std::optional<std::array<const Json*, Size>> fields(
    const Json& input, const std::array<std::string_view, Size>& names) {
    std::array<const Json*, Size> decoded{};
    if (const auto* object = input.as_object()) {
        for (const auto& [name, value] : *object) {
            const auto field = std::ranges::find(names, name);
            if (field == names.end()) {
                continue;
            }
            const auto index = static_cast<std::size_t>(field - names.begin());
            if (decoded[index] != nullptr) {
                return std::nullopt;
            }
            decoded[index] = &value;
        }
        return decoded;
    }
    if (const auto* array = input.as_array(); array != nullptr && array->size() <= Size) {
        for (std::size_t index = 0; index < array->size(); ++index) {
            decoded[index] = &(*array)[index];
        }
        return decoded;
    }
    return std::nullopt;
}

const Json* non_null(const Json* value) noexcept {
    return value == nullptr || value->is_null() ? nullptr : value;
}

struct InboundFrame {
    std::optional<std::uint64_t> id;
    const std::string* method;
    const Json* params;
    const Json* result;
    std::optional<RpcError> error;
    bool has_jsonrpc;
};

Result<InboundFrame, RpcError> decode_frame(const Json& input) {
    static constexpr std::array<std::string_view, 6> names{
        "id", "method", "params", "result", "error", "jsonrpc",
    };
    const auto decoded = fields(input, names);
    if (!decoded) {
        return RpcError{RpcErrorKind::json};
    }
    const auto [id, method, params, result, error, jsonrpc] = *decoded;
    const auto* method_name = method == nullptr ? nullptr : method->as_string();
    if (non_null(method) != nullptr && method_name == nullptr) {
        return RpcError{RpcErrorKind::json};
    }
    // Any jsonrpc member is a protocol violation, including an explicit null.
    InboundFrame frame{id == nullptr ? std::nullopt : id->as_u64(), method_name,
                       params, result, std::nullopt, jsonrpc != nullptr};
    if (non_null(error) != nullptr) {
        static constexpr std::array<std::string_view, 2> error_fields{"code", "message"};
        const auto error_body = fields(*error, error_fields);
        if (!error_body) {
            return RpcError{RpcErrorKind::json};
        }
        const auto [code, message] = *error_body;
        const auto number = code == nullptr ? std::nullopt : code->as_i64();
        const auto* text = message == nullptr ? nullptr : message->as_string();
        if ((non_null(code) != nullptr && !number) || (non_null(message) != nullptr && text == nullptr)) {
            return RpcError{RpcErrorKind::json};
        }
        frame.error = RpcError{.kind = RpcErrorKind::response,
                               .response_code = number.value_or(-32000),
                               .response_message = text == nullptr ? "unknown error" : *text};
    }
    return frame;
}

Json normalize(const Json* value) {
    return value == nullptr ? Json() : core::sorted_json(*value);
}

}  // namespace

struct RpcSession::Impl {
    WebSocket websocket;
    RpcDeadlines deadlines;
    std::uint64_t next_id = 1;
    std::vector<RpcNotification> notifications;
    bool closed = false;

    Result<void, RpcError> send(Opcode opcode, std::string_view payload,
                                std::optional<Deadline> request_deadline = std::nullopt) {
        const auto write_deadline = deadline_after(SteadyClock::now(), deadlines.write);
        if (request_deadline && *request_deadline <= write_deadline) {
            return websocket.send(opcode, payload, *request_deadline, RpcErrorKind::read_timeout);
        }
        return websocket.send(opcode, payload, write_deadline, RpcErrorKind::write_timeout);
    }

    Result<std::string, RpcError> read_text(Deadline deadline) {
        while (true) {
            auto message = websocket.read(deadline);
            if (!message) {
                return message.error();
            }
            switch (message->opcode) {
            case Opcode::text:
                return std::move(message->payload);
            case Opcode::binary:
                return RpcError{RpcErrorKind::framing};
            case Opcode::ping:
                if (auto sent = send(Opcode::pong, message->payload, deadline); !sent) {
                    return sent.error();
                }
                break;
            case Opcode::close:
                closed = true;
                return RpcError{RpcErrorKind::eof};
            case Opcode::pong:
                break;
            case Opcode::continuation:
                return RpcError{RpcErrorKind::framing};
            }
        }
    }

    void remember_notification(const InboundFrame& frame) {
        notifications.push_back(RpcNotification{*frame.method, normalize(frame.params)});
        if (notifications.size() > MAX_NOTIFICATIONS) {
            notifications.erase(notifications.begin());
        }
    }
};

RpcSession::RpcSession(std::unique_ptr<Impl> impl) noexcept : impl_(std::move(impl)) {}
RpcSession::~RpcSession() = default;
RpcSession::RpcSession(RpcSession&&) noexcept = default;
RpcSession& RpcSession::operator=(RpcSession&&) noexcept = default;

Result<RpcSession, RpcError> RpcSession::connect_unix(const std::filesystem::path& path,
                                                       RpcDeadlines deadlines) {
    auto stream = detail::connect_unix_socket(path, deadline_after(SteadyClock::now(), deadlines.connect));
    if (!stream) {
        return stream.error();
    }
    return from_stream(std::move(*stream), deadlines);
}

Result<RpcSession, RpcError> RpcSession::from_stream(UniqueFd stream, RpcDeadlines deadlines) {
    auto upgraded = WebSocket::upgrade(std::move(stream), deadline_after(SteadyClock::now(), deadlines.handshake));
    if (!upgraded) {
        return upgraded.error();
    }
    return RpcSession(std::make_unique<Impl>(Impl{std::move(*upgraded), deadlines, 1, {}, false}));
}

Result<Json, RpcError> RpcSession::request(std::string_view method, Json params) {
    if (!impl_ || impl_->closed) {
        return RpcError{RpcErrorKind::closed};
    }
    if (impl_->next_id == std::numeric_limits<std::uint64_t>::max()) {
        return RpcError{RpcErrorKind::framing};
    }
    const auto id = impl_->next_id++;
    const auto frame = core::serialize_json(JsonObject{{"id", id}, {"method", method},
                                                        {"params", core::sorted_json(params)}});
    if (!core::valid_utf8(frame)) {
        return RpcError{RpcErrorKind::json};
    }
    const auto deadline = deadline_after(SteadyClock::now(), impl_->deadlines.read);
    if (auto sent = impl_->send(Opcode::text, frame, deadline); !sent) {
        return sent.error();
    }
    while (true) {
        auto text = impl_->read_text(deadline);
        if (!text) {
            return text.error();
        }
        const auto parsed = core::parse_json(*text);
        if (!parsed) {
            return RpcError{RpcErrorKind::json};
        }
        auto inbound = decode_frame(*parsed);
        if (!inbound) {
            return inbound.error();
        }
        if (inbound->has_jsonrpc) {
            return RpcError{RpcErrorKind::framing};
        }
        if (inbound->method != nullptr && !inbound->id) {
            impl_->remember_notification(*inbound);
            continue;
        }
        if (inbound->id != id) {
            continue;
        }
        if (inbound->error) {
            return std::move(*inbound->error);
        }
        return normalize(inbound->result);
    }
}

Result<void, RpcError> RpcSession::notify(std::string_view method, std::optional<Json> params) {
    if (!impl_ || impl_->closed) {
        return RpcError{RpcErrorKind::closed};
    }
    JsonObject fields{{"method", method}};
    if (params) {
        fields.emplace_back("params", core::sorted_json(*params));
    }
    const auto frame = core::serialize_json(std::move(fields));
    if (!core::valid_utf8(frame)) {
        return RpcError{RpcErrorKind::json};
    }
    return impl_->send(Opcode::text, frame);
}

Result<InitializeResult, RpcError> RpcSession::initialize(const ClientInfo& client) {
    JsonObject params{
        {"clientInfo", JsonObject{{"name", client.name}, {"version", client.version},
                                   {"title", client.title ? Json(*client.title) : Json()}}},
        {"capabilities", JsonObject{{"experimentalApi", true}}},
    };
    auto initialized = request("initialize", std::move(params));
    if (!initialized) {
        return initialized.error();
    }
    auto* result = initialized->as_object();
    if (result == nullptr) {
        return RpcError{RpcErrorKind::json};
    }
    InitializeResult decoded;
    if (const auto* home = non_null(initialized->get("codexHome"))) {
        const auto* path = home->as_string();
        if (path == nullptr) {
            return RpcError{RpcErrorKind::json};
        }
        decoded.codex_home = *path;
    }
    std::erase_if(*result, [](const auto& value) { return value.first == "codexHome"; });
    decoded.extra = std::move(*result);

    if (auto notified = notify("initialized"); !notified) {
        return notified.error();
    }
    return decoded;
}

std::span<const RpcNotification> RpcSession::notifications() const noexcept {
    return impl_ == nullptr ? std::span<const RpcNotification>{} : std::span(impl_->notifications);
}

void RpcSession::close() noexcept {
    if (!impl_) {
        return;
    }
    if (!impl_->closed) {
        impl_->closed = true;
        try {
            static_cast<void>(impl_->send(Opcode::close, ""));
        } catch (...) {
            // Close is best effort. The descriptor is released in every case.
        }
    }
    impl_->websocket.disconnect();
}

}  // namespace watchdog::io
