#include "transport_stream.hpp"

#include <ada.h>
#include <llhttp.h>
#include <openssl/evp.h>

#include <algorithm>
#include <array>
#include <charconv>
#include <limits>

namespace watchdog::platform::http_detail {
namespace {
using core::SafeHeader;
using Clock = std::chrono::steady_clock;

// Match the ordinary HTTP/1 header limits in the Rust client's Hyper backend.
constexpr std::size_t MAX_HEADERS = 100;
constexpr std::size_t MAX_HEADER_BYTES = 8192 + 4096 * MAX_HEADERS;

bool valid_header_value(std::string_view text) {
    return std::ranges::all_of(text, [](unsigned char c) { return c == '\t' || (c >= 32 && c != 127); });
}

struct Response {
    explicit Response(std::size_t limit) : body_limit(limit) {}
    core::HttpReply reply{0, {}, {}, false};
    std::size_t body_limit, header_bytes = 0, header_count = 0;
    std::array<bool, 2> seen{};
    std::string name, value;
    bool final = false, complete = false;

    bool in_header_budget(std::size_t bytes) {
        header_bytes += bytes;
        return header_bytes <= MAX_HEADER_BYTES;
    }
};

Response& response(llhttp_t* parser) {
    return *static_cast<Response*>(parser->data);
}

int start_message(llhttp_t* parser) {
    auto& state = response(parser);
    state.header_count = state.header_bytes = 0;
    state.seen = {};
    state.reply.headers.clear();
    return 0;
}

int header_name(llhttp_t* parser, const char* data, std::size_t length) {
    auto& state = response(parser);
    if (!state.in_header_budget(length)) return -1;
    state.name.append(data, length);
    return 0;
}

int header_value(llhttp_t* parser, const char* data, std::size_t length) {
    auto& state = response(parser);
    if (!state.in_header_budget(length)) return -1;
    state.value.append(data, length);
    return 0;
}

int finish_header(llhttp_t* parser) {
    auto& state = response(parser);
    if (++state.header_count > MAX_HEADERS || !state.in_header_budget(4)) return -1;
    std::ranges::transform(state.name, state.name.begin(), [](char c) {
        return c >= 'A' && c <= 'Z' ? static_cast<char>(c + ('a' - 'A')) : c;
    });
    std::optional<SafeHeader> key;
    if (state.name == "location") key = SafeHeader::location;
    if (state.name == "content-type") key = SafeHeader::content_type;
    if (key && !(parser->flags & F_TRAILING)) {
        auto& seen = state.seen[*key == SafeHeader::location ? 0U : 1U];
        if (!seen && std::ranges::all_of(state.value, [](unsigned char c) {
                return c == '\t' || (c >= 32 && c < 127);
            })) {
            const auto last = state.value.find_last_not_of(" \t");
            state.value.resize(last == std::string::npos ? 0 : last + 1);
            state.reply.headers.emplace(*key, std::move(state.value));
        }
        seen = true;
    }
    state.name.clear();
    state.value.clear();
    return 0;
}

int finish_headers(llhttp_t* parser) {
    auto& state = response(parser);
    const auto status = llhttp_get_status_code(parser);
    if (status < 100 || status > 999) return -1;
    state.reply.status = static_cast<std::uint16_t>(status);
    state.final = status >= 200 || status == 101;
    if (status == 101) {
        state.complete = true;
        return HPE_PAUSED;
    }
    return 0;
}

int body(llhttp_t* parser, const char* data, std::size_t length) {
    auto& state = response(parser);
    const auto count = std::min(length, state.body_limit - state.reply.body.size());
    state.reply.body.insert(state.reply.body.end(), data, data + count);
    if (count < length) {
        state.reply.truncated = true;
        return HPE_USER;
    }
    return 0;
}

int finish_message(llhttp_t* parser) {
    auto& state = response(parser);
    if (!state.final) return 0;
    state.complete = true;
    return HPE_PAUSED;
}

Result<core::HttpReply> read_response(Stream& stream, std::size_t limit) {
    llhttp_settings_t settings;
    llhttp_settings_init(&settings);
    settings.on_message_begin = start_message;
    settings.on_status = [](llhttp_t* parser, const char*, std::size_t bytes) {
        return response(parser).in_header_budget(bytes) ? 0 : -1;
    };
    settings.on_header_field = header_name;
    settings.on_header_value = header_value;
    settings.on_header_value_complete = finish_header;
    settings.on_headers_complete = finish_headers;
    settings.on_body = body;
    settings.on_message_complete = finish_message;
    llhttp_t parser;
    llhttp_init(&parser, HTTP_RESPONSE, &settings);
    Response state(limit);
    parser.data = &state;

    std::array<char, 16 * 1024> buffer{};
    for (;;) {
        const auto n = stream.read(buffer);
        if (!n) return n.error();
        const auto code = *n ? llhttp_execute(&parser, buffer.data(), *n) : llhttp_finish(&parser);
        if (state.complete || state.reply.truncated) return std::move(state.reply);
        if (code != HPE_OK || *n == 0) return Error::transport;
    }
}

std::optional<std::string> url_authorization(const ada::url_aggregator& url) {
    if (!url.has_credentials()) return std::nullopt;
    const auto unquote = [](std::string_view text) { return ada::unicode::percent_decode(text, text.find('%')); };
    auto user = unquote(url.get_username());
    if (!core::valid_utf8(user)) return std::nullopt;
    const auto password = unquote(url.get_password());
    if (user.empty() && (!core::valid_utf8(password) || password.empty())) return std::nullopt;
    user += ':';
    if (core::valid_utf8(password)) user += password;
    if (user.size() > static_cast<std::size_t>(std::numeric_limits<int>::max() / 2)) return std::nullopt;
    std::string encoded(4 * ((user.size() + 2) / 3) + 1, '\0');
    const auto n = EVP_EncodeBlock(reinterpret_cast<unsigned char*>(encoded.data()),
                                   reinterpret_cast<const unsigned char*>(user.data()), static_cast<int>(user.size()));
    encoded.resize(static_cast<std::size_t>(n));
    return "Basic " + encoded;
}
}  // namespace

Result<core::HttpReply> exchange(const Request& request, std::size_t body_limit, std::chrono::milliseconds timeout) {
    return exchange_with_resolver(request, body_limit, timeout, {});
}

Result<core::HttpReply> exchange_with_resolver(const Request& request, std::size_t body_limit,
                                               std::chrono::milliseconds timeout,
                                               const Resolver& resolver) {
    const auto deadline = Clock::now() + timeout;
    const auto url = ada::parse(request.url);
    if (!url || (url->get_protocol() != "http:" && url->get_protocol() != "https:") ||
        url->get_hostname().empty()) return Error::invalid_request;
    const bool tls = url->get_protocol() == "https:";
    std::uint16_t port = tls ? 443 : 80;
    const auto port_field = url->get_port();
    if (!port_field.empty()) {
        const auto [end, err] = std::from_chars(port_field.data(), port_field.data() + port_field.size(), port);
        if (err != std::errc{} || end != port_field.data() + port_field.size()) return Error::invalid_request;
    }

    std::string bytes = request.method + " ";
    bytes += url->get_pathname();
    bytes += url->has_search() && url->get_search().empty() ? "?" : url->get_search();
    bytes += " HTTP/1.1\r\nhost: ";
    bytes += url->get_host();
    bytes += "\r\nuser-agent: codex-remote-watchdog/1\r\n";
    if (const auto basic = url_authorization(*url)) bytes += "authorization: " + *basic + "\r\n";
    bool has_accept = false;
    for (const auto& [key, value] : request.headers) {
        // Names come from the closed endpoint table. Values can include operator
        // or wire data and must pass HTTP field validation before opening a socket.
        if (!valid_header_value(value)) return Error::invalid_request;
        has_accept |= key == "accept";
        bytes += key + ": " + value + "\r\n";
    }
    if (!has_accept) bytes += "accept: */*\r\n";
    if (request.body) bytes += "content-length: " + std::to_string(request.body->size()) + "\r\n";
    bytes += "\r\n";
    if (request.body) bytes += *request.body;

    auto host = url->get_hostname();
    if (host.starts_with('[') && host.ends_with(']')) host = host.substr(1, host.size() - 2);
    auto stream = Stream::connect(std::string(host), port, tls, deadline, resolver);
    if (!stream) return stream.error();
    const auto sent = stream->write_all(bytes);
    if (!sent) return sent.error();
    return read_response(*stream, body_limit);
}
}  // namespace watchdog::platform::http_detail
