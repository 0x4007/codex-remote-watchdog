#include "fixtures.hpp"
#include "../../src/platform/transport_internal.hpp"
#include "watchdog/io/fd.hpp"
#include "watchdog/platform/transport.hpp"

#include <array>
#include <atomic>
#include <chrono>
#include <cstring>
#include <functional>
#include <future>
#include <memory>
#include <netinet/in.h>
#include <openssl/ec.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>
#include <utility>

namespace watchdog::platform::tests {
namespace {

using namespace std::chrono_literals;
using Clock = std::chrono::steady_clock;
using Key = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;
using Certificate = std::unique_ptr<X509, decltype(&X509_free)>;

struct Identity {
    Key key;
    Certificate certificate;
};

Key ephemeral_key() {
    const std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)> generator(
        EVP_PKEY_CTX_new_id(EVP_PKEY_EC, nullptr), EVP_PKEY_CTX_free);
    REQUIRE(generator);
    REQUIRE(EVP_PKEY_keygen_init(generator.get()) == 1);
    REQUIRE(EVP_PKEY_CTX_set_ec_paramgen_curve_nid(generator.get(), NID_X9_62_prime256v1) == 1);
    EVP_PKEY* generated = nullptr;
    REQUIRE(EVP_PKEY_keygen(generator.get(), &generated) == 1);
    return Key(generated, EVP_PKEY_free);
}

void extension(X509* subject, X509* issuer, int type, const char* description) {
    X509V3_CTX context{};
    X509V3_set_ctx(&context, issuer, subject, nullptr, nullptr, 0);
    const std::unique_ptr<X509_EXTENSION, decltype(&X509_EXTENSION_free)> value(
        X509V3_EXT_conf_nid(nullptr, &context, type, description), X509_EXTENSION_free);
    REQUIRE(value);
    REQUIRE(X509_add_ext(subject, value.get(), -1) == 1);
}

Identity identity(const char* name, long serial, const Identity* issuer = nullptr, bool dns_san = true) {
    Identity result{ephemeral_key(), Certificate(X509_new(), X509_free)};
    auto* cert = result.certificate.get();
    REQUIRE(cert != nullptr);
    REQUIRE(X509_set_version(cert, 2) == 1);
    REQUIRE(ASN1_INTEGER_set(X509_get_serialNumber(cert), serial) == 1);
    REQUIRE(X509_gmtime_adj(X509_getm_notBefore(cert), -3600) != nullptr);
    REQUIRE(X509_gmtime_adj(X509_getm_notAfter(cert), 3600) != nullptr);
    REQUIRE(X509_set_pubkey(cert, result.key.get()) == 1);
    // OpenSSL 4.1 returns a const subject name; the certificate still owns a
    // mutable X509_NAME here, and this fixture must add the CN in place.
    auto* subject = const_cast<X509_NAME*>(X509_get_subject_name(cert));
    REQUIRE(subject != nullptr);
    REQUIRE(X509_NAME_add_entry_by_txt(subject, "CN", MBSTRING_ASC,
        reinterpret_cast<const unsigned char*>(name), -1, -1, 0) == 1);
    auto* issuer_cert = issuer ? issuer->certificate.get() : cert;
    REQUIRE(X509_set_issuer_name(cert, X509_get_subject_name(issuer_cert)) == 1);
    if (issuer) {
        extension(cert, issuer_cert, NID_basic_constraints, "critical,CA:FALSE");
        extension(cert, issuer_cert, NID_key_usage, "critical,digitalSignature");
        extension(cert, issuer_cert, NID_ext_key_usage, "serverAuth");
        if (dns_san) {
            extension(cert, issuer_cert, NID_subject_alt_name, "DNS:localhost");
        }
    } else {
        extension(cert, issuer_cert, NID_basic_constraints, "critical,CA:TRUE");
        extension(cert, issuer_cert, NID_key_usage, "critical,keyCertSign,cRLSign");
    }
    REQUIRE(X509_sign(cert, issuer ? issuer->key.get() : result.key.get(), EVP_sha256()) > 0);
    return result;
}

class TrustFile {
public:
    explicit TrustFile(X509* certificate) {
        const auto path = directory_.path / "trusted-ca.pem";
        // Only the public certificate is written. Signing keys stay in memory.
        const std::unique_ptr<BIO, decltype(&BIO_free)> output(BIO_new_file(path.c_str(), "w"), BIO_free);
        REQUIRE(output);
        REQUIRE(PEM_write_bio_X509(output.get(), certificate) == 1);
        REQUIRE(BIO_flush(output.get()) == 1);
        if (const auto* current = std::getenv("SSL_CERT_FILE")) {
            previous_ = current;
        }
        REQUIRE(::setenv("SSL_CERT_FILE", path.c_str(), 1) == 0);
    }

    ~TrustFile() {
        if (previous_) {
            static_cast<void>(::setenv("SSL_CERT_FILE", previous_->c_str(), 1));
        } else {
            static_cast<void>(::unsetenv("SSL_CERT_FILE"));
        }
    }

    TrustFile(const TrustFile&) = delete;
    TrustFile& operator=(const TrustFile&) = delete;

private:
    TempDir directory_{"wd-tls-trust"};
    std::optional<std::string> previous_;
};

struct PeerActions {
    std::function<void()> before_handshake{};
    std::function<bool(SSL*)> send_body{};
};

enum class Observed { no_connection, connected, handshake, request, headers, response };

bool send_text(SSL* connection, std::string_view text) {
    while (!text.empty()) {
        std::size_t sent = 0;
        if (SSL_write_ex(connection, text.data(), text.size(), &sent) != 1 || sent == 0) {
            return false;
        }
        text.remove_prefix(sent);
    }
    return true;
}

class TlsPeer {
public:
    explicit TlsPeer(const Identity& server_identity, PeerActions actions = {})
        : context_(SSL_CTX_new(TLS_server_method()), SSL_CTX_free),
          listener_(::socket(AF_INET, SOCK_STREAM, 0)) {
        REQUIRE(context_);
        REQUIRE(SSL_CTX_use_certificate(context_.get(), server_identity.certificate.get()) == 1);
        REQUIRE(SSL_CTX_use_PrivateKey(context_.get(), server_identity.key.get()) == 1);
        REQUIRE(listener_);
        sockaddr_in address{};
        address.sin_family = AF_INET;
        address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        REQUIRE(::bind(listener_.get(), reinterpret_cast<const sockaddr*>(&address), sizeof(address)) == 0);
        REQUIRE(::listen(listener_.get(), 1) == 0);
        auto length = static_cast<socklen_t>(sizeof(address));
        REQUIRE(::getsockname(listener_.get(), reinterpret_cast<sockaddr*>(&address), &length) == 0);
        port_ = ntohs(address.sin_port);
        std::memcpy(&address_.storage, &address, sizeof(address));
        address_.size = length;
        serving_ = std::async(std::launch::async, [this, actions = std::move(actions)] { return serve(actions); });
    }

    [[nodiscard]] std::string base(std::string_view host = "localhost") const {
        return "https://" + std::string(host) + ':' + std::to_string(port_);
    }

    [[nodiscard]] http_detail::Address address() const { return address_; }
    [[nodiscard]] Observed finish() { return serving_.get(); }

private:
    [[nodiscard]] Observed serve(const PeerActions& actions) const {
        pollfd listening{listener_.get(), POLLIN, 0};
        if (::poll(&listening, 1, 4000) <= 0) {
            return Observed::no_connection;
        }
        io::UniqueFd accepted(::accept(listener_.get(), nullptr, nullptr));
        if (!accepted) {
            return Observed::no_connection;
        }
        const timeval timeout{2, 0};
        if (::setsockopt(accepted.get(), SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) != 0
            || ::setsockopt(accepted.get(), SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout)) != 0) {
            return Observed::connected;
        }
        sigset_t signals;
        sigemptyset(&signals);
        sigaddset(&signals, SIGPIPE);
        // This worker thread does not outlive the accepted socket.
        if (::pthread_sigmask(SIG_BLOCK, &signals, nullptr) != 0) {
            return Observed::connected;
        }
        const std::unique_ptr<SSL, decltype(&SSL_free)> connection(SSL_new(context_.get()), SSL_free);
        if (actions.before_handshake) actions.before_handshake();
        if (!connection || SSL_set_fd(connection.get(), accepted.get()) != 1
            || SSL_accept(connection.get()) != 1) {
            return Observed::connected;
        }
        std::array<char, 128> buffer{};
        std::string headers;
        while (headers.size() < 2048 && headers.find("\r\n\r\n") == std::string::npos) {
            std::size_t count = 0;
            if (SSL_read_ex(connection.get(), buffer.data(), buffer.size(), &count) != 1 || count == 0) {
                return Observed::handshake;
            }
            headers.append(buffer.data(), count);
        }
        if (!headers.starts_with("GET /release HTTP/1.1\r\n") || !headers.ends_with("\r\n\r\n")) {
            return Observed::handshake;
        }
        if (!send_text(connection.get(), "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\n"
                                        "content-length: 7\r\nconnection: close\r\n\r\n")) {
            return Observed::request;
        }
        const auto body_sent = actions.send_body ? actions.send_body(connection.get())
                                                 : send_text(connection.get(), "fixture");
        if (!body_sent) {
            return Observed::headers;
        }
        static_cast<void>(SSL_shutdown(connection.get()));
        return Observed::response;
    }

    std::unique_ptr<SSL_CTX, decltype(&SSL_CTX_free)> context_;
    io::UniqueFd listener_;
    std::uint16_t port_ = 0;
    http_detail::Address address_;
    std::future<Observed> serving_;
};

TEST_CASE("transport TLS verifies trust and the endpoint hostname") {
    const auto ca = identity("Watchdog TLS fixture CA", 1);
    const TrustFile trust(ca.certificate.get());
    const auto localhost = identity("localhost", 2, &ca);
    {
        TlsPeer peer(localhost);
        const auto reply = Transport(Endpoints::fixture(peer.base()), 2s).send(
            core::network::LatestStableRelease{});
        CHECK(peer.finish() == Observed::response);
        REQUIRE(reply);
        CHECK(reply->status == 200);
        CHECK(std::string(reply->body.begin(), reply->body.end()) == "fixture");
    }
    {
        TlsPeer peer(localhost);
        const auto reply = Transport(Endpoints::fixture(peer.base("127.0.0.1")), 2s).send(
            core::network::LatestStableRelease{});
        CHECK(peer.finish() == Observed::connected);
        REQUIRE_FALSE(reply);
        CHECK(reply.error() == core::RuntimeError::transport);
    }
    {
        const auto common_name_only = identity("localhost", 3, &ca, false);
        TlsPeer peer(common_name_only);
        const auto reply = Transport(Endpoints::fixture(peer.base()), 2s).send(
            core::network::LatestStableRelease{});
        CHECK(peer.finish() == Observed::connected);
        REQUIRE_FALSE(reply);
        CHECK(reply.error() == core::RuntimeError::transport);
    }
    {
        const auto other_ca = identity("Other TLS fixture CA", 4);
        const auto untrusted = identity("localhost", 5, &other_ca);
        TlsPeer peer(untrusted);
        const auto reply = Transport(Endpoints::fixture(peer.base()), 2s).send(
            core::network::LatestStableRelease{});
        CHECK(peer.finish() == Observed::connected);
        REQUIRE_FALSE(reply);
        CHECK(reply.error() == core::RuntimeError::transport);
    }
}

TEST_CASE("transport TLS deadlines cover handshake and response with one budget") {
    const auto ca = identity("Watchdog TLS deadline CA", 1);
    const TrustFile trust(ca.certificate.get());
    const auto localhost = identity("localhost", 2, &ca);
    {
        TlsPeer peer(localhost, {.before_handshake = [] { std::this_thread::sleep_for(300ms); }});
        const auto start = Clock::now();
        const auto reply = Transport(Endpoints::fixture(peer.base()), 80ms).send(
            core::network::LatestStableRelease{});
        const auto elapsed = Clock::now() - start;
        CHECK(peer.finish() == Observed::connected);
        REQUIRE_FALSE(reply);
        CHECK(reply.error() == core::RuntimeError::deadline);
        CHECK(elapsed >= 80ms);
        CHECK(elapsed < 300ms);
    }
    {
        constexpr auto budget = 4s;
        const auto epoch = Clock::now();
        std::atomic<std::chrono::seconds> elapsed{0s};
        std::promise<void> observed_expiry;
        const auto expiry = observed_expiry.get_future();
        bool expiry_seen = false;
        const auto now = [&] {
            const auto age = elapsed.load();
            if (age == budget && !std::exchange(expiry_seen, true)) observed_expiry.set_value();
            return epoch + age;
        };
        TlsPeer peer(localhost, {
            .before_handshake = [&] { elapsed.store(2s); },
            .send_body = [&](SSL* connection) {
                // TLS, the complete request and response headers precede expiry.
                // One byte wakes a pending read. Hold the rest until the client
                // samples the expired clock, even if it is already in SSL_read.
                elapsed.store(budget);
                return send_text(connection, "f") && expiry.wait_for(2s) == std::future_status::ready
                    && send_text(connection, "ixture");
            },
        });
        const auto resolve = [&](const std::string&, std::uint16_t, Clock::time_point) {
            // A full budget renewed in any later phase would let the reply through.
            elapsed.store(1s);
            return std::vector{peer.address()};
        };
        const http_detail::Request request{"GET", peer.base() + "/release", {}, {}};
        const auto reply = http_detail::exchange_with_resolver(request, core::MAX_NETWORK_BODY_BYTES,
                                                              budget, resolve, now);
        CHECK(peer.finish() >= Observed::headers);
        CHECK(expiry_seen);
        REQUIRE_FALSE(reply);
        CHECK(reply.error() == core::RuntimeError::deadline);
    }
}

}  // namespace
}  // namespace watchdog::platform::tests
