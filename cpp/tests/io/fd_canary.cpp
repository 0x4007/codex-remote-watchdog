#include <array>
#include <cerrno>
#include <charconv>
#include <cstring>
#include <string_view>

#include <fcntl.h>
#include <unistd.h>

namespace {

int parse_descriptor(std::string_view text) {
    int descriptor = -1;
    const auto [end, error] = std::from_chars(text.data(), text.data() + text.size(), descriptor);
    if (error != std::errc{} || end != text.data() + text.size()) {
        return -1;
    }
    return descriptor;
}

}  // namespace

int main(int argc, char* argv[]) {
    if ((argc != 3 && argc != 4) || std::string_view(argv[1]) != "fd") {
        return 64;
    }
    const int channel = parse_descriptor(argv[2]);
    if (channel < 0) {
        return 64;
    }
    if (argc == 4) {
        const int unrelated = parse_descriptor(argv[3]);
        if (unrelated < 0 || ::fcntl(unrelated, F_GETFD) != -1 || errno != EBADF) {
            return 1;
        }
    }
    if (::write(channel, "ping", 4) != 4) {
        return 1;
    }
    std::array<char, 4> pong{};
    std::size_t received = 0;
    while (received < pong.size()) {
        const auto count = ::read(channel, pong.data() + received, pong.size() - received);
        if (count < 0 && errno == EINTR) {
            continue;
        }
        if (count <= 0) {
            return 1;
        }
        received += static_cast<std::size_t>(count);
    }
    if (std::string_view(pong.data(), pong.size()) != "pong") {
        return 1;
    }
    constexpr std::string_view started = "started=1\n";
    return ::write(STDOUT_FILENO, started.data(), started.size()) ==
            static_cast<ssize_t>(started.size()) ? 0 : 1;
}
