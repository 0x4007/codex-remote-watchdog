#include <cstdio>
#include <string_view>

int main(int argc, char* argv[]) {
    if (argc == 2 && std::string_view(argv[1]) == "--version") {
        std::puts("watchdog-cpp phase0");
        return 0;
    }
    std::fputs("phase0 unresolved\n", stderr);
    return 78;
}
