#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include <doctest.h>

#include <csignal>
#include <cstdio>
#include <iostream>

namespace {
// Rust test binaries ignore SIGPIPE and flush their test output. Match that
// disposition so a fixture peer closing a socket cannot kill the suite, and so
// a failing case is visible even if a fixture process terminates unexpectedly.
const bool test_process_setup = [] {
    std::signal(SIGPIPE, SIG_IGN);
    std::setvbuf(stdout, nullptr, _IONBF, 0);
    std::setvbuf(stderr, nullptr, _IONBF, 0);
    std::cout.setf(std::ios::unitbuf);
    std::cerr.setf(std::ios::unitbuf);
    return true;
}();
}  // namespace
