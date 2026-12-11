add_executable(watchdog_io_fd_canary fd_canary.cpp)

add_executable(watchdog_io_tests process_test.cpp rpc_test.cpp ssh_test.cpp)
target_compile_definitions(watchdog_io_tests PRIVATE
  WATCHDOG_IO_FD_CANARY="$<TARGET_FILE:watchdog_io_fd_canary>")
target_link_libraries(watchdog_io_tests PRIVATE watchdog_io watchdog_doctest Threads::Threads)
if(TARGET OpenSSL::Crypto)
  target_compile_definitions(watchdog_io_tests PRIVATE WATCHDOG_IO_USE_OPENSSL)
  target_link_libraries(watchdog_io_tests PRIVATE OpenSSL::Crypto)
endif()
add_dependencies(watchdog_io_tests watchdog_io_fd_canary)
add_test(NAME io.adapters COMMAND watchdog_io_tests)
set_tests_properties(io.adapters PROPERTIES TIMEOUT 20)
