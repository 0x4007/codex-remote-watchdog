add_library(watchdog_io STATIC fd.cpp process.cpp rpc.cpp ssh.cpp websocket.cpp)
target_compile_features(watchdog_io PUBLIC cxx_std_20)
target_link_libraries(watchdog_io PUBLIC watchdog_core PRIVATE Threads::Threads watchdog_llhttp)

if(TARGET OpenSSL::Crypto)
  target_compile_definitions(watchdog_io PRIVATE WATCHDOG_IO_USE_OPENSSL)
  target_link_libraries(watchdog_io PRIVATE OpenSSL::Crypto)
endif()
