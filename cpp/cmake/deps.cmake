# Keep the pinned source targets independent of watchdog's warning policy.
include_guard(GLOBAL)
enable_language(C)
set(watchdog_vendor_dir "${CMAKE_CURRENT_LIST_DIR}/../third_party")

add_library(watchdog_simdjson STATIC "${watchdog_vendor_dir}/simdjson/simdjson.cpp")
target_compile_features(watchdog_simdjson PUBLIC cxx_std_20)
target_include_directories(watchdog_simdjson SYSTEM PUBLIC "${watchdog_vendor_dir}/simdjson")

add_library(watchdog_ada STATIC "${watchdog_vendor_dir}/ada/src/ada.cpp")
target_compile_features(watchdog_ada PUBLIC cxx_std_20)
target_include_directories(watchdog_ada SYSTEM PUBLIC "${watchdog_vendor_dir}/ada/include")

add_library(watchdog_llhttp STATIC
  "${watchdog_vendor_dir}/llhttp/src/api.c"
  "${watchdog_vendor_dir}/llhttp/src/http.c"
  "${watchdog_vendor_dir}/llhttp/src/llhttp.c")
target_compile_features(watchdog_llhttp PRIVATE c_std_99)
target_include_directories(watchdog_llhttp SYSTEM PUBLIC "${watchdog_vendor_dir}/llhttp/include")

add_library(watchdog_tomlplusplus INTERFACE)
target_include_directories(watchdog_tomlplusplus SYSTEM INTERFACE
  "${watchdog_vendor_dir}/tomlplusplus/include")
target_compile_features(watchdog_tomlplusplus INTERFACE cxx_std_20)

find_package(Threads REQUIRED)
if(APPLE)
  # The Unix WebSocket client can also use the SDK's CommonCrypto.
  find_package(OpenSSL QUIET COMPONENTS Crypto)
else()
  find_package(OpenSSL REQUIRED COMPONENTS Crypto)
endif()

# Phase 1 uses native Unix descriptors. Make standalone Asio available to
# consumers that select an Asio-based adapter in a later phase.
find_path(WATCHDOG_ASIO_INCLUDE_DIR asio.hpp)
if(WATCHDOG_ASIO_INCLUDE_DIR)
  add_library(watchdog_asio INTERFACE)
  target_compile_definitions(watchdog_asio INTERFACE ASIO_STANDALONE)
  target_include_directories(watchdog_asio SYSTEM INTERFACE "${WATCHDOG_ASIO_INCLUDE_DIR}")
  target_link_libraries(watchdog_asio INTERFACE Threads::Threads)
endif()
