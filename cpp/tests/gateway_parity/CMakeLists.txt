set(WATCHDOG_GATEWAY_RUST_REFERENCE "" CACHE PATH "Existing checkout of the pinned Rust gateway recovery reference")

find_package(Python3 REQUIRED COMPONENTS Interpreter)
find_program(CARGO_EXECUTABLE cargo REQUIRED)
find_program(GIT_EXECUTABLE git REQUIRED)
set(reference "${WATCHDOG_GATEWAY_RUST_REFERENCE}")
if(reference)
  file(GLOB_RECURSE reference_sources CONFIGURE_DEPENDS "${reference}/native/src/*.rs")
  list(APPEND reference_sources "${reference}/native/Cargo.toml" "${reference}/native/Cargo.lock")
endif()
set(rust_peer "${CMAKE_CURRENT_BINARY_DIR}/gateway_rust_peer")
add_custom_command(OUTPUT "${rust_peer}"
  COMMAND "${Python3_EXECUTABLE}" -B "${CMAKE_CURRENT_SOURCE_DIR}/build_rust_peer.py"
    "${reference}" "${rust_peer}" "${CARGO_EXECUTABLE}" "${GIT_EXECUTABLE}"
  DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/build_rust_peer.py" "${CMAKE_CURRENT_SOURCE_DIR}/rust_peer.rs"
    "${PROJECT_SOURCE_DIR}/scripts/prepare_engine_fixtures.py" ${reference_sources}
  COMMENT "Building the pinned Rust gateway recovery peer" VERBATIM)
add_custom_target(watchdog_gateway_rust_peer DEPENDS "${rust_peer}")
if(TARGET watchdog_engine_fixtures)
  # The ordinary engine peers populate Cargo's cache from the same lockfile.
  add_dependencies(watchdog_gateway_rust_peer watchdog_engine_fixtures)
endif()

add_executable(watchdog_gateway_cpp_peer cpp_peer.cpp)
target_link_libraries(watchdog_gateway_cpp_peer PRIVATE watchdog_controller watchdog_helper)
if(TARGET watchdog_platform_tls)
  # Use the same system-dylib-only link as the confined macOS worker.
  target_link_libraries(watchdog_gateway_cpp_peer PRIVATE watchdog_platform_tls)
endif()
add_dependencies(watchdog_gateway_cpp_peer watchdog_gateway_rust_peer)
add_test(NAME controller.gateway_rust_parity COMMAND "${Python3_EXECUTABLE}" -B
  "${CMAKE_CURRENT_SOURCE_DIR}/compare.py" $<TARGET_FILE:watchdog_gateway_cpp_peer>
  "${rust_peer}" "${CMAKE_CURRENT_SOURCE_DIR}/sequence.json")
set_tests_properties(controller.gateway_rust_parity PROPERTIES TIMEOUT 45)

add_test(NAME helper.gateway_unknown_verb COMMAND "${Python3_EXECUTABLE}" -B
  "${CMAKE_CURRENT_SOURCE_DIR}/unknown_verb.py" $<TARGET_FILE:run-helper>)
