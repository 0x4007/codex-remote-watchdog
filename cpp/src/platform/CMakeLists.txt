# Phase 0 reserves watchdog_platform. Populate that target in place so existing
# executable and parent-project links continue to name the same library.
find_package(OpenSSL REQUIRED COMPONENTS SSL Crypto)
set(platform_tls OpenSSL::SSL)
if(APPLE)
  # A confined executable may load system dylibs and its verified release.
  # Prefer the archives installed alongside Homebrew's TLS libraries so the
  # worker can start under the original immutable Seatbelt profile.
  get_filename_component(ssl_dir "${OPENSSL_SSL_LIBRARY}" DIRECTORY)
  get_filename_component(crypto_dir "${OPENSSL_CRYPTO_LIBRARY}" DIRECTORY)
  if(EXISTS "${ssl_dir}/libssl.a" AND EXISTS "${crypto_dir}/libcrypto.a")
    add_library(watchdog_platform_tls INTERFACE)
    target_link_libraries(watchdog_platform_tls INTERFACE OpenSSL::SSL)
    # Put archives ahead of watchdog_io's transitive OpenSSL dylib. Darwin's
    # linker resolves archive members lazily and drops the unused dylibs.
    target_link_options(watchdog_platform_tls INTERFACE
      "${ssl_dir}/libssl.a" "${crypto_dir}/libcrypto.a" "LINKER:-dead_strip_dylibs")
    set(platform_tls watchdog_platform_tls)
  endif()
endif()
set(platform_sources
  platform.cpp
  resource.cpp
  entry.cpp
  launch.cpp
  transport.cpp
  transport_http.cpp
  transport_stream.cpp
  linux.cpp
  macos.cpp
  ../broker/broker.cpp
  ../broker/broker_production.cpp
  ../broker/client.cpp
  ../broker/dispatch_detail.cpp
  ../broker/home.cpp
  ../broker/home_credentials.cpp
  ../broker/fixed.cpp
  ../broker/fixed_gateway.cpp
  ../broker/fixed_socket.cpp
  ../broker/fixture_fixed.cpp
  ../release/abi.cpp
  ../release/elf.cpp
  ../release/macho.cpp
  ../release/manifest.cpp
  ../release/release.cpp
  ../release/digest.cpp
  ../broker/wire.cpp
  ../ipc/ipc.cpp)
target_sources(watchdog_platform PRIVATE ${platform_sources})

set(platform_targets watchdog_platform)
if(WATCHDOG_BUILD_TESTS)
  # Cargo's integration fixtures use debug_assertions-only trusted constructors.
  # Exercise them under optimization without exposing them to release callers.
  if(CMAKE_BUILD_TYPE MATCHES "^(Release|RelWithDebInfo|MinSizeRel)$")
    add_library(watchdog_platform_fixture STATIC ${platform_sources})
    target_compile_options(watchdog_platform_fixture PUBLIC -UNDEBUG)
    list(APPEND platform_targets watchdog_platform_fixture)
    set(platform_test_library watchdog_platform_fixture)
  else()
    set(platform_test_library watchdog_platform)
  endif()
endif()

foreach(target IN LISTS platform_targets)
  target_compile_features(${target} PUBLIC cxx_std_20)
  target_include_directories(${target} PUBLIC "${PROJECT_SOURCE_DIR}/include")
  target_link_libraries(${target} PUBLIC watchdog_io watchdog_state
    PRIVATE watchdog_simdjson watchdog_tomlplusplus watchdog_ada watchdog_llhttp ${platform_tls})
  if(TARGET watchdog_asio)
    target_link_libraries(${target} PRIVATE watchdog_asio)
    target_compile_definitions(${target} PRIVATE WATCHDOG_PLATFORM_ASIO)
  endif()
endforeach()

if(WATCHDOG_BUILD_TESTS)
  set(platform_tests "${PROJECT_SOURCE_DIR}/tests/platform")
  set(broker_tests "${PROJECT_SOURCE_DIR}/tests/broker")
  add_executable(watchdog_broker_tests
    "${platform_tests}/main.cpp"
    "${platform_tests}/socket_fixture.cpp"
    "${broker_tests}/broker_test.cpp"
    "${broker_tests}/broker_transport_test.cpp"
    "${broker_tests}/home_test.cpp"
    "${broker_tests}/fixed_effects_test.cpp"
    "${broker_tests}/socket_capability_test.cpp"
    "${broker_tests}/fixed_test.cpp"
    "${broker_tests}/fixed_gateway_test.cpp"
    "${broker_tests}/ipc_test.cpp"
    "${broker_tests}/wire_test.cpp")
  target_link_libraries(watchdog_broker_tests PRIVATE ${platform_test_library} watchdog_doctest ${platform_tls})
  add_executable(watchdog_platform_fixture_worker "${platform_tests}/fixture_worker.cpp")
  add_executable(watchdog_platform_fixture_helper "${platform_tests}/fixture_helper.cpp")
  target_link_libraries(watchdog_platform_fixture_worker PRIVATE ${platform_test_library})
  target_link_libraries(watchdog_platform_fixture_helper PRIVATE ${platform_test_library})
  add_executable(watchdog_confinement_tests
    "${platform_tests}/main.cpp"
    "${platform_tests}/confinement_test.cpp"
    "${platform_tests}/launch_test.cpp")
  target_link_libraries(watchdog_confinement_tests PRIVATE ${platform_test_library} watchdog_doctest)
  set(platform_policies "${PROJECT_SOURCE_DIR}/../native/policies/macos")
  target_compile_definitions(watchdog_confinement_tests PRIVATE
    WATCHDOG_PLATFORM_CANARY="$<TARGET_FILE:watchdog_platform_fixture_worker>"
    WATCHDOG_PLATFORM_HELPER="$<TARGET_FILE:watchdog_platform_fixture_helper>"
    WATCHDOG_MACOS_POLICY_ROOT="${platform_policies}"
    WATCHDOG_CPP_SOURCE_DIR="${PROJECT_SOURCE_DIR}")
  add_dependencies(watchdog_confinement_tests watchdog_platform_fixture_worker watchdog_platform_fixture_helper)
  if(APPLE)
    add_executable(watchdog_account_snapshot_worker "${platform_tests}/account_snapshot_worker.cpp")
    target_link_libraries(watchdog_account_snapshot_worker PRIVATE
      watchdog_helper ${platform_test_library} ${platform_tls})
    target_compile_definitions(watchdog_confinement_tests PRIVATE
      WATCHDOG_ACCOUNT_SNAPSHOT_WORKER="$<TARGET_FILE:watchdog_account_snapshot_worker>")
    add_dependencies(watchdog_confinement_tests watchdog_account_snapshot_worker)
  endif()
  add_test(NAME platform.confinement COMMAND watchdog_confinement_tests)
  set_tests_properties(platform.confinement PROPERTIES TIMEOUT 90)

  foreach(role IN ITEMS controller helper)
    add_executable(watchdog_fixture_${role}_entry "${platform_tests}/fixture_entry.cpp")
    target_link_libraries(watchdog_fixture_${role}_entry PRIVATE ${platform_test_library})
  endforeach()
  target_compile_definitions(watchdog_fixture_controller_entry PRIVATE WATCHDOG_CONTROLLER_ENTRY)
  add_executable(watchdog_transport_tests
    "${platform_tests}/main.cpp"
    "${platform_tests}/socket_fixture.cpp"
    "${platform_tests}/transport_test.cpp"
    "${platform_tests}/transport_tls_test.cpp")
  target_link_libraries(watchdog_transport_tests PRIVATE ${platform_test_library} watchdog_doctest ${platform_tls})
  add_test(NAME platform.transport COMMAND watchdog_transport_tests)
  set_tests_properties(platform.transport PROPERTIES TIMEOUT 60)

  add_executable(watchdog_maintenance_worker "${platform_tests}/maintenance_worker.cpp")
  target_link_libraries(watchdog_maintenance_worker PRIVATE ${platform_test_library})
  if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    foreach(worker IN ITEMS watchdog_platform_fixture_worker watchdog_platform_fixture_helper
        watchdog_maintenance_worker)
      target_sources(${worker} PRIVATE "${platform_tests}/confined_fixture_sanitizer.cpp")
    endforeach()
  endif()
  add_executable(watchdog_engine_integration_tests
    "${platform_tests}/main.cpp"
    "${platform_tests}/socket_fixture.cpp"
    "${platform_tests}/credential_confinement_test.cpp"
    "${platform_tests}/degraded_engines_test.cpp"
    "${platform_tests}/maintenance_confinement_test.cpp"
    "${platform_tests}/platform_gateway_health_test.cpp"
    "${platform_tests}/socket_confinement_test.cpp"
    "${platform_tests}/gateway_reload_confinement_test.cpp"
    "${platform_tests}/pool_repair_confinement_test.cpp")
  target_link_libraries(watchdog_engine_integration_tests PRIVATE ${platform_test_library} watchdog_doctest ${platform_tls})
  target_compile_definitions(watchdog_engine_integration_tests PRIVATE
    WATCHDOG_MAINTENANCE_WORKER="$<TARGET_FILE:watchdog_maintenance_worker>"
    WATCHDOG_MACOS_POLICY_ROOT="${platform_policies}")
  add_dependencies(watchdog_engine_integration_tests watchdog_maintenance_worker)

  # In mixed engine tests only the engine is a Rust peer. Its supervisor, grants,
  # launch, transport, and the test parent are C++. Ordinary library builds do
  # not need Cargo. A prebuilt peer directory can be shared by multiple presets.
  set(WATCHDOG_ENGINE_FIXTURES "" CACHE PATH "Prebuilt immutable Rust engine test workers")
  if(WATCHDOG_ENGINE_FIXTURES)
    set(engine_fixtures "${WATCHDOG_ENGINE_FIXTURES}")
  else()
    find_package(Python3 REQUIRED COMPONENTS Interpreter)
    find_program(CARGO_EXECUTABLE cargo REQUIRED)
    set(engine_fixtures "${CMAKE_BINARY_DIR}/platform-engine-fixtures")
    set(native_dir "${PROJECT_SOURCE_DIR}/../native")
    file(GLOB_RECURSE engine_inputs CONFIGURE_DEPENDS "${native_dir}/src/*.rs" "${native_dir}/tests/*.rs")
    set(generator "${PROJECT_SOURCE_DIR}/scripts/prepare_engine_fixtures.py")
    set(worker_names credential_confinement maintenance_confinement platform_gateway_health
        platform_socket_capability degraded_engines_peer)
    if(APPLE)
      list(APPEND worker_names gateway_reload_confinement pool_repair_confinement)
    endif()
    set(workers ${worker_names})
    list(TRANSFORM workers PREPEND "${engine_fixtures}/")
    add_custom_command(OUTPUT ${workers}
      COMMAND "${Python3_EXECUTABLE}" "${generator}" "${engine_fixtures}" "${CARGO_EXECUTABLE}"
      DEPENDS "${generator}" "${platform_tests}/degraded_engines_peer.rs" "${native_dir}/Cargo.toml" "${native_dir}/Cargo.lock" ${engine_inputs}
      COMMENT "Preparing immutable Rust engine test fixtures" VERBATIM)
    add_custom_target(watchdog_engine_fixtures DEPENDS ${workers})
    add_dependencies(watchdog_engine_integration_tests watchdog_engine_fixtures)
  endif()
  add_test(NAME platform.engine_integration COMMAND watchdog_engine_integration_tests)
  set_tests_properties(platform.engine_integration PROPERTIES
    ENVIRONMENT "WATCHDOG_ENGINE_FIXTURES=${engine_fixtures}" TIMEOUT 180)

  add_executable(watchdog_platform_tests
    "${platform_tests}/main.cpp"
    "${platform_tests}/resource_test.cpp"
    "${platform_tests}/platform_grants_test.cpp"
    "${platform_tests}/platform_entrypoints_test.cpp")
  target_compile_definitions(watchdog_platform_tests PRIVATE
    WATCHDOG_CONTROLLER_ENTRYPOINT="$<TARGET_FILE:watchdog_fixture_controller_entry>"
    WATCHDOG_HELPER_ENTRYPOINT="$<TARGET_FILE:watchdog_fixture_helper_entry>")
  add_dependencies(watchdog_platform_tests watchdog_fixture_controller_entry watchdog_fixture_helper_entry)
  target_link_libraries(watchdog_platform_tests PRIVATE ${platform_test_library} watchdog_doctest)
  add_executable(watchdog_release_tests
    "${platform_tests}/main.cpp"
    "${platform_tests}/release_test.cpp"
    "${platform_tests}/release_abi_test.cpp")
  target_link_libraries(watchdog_release_tests PRIVATE ${platform_test_library} watchdog_doctest)
  target_compile_definitions(watchdog_release_tests PRIVATE WATCHDOG_RELEASE_FIXTURES="${platform_tests}/release_fixtures")
  add_test(NAME platform.release COMMAND watchdog_release_tests)
  add_test(NAME platform.contracts COMMAND watchdog_platform_tests)
  add_test(NAME broker.contracts COMMAND watchdog_broker_tests)
  set_tests_properties(broker.contracts PROPERTIES TIMEOUT 90)
endif()
