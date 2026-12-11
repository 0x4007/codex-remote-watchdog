add_library(watchdog_state STATIC filesystem.cpp notifications.cpp router.cpp state.cpp state_json.cpp)
target_link_libraries(watchdog_state PUBLIC watchdog_core)
