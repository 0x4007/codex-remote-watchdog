add_library(watchdog_bundle STATIC bundle.cpp)
target_include_directories(watchdog_bundle PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}")
target_link_libraries(watchdog_bundle PUBLIC watchdog_platform)
