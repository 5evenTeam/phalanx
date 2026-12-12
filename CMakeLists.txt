cmake_minimum_required(VERSION 3.20)
project(Phalanx LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if(MSVC)
    add_compile_definitions(
        UNICODE _UNICODE NOMINMAX WIN32_LEAN_AND_MEAN
        _CRT_SECURE_NO_WARNINGS
        _WIN32_WINNT=0x0A00 WINVER=0x0A00
    )
    add_compile_options(/W4 /permissive- /Zc:__cplusplus /utf-8 /EHsc)
endif()

add_executable(phalanx_agent
    agent/main.cpp
    agent/util.cpp
    agent/rules.cpp
    agent/driver_client.cpp
    agent/process_scan.cpp
    agent/handle_scan.cpp
    agent/memory_scan.cpp
    agent/thread_scan.cpp
    agent/kernel_scan.cpp
    agent/telemetry.cpp
)
target_include_directories(phalanx_agent PRIVATE include agent)
target_link_libraries(phalanx_agent PRIVATE
    bcrypt wintrust crypt32 winhttp psapi advapi32
)
set_target_properties(phalanx_agent PROPERTIES OUTPUT_NAME "phalanx_agent")

add_executable(phalanx_test_target tests/test_target.cpp)
set_target_properties(phalanx_test_target PROPERTIES OUTPUT_NAME "phalanx_test_target")
if(MSVC)
    target_compile_options(phalanx_test_target PRIVATE /W4 /permissive- /utf-8)
endif()

add_executable(phalanx_test_handle tests/handle_holder.cpp)
set_target_properties(phalanx_test_handle PROPERTIES OUTPUT_NAME "phalanx_test_handle")
if(MSVC)
    target_compile_options(phalanx_test_handle PRIVATE /W4 /permissive- /utf-8)
endif()

add_custom_command(TARGET phalanx_agent POST_BUILD
    COMMAND ${CMAKE_COMMAND} -E copy_directory
            "${CMAKE_CURRENT_SOURCE_DIR}/rules"
            "$<TARGET_FILE_DIR:phalanx_agent>/rules"
    COMMENT "Copying detection rules next to phalanx_agent"
)

# The kernel component is built separately with the WDK; see driver/build_driver.ps1.
add_custom_target(phalanx_driver
    COMMAND powershell -NoProfile -ExecutionPolicy Bypass
            -File "${CMAKE_CURRENT_SOURCE_DIR}/driver/build_driver.ps1"
    WORKING_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}"
    COMMENT "Building phalanx.sys (requires Visual Studio + WDK)"
)
