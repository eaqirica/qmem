cmake_minimum_required(VERSION 3.15)
project(qmem VERSION 1.0 LANGUAGES CXX ASM_MASM)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

include_directories(include)

set(LIB_SOURCES
    src/qmem.cpp
    src/injector.cpp
    src/syscall_stub.asm
)

add_library(qmem STATIC ${LIB_SOURCES})

enable_testing()

add_executable(test_pattern tests/test_pattern.cpp)
target_link_libraries(test_pattern qmem)

add_executable(test_external tests/test_external.cpp)
target_link_libraries(test_external qmem)

add_executable(test_injection tests/test_injection.cpp)
target_link_libraries(test_injection qmem)

add_test(NAME pattern_test COMMAND test_pattern)
add_test(NAME external_test COMMAND test_external)
add_executable(test_notepad tests/test_notepad.cpp)
target_link_libraries(test_notepad qmem)

add_executable(test_advanced tests/test_advanced.cpp)
target_link_libraries(test_advanced qmem)

add_executable(test_hook tests/test_hook.cpp)
target_link_libraries(test_hook qmem)

add_executable(payload_marker tests/payload_marker.cpp)

add_executable(test_spawn tests/test_spawn.cpp)
target_link_libraries(test_spawn qmem)
add_dependencies(test_spawn payload_marker)

add_custom_command(TARGET test_spawn POST_BUILD
    COMMAND ${CMAKE_COMMAND} -E copy_if_different
        $<TARGET_FILE:payload_marker>
        $<TARGET_FILE_DIR:test_spawn>/payload_marker.exe
)

add_test(NAME notepad_test COMMAND test_notepad)
add_test(NAME advanced_test COMMAND test_advanced)
add_test(NAME hook_test COMMAND test_hook)
add_test(NAME injection_test COMMAND test_injection)
add_test(NAME spawn_test COMMAND test_spawn)
