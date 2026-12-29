cmake_minimum_required(VERSION 3.15)
project(qmem VERSION 1.0 LANGUAGES CXX ASM_MASM)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
add_compile_options(/W4)

set(LIB_SOURCES
    src/qmem.cpp
    src/injector.cpp
    src/logger.cpp
    src/syscall_stub.asm
)

add_library(qmem STATIC ${LIB_SOURCES})
target_include_directories(qmem PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)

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

add_executable(test_result tests/test_result.cpp)
target_link_libraries(test_result qmem)

add_executable(test_logger tests/test_logger.cpp)
target_link_libraries(test_logger qmem)

add_executable(test_hide_module tests/test_hide_module.cpp)
target_link_libraries(test_hide_module qmem)

add_executable(test_unhook tests/test_unhook.cpp)
target_link_libraries(test_unhook qmem)

add_executable(test_shellcode tests/test_shellcode.cpp)
target_link_libraries(test_shellcode qmem)

add_library(payload_dll SHARED tests/payload_dll.cpp)
# No DllMain/CRT — safe under reflective/manual map in tests
target_link_options(payload_dll PRIVATE /NOENTRY /DYNAMICBASE)
target_compile_options(payload_dll PRIVATE /GS-)

add_executable(test_reflective tests/test_reflective.cpp)
target_link_libraries(test_reflective qmem)
add_dependencies(test_reflective payload_dll)

add_custom_command(TARGET test_reflective POST_BUILD
    COMMAND ${CMAKE_COMMAND} -E copy_if_different
        $<TARGET_FILE:payload_dll>
        $<TARGET_FILE_DIR:test_reflective>/payload_dll.dll
    # ctest runs with CMAKE_CURRENT_BINARY_DIR as working directory
    COMMAND ${CMAKE_COMMAND} -E copy_if_different
        $<TARGET_FILE:payload_dll>
        ${CMAKE_CURRENT_BINARY_DIR}/payload_dll.dll
)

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
add_test(NAME result_test COMMAND test_result)
add_test(NAME logger_test COMMAND test_logger)
add_test(NAME hide_module_test COMMAND test_hide_module)
add_test(NAME unhook_test COMMAND test_unhook)
add_test(NAME shellcode_test COMMAND test_shellcode)
add_test(NAME reflective_test COMMAND test_reflective)
add_test(NAME injection_test COMMAND test_injection)
add_test(NAME spawn_test COMMAND test_spawn)
