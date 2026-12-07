cmake_minimum_required(VERSION 3.16)
project(aml_asi_loader_tests LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

add_library(aml_asi_pe STATIC
    src/pe_image.cpp
    src/pe_mapper.cpp
    src/guest_api.cpp
    src/guest_api_dispatch.cpp
    src/win32_api.cpp
    src/win32_teb.cpp
    src/guest_runtime.cpp
    src/pe_process.cpp
)
target_include_directories(aml_asi_pe PUBLIC include)
target_compile_options(aml_asi_pe PRIVATE -Wall -Wextra -Wpedantic)

include(CTest)
if(BUILD_TESTING)
    add_executable(pe_image_tests tests/test_pe_image.cpp)
    target_link_libraries(pe_image_tests PRIVATE aml_asi_pe)
    target_compile_options(pe_image_tests PRIVATE -Wall -Wextra -Wpedantic)
    add_test(NAME pe_image_tests COMMAND pe_image_tests)

    add_executable(guest_api_tests tests/test_guest_api.cpp)
    target_link_libraries(guest_api_tests PRIVATE aml_asi_pe)
    target_compile_options(guest_api_tests PRIVATE -Wall -Wextra -Wpedantic)
    add_test(NAME guest_api_tests COMMAND guest_api_tests)

    add_executable(guest_api_dispatch_tests tests/test_guest_api_dispatch.cpp)
    target_link_libraries(guest_api_dispatch_tests PRIVATE aml_asi_pe)
    target_compile_options(guest_api_dispatch_tests PRIVATE -Wall -Wextra -Wpedantic)
    add_test(NAME guest_api_dispatch_tests COMMAND guest_api_dispatch_tests)

    add_executable(win32_api_tests tests/test_win32_api.cpp)
    target_link_libraries(win32_api_tests PRIVATE aml_asi_pe)
    target_compile_options(win32_api_tests PRIVATE -Wall -Wextra -Wpedantic)
    add_test(NAME win32_api_tests COMMAND win32_api_tests)

    add_executable(guest_runtime_tests tests/test_guest_runtime.cpp)
    target_link_libraries(guest_runtime_tests PRIVATE aml_asi_pe)
    target_compile_options(guest_runtime_tests PRIVATE -Wall -Wextra -Wpedantic)
    add_test(NAME guest_runtime_tests COMMAND guest_runtime_tests)

    add_executable(pe_process_tests tests/test_pe_process.cpp)
    target_link_libraries(pe_process_tests PRIVATE aml_asi_pe)
    target_compile_options(pe_process_tests PRIVATE -Wall -Wextra -Wpedantic)
    add_test(NAME pe_process_tests COMMAND pe_process_tests)
endif()
