cmake_minimum_required(VERSION 3.16)
project(aml_asi_loader_tests LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

add_library(aml_asi_pe STATIC
    src/pe_image.cpp
    src/pe_mapper.cpp
)
target_include_directories(aml_asi_pe PUBLIC include)
target_compile_options(aml_asi_pe PRIVATE -Wall -Wextra -Wpedantic)

include(CTest)
if(BUILD_TESTING)
    add_executable(pe_image_tests tests/test_pe_image.cpp)
    target_link_libraries(pe_image_tests PRIVATE aml_asi_pe)
    target_compile_options(pe_image_tests PRIVATE -Wall -Wextra -Wpedantic)
    add_test(NAME pe_image_tests COMMAND pe_image_tests)
endif()
