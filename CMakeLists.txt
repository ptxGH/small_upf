cmake_minimum_required(VERSION 3.16)
project(small_upf LANGUAGES CXX)

add_library(upf src/packet_handler.cpp src/headers.cpp)
target_include_directories(upf PUBLIC include)
target_compile_features(upf PUBLIC cxx_std_17)

add_executable(small_upf src/main.cpp)
target_link_libraries(small_upf PRIVATE upf)

include(CTest)
if(BUILD_TESTING)
    add_executable(upf_tests tests/upf_tests.cpp)
    target_link_libraries(upf_tests PRIVATE upf)
    add_test(NAME upf_tests COMMAND upf_tests
             WORKING_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}")
endif()
