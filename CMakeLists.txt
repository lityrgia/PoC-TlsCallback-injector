 
cmake_minimum_required(VERSION 3.16)

set(PROJECT_NAME tls_manual_mapper)
project(${PROJECT_NAME} LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

file(GLOB_RECURSE cppf "src/*.cpp")

add_executable(${PROJECT_NAME} ${cppf})
set_target_properties(${PROJECT_NAME} PROPERTIES PREFIX "")

add_subdirectory(lib/minhook)
target_include_directories(${PROJECT_NAME} PRIVATE ${CMAKE_SOURCE_DIR}/lib/minhook/include)

target_link_libraries(${PROJECT_NAME} PRIVATE minhook shlwapi)

if(MSVC)
    # static runtime
    set_property(TARGET ${PROJECT_NAME}
        PROPERTY
        MSVC_RUNTIME_LIBRARY "MultiThreaded"
    )

else() # GCC / Clang / MinGW
    target_link_options(${PROJECT_NAME}
        PRIVATE
        -static-libgcc
        -static-libstdc++
    )
endif()