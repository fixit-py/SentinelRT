cmake_minimum_required(VERSION 3.16)
project(SentinelRT_QNX VERSION 0.2.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

add_executable(sentinelrt_qnx
    qnx_port/src/main.cpp
    qnx_port/src/log_viewer.cpp
)

add_executable(sentinelrtd
    qnx_port/src/daemon_main.cpp
    qnx_port/src/data.cpp
    qnx_port/src/model.cpp
    qnx_port/src/runtime.cpp
)

target_include_directories(sentinelrt_qnx PRIVATE qnx_port/include)
target_include_directories(sentinelrtd PRIVATE qnx_port/include)

if(CMAKE_SYSTEM_NAME STREQUAL "QNX")
    target_link_libraries(sentinelrt_qnx PRIVATE -lsocket)
    target_link_libraries(sentinelrtd PRIVATE -lsocket)
endif()
