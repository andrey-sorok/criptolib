# CMakeList.txt : Top-level CMake project file, do global configuration
# and include sub-projects here.
#

cmake_minimum_required (VERSION 3.24)
project("criptolib" CXX)# VERSION 1.0.0)

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
  set(CMAKE_BUILD_TYPE Debug CACHE STRING "Build type" FORCE)
endif()

file(GLOB SOURCES "src/*.cpp")

set(THREADS_PREFER_PTHREAD_FLAG TRUE)
find_package(Threads REQUIRED)

# Просим OpenSSL (Conan сам его скачает и подставит пути)
find_package(OpenSSL REQUIRED)

add_executable (${PROJECT_NAME} ${SOURCES})
target_link_libraries("${PROJECT_NAME}" PRIVATE Threads::Threads OpenSSL::SSL OpenSSL::Crypto)

# Подключаем заголовки
target_include_directories(${PROJECT_NAME} PRIVATE 
    ${CMAKE_CURRENT_SOURCE_DIR}/include
)

target_compile_options(${PROJECT_NAME} PRIVATE -Wall -Wextra -Wpedantic)