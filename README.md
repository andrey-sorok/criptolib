mkdir build
cmake -S . -B build -DCMAKE_BUILD_TYPE=Debug -DCMAKE_PROJECT_TOP_LEVEL_INCLUDES="./conan_provider.cmake"

cmake --preset default

cmake --build build