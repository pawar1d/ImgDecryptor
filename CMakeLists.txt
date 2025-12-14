cmake_minimum_required(VERSION 3.16)

project(img_decryptor LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

add_executable(img_decryptor
  src/main.cpp
)

set_target_properties(img_decryptor PROPERTIES OUTPUT_NAME "img-decryptor")

if (WIN32)
  target_compile_definitions(img_decryptor PRIVATE NOMINMAX WIN32_LEAN_AND_MEAN)
  target_link_libraries(img_decryptor PRIVATE bcrypt)
endif()

