# TLB fast path VPP plugin, built out of tree against TLB's own VPP:
#   cmake -S . -B build -G Ninja -DCMAKE_PREFIX_PATH=/usr/local/lib/dip/tunnellb/vpp
#   ninja -C build && sudo ninja -C build install
cmake_minimum_required(VERSION 3.13)
project(tunnellb-plugin C)

set(CMAKE_LIBRARY_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/lib)
set(CMAKE_RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/bin)
find_package(VPP REQUIRED)

include_directories(${CMAKE_CURRENT_SOURCE_DIR}/..)
# The API generator writes tunnellb.api_*.h into the build directory; the
# sources include them as <tunnellb/...> like in-tree VPP plugins do.
file(MAKE_DIRECTORY ${CMAKE_CURRENT_BINARY_DIR}/gen)
file(CREATE_LINK ${CMAKE_CURRENT_BINARY_DIR} ${CMAKE_CURRENT_BINARY_DIR}/gen/tunnellb SYMBOLIC)
include_directories(${CMAKE_CURRENT_BINARY_DIR}/gen)

add_vpp_plugin(tunnellb
  SOURCES
  tunnellb.c
  node.c
  api.c

  MULTIARCH_SOURCES
  node.c

  API_FILES
  tunnellb.api

  INSTALL_HEADERS
  tunnellb.h
)
