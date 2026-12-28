cmake_minimum_required(VERSION 3.16)
project(mcp_d2note C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)

# Dependencies: standard libc + the same libraries the d2note verifier
# library needs (OpenSSL for SHA-256, libsodium for Ed25519, liboqs for
# ML-DSA-44). No external MCP SDK is used.
find_package(PkgConfig REQUIRED)
pkg_check_modules(OQS REQUIRED liboqs)
pkg_check_modules(SODIUM REQUIRED libsodium)
find_package(OpenSSL REQUIRED)

# Sources of the shared d2note library (c/src/, without the CLI mains).
set(D2NOTE_SRC
    ${CMAKE_CURRENT_SOURCE_DIR}/../src/bundle.c
    ${CMAKE_CURRENT_SOURCE_DIR}/../src/crypto.c
    ${CMAKE_CURRENT_SOURCE_DIR}/../src/evidence_pack.c
    ${CMAKE_CURRENT_SOURCE_DIR}/../src/json_mini.c
    ${CMAKE_CURRENT_SOURCE_DIR}/../src/parser.c
    ${CMAKE_CURRENT_SOURCE_DIR}/../src/policy.c
    ${CMAKE_CURRENT_SOURCE_DIR}/../src/quorum.c
    ${CMAKE_CURRENT_SOURCE_DIR}/../src/tsa.c
)

include_directories(
    ${CMAKE_CURRENT_SOURCE_DIR}/include
    ${CMAKE_CURRENT_SOURCE_DIR}/../include
    ${OQS_INCLUDE_DIRS}
    ${SODIUM_INCLUDE_DIRS}
    ${OPENSSL_INCLUDE_DIR}
)

add_library(d2note STATIC ${D2NOTE_SRC})
target_link_libraries(d2note PUBLIC OpenSSL::Crypto ${SODIUM_LIBRARIES} ${OQS_LIBRARIES})
target_link_directories(d2note PUBLIC ${SODIUM_LIBRARY_DIRS} ${OQS_LIBRARY_DIRS})
target_compile_options(d2note PRIVATE -Wall -Wextra -Werror)

# MCP server core (JSON-RPC 2.0 handling + the three tools). Built as a
# static library so the unit tests link the same code as the executable.
add_library(mcpd2 STATIC
    src/server.c
    src/mcp_json.c
    src/policy.c
    src/tools/verify_d2.c
    src/tools/verify_evidence_pack.c
    src/tools/explain_verdict.c
)
target_link_libraries(mcpd2 PUBLIC d2note)
target_compile_options(mcpd2 PRIVATE -Wall -Wextra -Werror)

# MCP stdio server executable.
add_executable(mcp_server src/main.c)
target_link_libraries(mcp_server PRIVATE mcpd2)
target_compile_options(mcp_server PRIVATE -Wall -Wextra -Werror)

# Unit and protocol tests (the 9 mandated vector groups). The test binary
# generates real Ed25519 fixtures with libsodium, mirroring the Java MCP
# server tests.
enable_testing()
add_executable(test_mcp_server
    tests/test_mcp_server.c
)
target_link_libraries(test_mcp_server PRIVATE mcpd2)
target_compile_options(test_mcp_server PRIVATE -Wall -Wextra -Werror)
add_test(NAME mcp_server_unit_tests COMMAND test_mcp_server)

# Stdio smoke tests against the real binary (initialize / tools/list /
# tools/call / ping / notifications / --parse-only).
if(UNIX)
    add_test(NAME mcp_stdio_smoke
        COMMAND sh ${CMAKE_CURRENT_SOURCE_DIR}/tests/stdio_smoke.sh $<TARGET_FILE:mcp_server>)
endif()
