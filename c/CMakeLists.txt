cmake_minimum_required(VERSION 3.16)
project(d2note_verify C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)

find_package(OpenSSL REQUIRED)
find_package(PkgConfig REQUIRED)
pkg_check_modules(SODIUM REQUIRED libsodium)
pkg_check_modules(OQS REQUIRED liboqs)

add_library(d2note STATIC
    src/bundle.c
    src/crypto.c
    src/evidence_pack.c
    src/json_mini.c
    src/parser.c
    src/policy.c
    src/quorum.c
    src/tsa.c
)
target_include_directories(d2note PUBLIC include ${SODIUM_INCLUDE_DIRS} ${OQS_INCLUDE_DIRS})
target_link_libraries(d2note PUBLIC OpenSSL::Crypto ${SODIUM_LIBRARIES} ${OQS_LIBRARIES})
target_link_directories(d2note PUBLIC ${SODIUM_LIBRARY_DIRS} ${OQS_LIBRARY_DIRS})
target_compile_options(d2note PRIVATE -Wall -Wextra -Werror)

add_executable(verify-d2 src/main.c)
target_link_libraries(verify-d2 PRIVATE d2note)
target_compile_options(verify-d2 PRIVATE -Wall -Wextra -Werror)

add_executable(verify-evidence-pack src/verify_evidence_pack.c)
target_link_libraries(verify-evidence-pack PRIVATE d2note)
target_compile_options(verify-evidence-pack PRIVATE -Wall -Wextra -Werror)

enable_testing()
add_executable(test_d2note tests/test_d2note.c)
target_link_libraries(test_d2note PRIVATE d2note)
target_compile_options(test_d2note PRIVATE -Wall -Wextra -Werror)
add_test(NAME d2note_vectors COMMAND test_d2note ${CMAKE_CURRENT_SOURCE_DIR}/../testdata/vectors/manifest.json)

# Evidence-pack strict verification (A3-3): fabricated seal, zero cosigs, forged receipt negatives.
add_executable(test_evidence_pack tests/test_evidence_pack.c)
target_link_libraries(test_evidence_pack PRIVATE d2note)
target_compile_options(test_evidence_pack PRIVATE -Wall -Wextra -Werror)
add_test(NAME evidence_pack_strict COMMAND test_evidence_pack ${CMAKE_CURRENT_SOURCE_DIR}/../testdata/vectors/manifest.json)
