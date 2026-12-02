#include <catch2/catch_test_macros.hpp>
#include <catch2/generators/catch_generators.hpp>
#include <catch2/generators/catch_generators_range.hpp>
#include "utils/utils.h"

using namespace ::clientwarden;
using namespace ::clientwarden::utils;

TEST_CASE("Base 64 Encode Test") {
    Botan::secure_vector<uint8_t> inp = {
        'C', 'l', '1', 'e', 'n', 't', 'W', '@', 'r', '\\', 'e', 'n'
    };

    Botan::secure_vector<uint8_t> out = {
        'Q', '2', 'w', 'x', 'Z', 'W', '5', '0', 'V', '0', 'B', 'y', 'X', 'G', 'V', 'u'
    };

    Botan::secure_vector<uint8_t> result = b64Encode(inp);

    REQUIRE(result == out);
}

TEST_CASE("Base 64 Decode Test") {
    Botan::secure_vector<uint8_t> inp = {
        'Q', '2', 'w', 'x', 'Z', 'W', '5', '0', 'V', '0', 'B', 'y', 'X', 'G', 'V', 'u'
    };

    Botan::secure_vector<uint8_t> out = {
        'C', 'l', '1', 'e', 'n', 't', 'W', '@', 'r', '\\', 'e', 'n'
    };

    Botan::secure_vector<uint8_t> result = b64Decode(inp);

    REQUIRE(result == out);
}

TEST_CASE("Base 32 Encode Test") {
    Botan::secure_vector<uint8_t> inp = {
        'C', 'l', '1', 'e', 'n', 't', 'W', '@', 'r', '\\', 'e', 'n'
    };

    Botan::secure_vector<uint8_t> out = {
        'I', 'N', 'W', 'D', 'C', 'Z', 'L', 'O', 'O', 'R', 'L', 'U', 'A', '4', 'S', 
        '4', 'M', 'V', 'X', 'A', '=', '=', '=', '='
    };

    Botan::secure_vector<uint8_t> result = b32Encode(inp);

    REQUIRE(result == out);
}

TEST_CASE("Base 32 Decode Test") {
    Botan::secure_vector<uint8_t> inp = {
        'I', 'N', 'W', 'D', 'C', 'Z', 'L', 'O', 'O', 'R', 'L', 'U', 'A', '4', 'S', 
        '4', 'M', 'V', 'X', 'A', '=', '=', '=', '='
    };

    Botan::secure_vector<uint8_t> out = {
        'C', 'l', '1', 'e', 'n', 't', 'W', '@', 'r', '\\', 'e', 'n'
    };

    Botan::secure_vector<uint8_t> result = b32Decode(inp);

    REQUIRE(result == out);
}

TEST_CASE("s_getTime Test") {
    Timestamp result = s_getTime("2026-08-22T06:53:51.78Z");

    Timestamp out = clientwarden::Timestamp(
        std::chrono::duration_cast<clientwarden::Timestamp::duration>(
            std::chrono::seconds(1787381631) + std::chrono::milliseconds(780)));

    REQUIRE(result == out);
}

TEST_CASE("getTime Test") {
    Botan::secure_vector<uint8_t> inp = {
        '2', '0', '2', '6', '-', '0', '8', '-', '2', '2', 'T', '0', '6', ':', '5', '3', 
        ':', '5', '1', '.', '7', '8', 'Z'
    };

    Timestamp result = getTime(inp);

    Timestamp out = clientwarden::Timestamp(
        std::chrono::duration_cast<clientwarden::Timestamp::duration>(
            std::chrono::seconds(1787381631) + std::chrono::milliseconds(780)));

    REQUIRE(result == out);
}

TEST_CASE("s_getCurrentTime/s_getTime Test") {
    int i = GENERATE(range(0, 10));
    CAPTURE(i);
    
    Timestamp t_1 = Timestamp::clock::now();

    std::string res = s_getCurrentTime();
    Timestamp result = s_getTime(res);

    Timestamp t_2 = Timestamp::clock::now();

    CAPTURE(res);
    REQUIRE(result >= std::chrono::floor<std::chrono::duration<int64_t, std::centi>>(t_1));
    REQUIRE(result <= t_2);
}

TEST_CASE("getCurrentTime/getTime Test") {
    int i = GENERATE(range(0, 10));
    CAPTURE(i);
    
    Timestamp t_1 = Timestamp::clock::now();

    Botan::secure_vector<uint8_t> res = getCurrentTime();
    Timestamp result = getTime(res);

    Timestamp t_2 = Timestamp::clock::now();

    CAPTURE(res);
    REQUIRE(result >= std::chrono::floor<std::chrono::duration<int64_t, std::centi>>(t_1));
    REQUIRE(result <= t_2);
}

TEST_CASE("getUniqueId Test") {
    ItemId id = getUniqueId();

    CAPTURE(id);

    REQUIRE(id.size() == 36);

    for (size_t i = 0; i < id.size(); i++) {
        CAPTURE(i, id[i]);

        if (i == 8 || i == 13 || i == 18 || i == 23) {
            REQUIRE(id[i] == '-');
        } else {
            REQUIRE(std::isxdigit(static_cast<unsigned char>(id[i])));
        }
    }
}

TEST_CASE("getSecureVector(const char*) Test") {
    Botan::secure_vector<uint8_t> out = {
        'C', 'l', '1', 'e', 'n', 't', 'W', '@', 'r', '\\', 'e', 'n'
    };

    Botan::secure_vector<uint8_t> result = getSecureVector("Cl1entW@r\\en");
    
    REQUIRE(result == out);
}

TEST_CASE("getSecureVector(std::string) Test") {
    std::string inp = "Cl1entW@r\\en";

    Botan::secure_vector<uint8_t> out = {
        'C', 'l', '1', 'e', 'n', 't', 'W', '@', 'r', '\\', 'e', 'n'
    };

    Botan::secure_vector<uint8_t> result = getSecureVector(inp);
    
    REQUIRE(result == out);
}

TEST_CASE("getSecureVector(int) Test") {
    int inp = 3462970;

    Botan::secure_vector<uint8_t> out = {
        '3', '4', '6', '2', '9', '7', '0'
    };

    Botan::secure_vector<uint8_t> result = getSecureVector(inp);
    
    REQUIRE(result == out);
}

TEST_CASE("getSecureVector(Timestamp) Test") {
    Timestamp inp = Timestamp(
        std::chrono::duration_cast<clientwarden::Timestamp::duration>(
            std::chrono::seconds(1787381631) + std::chrono::milliseconds(780)));

    Botan::secure_vector<uint8_t> out = {
        '2', '0', '2', '6', '-', '0', '8', '-', '2', '2', 'T', '0', '6', ':', '5', '3', 
        ':', '5', '1', '.', '7', '8', '0', 'Z'
    };

    Botan::secure_vector<uint8_t> result = getSecureVector(inp);
    
    REQUIRE(result == out);
}

TEST_CASE("getInteger() Test") {
    Botan::secure_vector<uint8_t> inp = {
        '3', '4', '6', '2', '9', '7', '0'
    };

    int out = 3462970;

    int result = getInteger(inp, 4923262);
    
    REQUIRE(result == out);
}

TEST_CASE("getInteger(fallback) Test") {
    Botan::secure_vector<uint8_t> inp = {
        '0', 'p', '4', '6', '2', '9', 'b'
    };

    int out = 4923262;

    int result = getInteger(inp, 4923262);
    
    REQUIRE(result == out);
}

TEST_CASE("getInt() Test") {
    std::string inp = "3462970";

    int out = 3462970;

    int result = getInt(inp, 4923262);
    
    REQUIRE(result == out);
}

TEST_CASE("getInt(fallback) Test") {
    std::string inp = "ds0346@97";

    int out = 4923262;

    int result = getInt(inp, 4923262);
    
    REQUIRE(result == out);
}

TEST_CASE("getString(Botan::secure_vector<uint8_t>) Test") {
    Botan::secure_vector<uint8_t> inp = {
        'C', 'l', '1', 'e', 'n', 't', 'W', '@', 'r', '\\', 'e', 'n'
    };

    std::string out = "Cl1entW@r\\en";

    std::string result = getString(inp);
    
    REQUIRE(result == out);
}

TEST_CASE("getString(Timestamp) Test") {
    Timestamp inp = Timestamp(
        std::chrono::duration_cast<clientwarden::Timestamp::duration>(
            std::chrono::seconds(1787381631) + std::chrono::milliseconds(780)));

    std::string out = "2026-08-22T06:53:51.780Z";

    std::string result = getString(inp);
    
    REQUIRE(result == out);
}