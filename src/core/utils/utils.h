#pragma once
#include <string>
#include <sstream>
#include <iomanip>
#include <charconv>
#include <date/date.h>
#include <botan/secmem.h>
#include <botan/base64.h>
#include <botan/base32.h>
#include <boost/uuid/uuid.hpp>
#include <boost/uuid/uuid_io.hpp>
#include <boost/uuid/uuid_generators.hpp>
#include "clientwarden.h"

namespace clientwarden::utils {
    /**
     * @brief Base64 Encodes the data.
     */
    Botan::secure_vector<uint8_t> b64Encode(const Botan::secure_vector<uint8_t>& data);
    /**
     * @brief Base64 Decodes the data.
     */
    Botan::secure_vector<uint8_t> b64Decode(const Botan::secure_vector<uint8_t>& data);
    /**
     * @brief Base32 Encodes the data.
     */
    Botan::secure_vector<uint8_t> b32Encode(const Botan::secure_vector<uint8_t>& data);
    /**
     * @brief Base32 Decodes the data.
     */
    Botan::secure_vector<uint8_t> b32Decode(const Botan::secure_vector<uint8_t>& data);
    /**
     * @brief Converts ISO 8601 time to Timestamp
     */
    Timestamp s_getTime(std::string time);
    /**
     * @brief Converts the current time to std::string + additional time.
     */
    std::string s_getCurrentTime(int additional_time = 0);
    /**
     * @brief Converts ISO 8601 time to Timestamp
     */
    Timestamp getTime(Botan::secure_vector<uint8_t> time);
    /**
     * @brief Converts the current time to Botan::secure_vector + additional time.
     */
    Botan::secure_vector<uint8_t> getCurrentTime(int additional_time = 0);
    /**
     * @brief Generates a Unique Id.
     */
    ItemId getUniqueId();
    /**
     * @brief Converts a const char* to a Botan Secure Vector.
     */
    Botan::secure_vector<uint8_t> getSecureVector(const char* value);
    /**
     * @brief Converts a std::string to Botan Secure Vector.
     */
    Botan::secure_vector<uint8_t> getSecureVector(std::string value);
    /**
     * @brief Converts an integer to a string Botan Secure Vector.
     */
    Botan::secure_vector<uint8_t> getSecureVector(int value);
    /**
     * @brief Converts the given time to Botan::secure_vector
     */
    Botan::secure_vector<uint8_t> getSecureVector(Timestamp time);
    /**
     * @brief Converts a Botan Secure Vector String to an Int.
     */
    int getInteger(const Botan::secure_vector<uint8_t>& value, int fallback = 0);
    /**
     * @brief Safely converts the string to an int.
     */
    int getInt(const std::string& value, int fallback = 0);
    /**
     * @brief Converts a Botan Secure Vector String to a String.
     */
    std::string getString(const Botan::secure_vector<uint8_t>& value);
    /**
     * @brief Converts the given time to Botan::secure_vector
     */
    std::string getString(Timestamp time);
    /**
     * @brief Empty Buffer
     */
    Botan::secure_vector<uint8_t>& discardBuffer();
}