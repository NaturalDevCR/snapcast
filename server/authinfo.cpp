/***
    This file is part of snapcast
    Copyright (C) 2014-2025  Johannes Pohl

    This program is free software: you can redistribute it and/or modify
    it under the terms of the GNU General Public License as published by
    the Free Software Foundation, either version 3 of the License, or
    (at your option) any later version.

    This program is distributed in the hope that it will be useful,
    but WITHOUT ANY WARRANTY; without even the implied warranty of
    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
    GNU General Public License for more details.

    You should have received a copy of the GNU General Public License
    along with this program.  If not, see <http://www.gnu.org/licenses/>.
***/

// prototype/interface header file
#include "authinfo.hpp"

// local headers
#include "common/aixlog.hpp"
#include "common/base64.h"
#include "common/utils/string_utils.hpp"

#ifdef HAS_OPENSSL
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#endif

// standard headers
#include <algorithm>
#include <array>
#include <string_view>
#include <string>
#include <system_error>


using namespace std;

static constexpr auto LOG_TAG = "AuthInfo";


namespace snapcast::error::auth
{

namespace detail
{

/// Error category for auth errors
struct category : public std::error_category
{
public:
    /// @return category name
    const char* name() const noexcept override;
    /// @return error message for @p value
    std::string message(int value) const override;
};


const char* category::name() const noexcept
{
    return "auth";
}

std::string category::message(int value) const
{
    switch (static_cast<AuthErrc>(value))
    {
        case AuthErrc::auth_scheme_not_supported:
            return "Authentication scheme not supported";
        case AuthErrc::failed_to_create_token:
            return "Failed to create token";
        case AuthErrc::unknown_user:
            return "Unknown user";
        case AuthErrc::wrong_password:
            return "Wrong password";
        case AuthErrc::expired:
            return "Expired";
        case AuthErrc::token_validation_failed:
            return "Token validation failed";
        default:
            return "Unknown";
    }
}

} // namespace detail

const std::error_category& category()
{
    // The category singleton
    static detail::category instance;
    return instance;
}

} // namespace snapcast::error::auth

std::error_code make_error_code(AuthErrc errc)
{
    return {static_cast<int>(errc), snapcast::error::auth::category()};
}


namespace
{
constexpr std::string_view verifier_prefix = "pbkdf2-sha256$";
constexpr size_t salt_length = 16;
constexpr size_t digest_length = 32;
constexpr int iterations = 600000;

bool validVerifier(std::string_view verifier)
{
    if (verifier.substr(0, verifier_prefix.size()) != verifier_prefix)
        return false;
    verifier.remove_prefix(verifier_prefix.size());
    if (verifier.size() != 2 * salt_length + 1 + 2 * digest_length || verifier[2 * salt_length] != '$')
        return false;
    auto is_hex = [](char c) { return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'); };
    return std::all_of(verifier.begin(), verifier.begin() + 2 * salt_length, is_hex) &&
           std::all_of(verifier.begin() + 2 * salt_length + 1, verifier.end(), is_hex);
}

#ifdef HAS_OPENSSL
template <size_t N>
std::array<unsigned char, N> decodeHex(std::string_view hex)
{
    std::array<unsigned char, N> bytes{};
    auto digit = [](char c) { return c <= '9' ? c - '0' : c - 'a' + 10; };
    for (size_t i = 0; i < bytes.size(); ++i)
        bytes[i] = static_cast<unsigned char>(digit(hex[2 * i]) * 16 + digit(hex[2 * i + 1]));
    return bytes;
}
template <size_t N>
std::string encodeHex(const std::array<unsigned char, N>& bytes)
{
    static constexpr char digits[] = "0123456789abcdef";
    std::string result;
    result.reserve(bytes.size() * 2);
    for (const auto byte : bytes)
    {
        result.push_back(digits[byte >> 4]);
        result.push_back(digits[byte & 0x0f]);
    }
    return result;
}

bool derivePassword(const std::string& password, const std::array<unsigned char, salt_length>& salt,
                    std::array<unsigned char, digest_length>& digest)
{
    return PKCS5_PBKDF2_HMAC(password.data(), static_cast<int>(password.size()), salt.data(), salt.size(), iterations, EVP_sha256(), digest.size(),
                            digest.data()) == 1;
}
#endif

bool verifyPassword(std::string_view verifier, const std::string& password)
{
#ifdef HAS_OPENSSL
    verifier.remove_prefix(verifier_prefix.size());
    const auto salt = decodeHex<salt_length>(verifier);
    const auto expected = decodeHex<digest_length>(verifier.substr(2 * salt_length + 1));
    std::array<unsigned char, digest_length> digest{};
    return derivePassword(password, salt, digest) && CRYPTO_memcmp(digest.data(), expected.data(), digest.size()) == 0;
#else
    std::ignore = verifier;
    std::ignore = password;
    return false;
#endif
}
}


void ServerSettings::Authorization::init(const std::vector<std::string>& conf_roles, const std::vector<std::string>& conf_users,
                                         const std::vector<std::string>& stream_clients)
{
    roles.clear();
    users.clear();
    for (const auto& entry : conf_roles)
    {
        auto role = std::make_shared<Role>(entry);
        if (role->role.empty() || entry.find(':') == std::string::npos ||
            std::any_of(roles.begin(), roles.end(), [&](const auto& existing) { return existing->role == role->role; }))
            throw SnapException("Invalid or duplicate authorization role");
        roles.push_back(std::move(role));
    }

    auto empty_role = std::make_shared<Role>();
    for (const auto& entry : conf_users)
    {
        User user(entry);
        if (user.name.empty() || user.name.size() > 128 || user.name.find_first_of(" \t\r\n") != std::string::npos ||
            !validVerifier(user.password_hash) ||
            std::any_of(users.begin(), users.end(), [&](const User& existing) { return existing.name == user.name; }))
            throw SnapException("Invalid or duplicate authorization user; expected name:pbkdf2-sha256$<salt>$<digest>:role");
        auto role = std::find_if(roles.begin(), roles.end(), [&](const auto& candidate) { return candidate->role == user.role_name; });
        if (!user.role_name.empty() && role == roles.end())
            throw SnapException("Unknown role for authorization user '" + user.name + "'");
        user.role = user.role_name.empty() ? empty_role : *role;
        users.push_back(std::move(user));
    }
    if (users.empty())
        throw SnapException("Authorization requires at least one user");

    for (const auto& entry : stream_clients)
    {
        std::string client_id;
        const auto name = utils::string::split_left(entry, ':', client_id);
        auto user = std::find_if(users.begin(), users.end(), [&](const User& candidate) { return candidate.name == name; });
        if (client_id.empty() || user == users.end() || !user->stream_client_id.empty() ||
            std::any_of(users.begin(), users.end(), [&](const User& candidate) { return candidate.stream_client_id == client_id; }))
            throw SnapException("Invalid or duplicate authorization stream_client; expected username:client-id");
        user->stream_client_id = client_id;
    }
}


std::string AuthInfo::makePasswordVerifier(const std::string& password)
{
#ifdef HAS_OPENSSL
    if (password.empty() || password.size() > 1536)
        throw SnapException("Invalid password length");
    std::array<unsigned char, salt_length> salt{};
    std::array<unsigned char, digest_length> digest{};
    if (RAND_bytes(salt.data(), salt.size()) != 1 || !derivePassword(password, salt, digest))
        throw SnapException("Could not generate password verifier");
    return std::string(verifier_prefix) + encodeHex(salt) + '$' + encodeHex(digest);
#else
    std::ignore = password;
    throw SnapException("Authorization requires an OpenSSL build");
#endif
}


AuthInfo::AuthInfo(ServerSettings::Authorization auth_settings) : is_authenticated_(false), auth_settings_(std::move(auth_settings))
{
}


void AuthInfo::reset()
{
    is_authenticated_ = false;
    username_.clear();
}


ErrorCode AuthInfo::validateUser(const std::string& username, const std::string& password) const
{
    if (!auth_settings_.enabled)
        return {};
    auto user = std::find_if(auth_settings_.users.begin(), auth_settings_.users.end(),
                             [&](const ServerSettings::Authorization::User& candidate) { return candidate.name == username; });
    if (user == auth_settings_.users.end())
        return ErrorCode{AuthErrc::unknown_user};
    if (password.empty() || !validVerifier(user->password_hash) || !verifyPassword(user->password_hash, password))
        return ErrorCode{AuthErrc::wrong_password};
    return {};
}


ErrorCode AuthInfo::authenticate(const std::string& scheme, const std::string& param)
{
    reset();
    const std::string normalized = utils::string::trim_copy(utils::string::tolower_copy(scheme));
    if (normalized == "basic")
        return authenticateBasic(utils::string::trim_copy(param));
    if (normalized == "plain" && !auth_settings_.enabled)
        return authenticatePlain(utils::string::trim_copy(param));
    return {AuthErrc::auth_scheme_not_supported, "Unsupported authentication scheme"};
}


ErrorCode AuthInfo::authenticate(const std::string& auth)
{
    std::string param;
    const std::string scheme = utils::string::split_left(utils::string::trim_copy(auth), ' ', param);
    return authenticate(scheme, param);
}


ErrorCode AuthInfo::authenticateBasic(const std::string& credentials)
{
    reset();
    if (credentials.size() > 2048)
        return ErrorCode{AuthErrc::wrong_password};
    const auto decoded = base64_decode(credentials);
    if (auth_settings_.enabled && (decoded.find(':') == std::string::npos || base64_encode(decoded) != credentials))
        return ErrorCode{AuthErrc::wrong_password};
    return authenticatePlain(decoded);
}


ErrorCode AuthInfo::authenticatePlain(const std::string& user_password)
{
    reset();
    std::string password;
    const std::string username = utils::string::split_left(user_password, ':', password);
    auto ec = validateUser(username, password);
    if (!ec)
    {
        username_ = username;
        is_authenticated_ = true;
    }
    return ec;
}


bool AuthInfo::isAuthenticated() const
{
    return !auth_settings_.enabled || is_authenticated_;
}


bool AuthInfo::canStream(const std::string& client_id) const
{
    if (!auth_settings_.enabled)
        return true;
    return hasPermission("Streaming") && std::any_of(auth_settings_.users.begin(), auth_settings_.users.end(),
        [&](const auto& user) { return user.name == username_ && user.stream_client_id == client_id && !client_id.empty(); });
}


const std::string& AuthInfo::username() const
{
    return username_;
}


bool AuthInfo::hasPermission(const std::string& resource) const
{
    if (!auth_settings_.enabled)
        return true;

    if (!isAuthenticated())
        return false;

    const auto& user_iter = std::find_if(auth_settings_.users.begin(), auth_settings_.users.end(), [&](const auto& user) { return user.name == username_; });
    if (user_iter == auth_settings_.users.end())
        return false;

    const auto& role = user_iter->role;
    auto perm_iter = std::find_if(role->permissions.begin(), role->permissions.end(), [&](const std::string& permission)
    {
        if (!permission.empty() && (permission[0] == '-'))
            return false;
        return utils::string::wildcardMatch(permission, resource);
    });

    if (perm_iter != role->permissions.end())
    {
        auto not_perm_iter = std::find_if(role->permissions.begin(), role->permissions.end(), [&](const std::string& permission)
        {
            if (permission.empty() || (permission[0] != '-'))
                return false;
            return utils::string::wildcardMatch(permission.substr(1), resource);
        });

        if (not_perm_iter != role->permissions.end())
        {
            LOG(DEBUG, LOG_TAG) << "Found non-permission for ressource '" << resource << "': '" << *not_perm_iter << "'\n";
            return false;
        }

        LOG(DEBUG, LOG_TAG) << "Found permission for ressource '" << resource << "': '" << *perm_iter << "'\n";
        return true;
    }

    return false;
}
