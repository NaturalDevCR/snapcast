// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <filesystem>
#include <string>

class LocalTlsFiles
{
public:
    explicit LocalTlsFiles(const std::filesystem::path& parent);
    ~LocalTlsFiles();
    LocalTlsFiles(const LocalTlsFiles&) = delete;
    LocalTlsFiles& operator=(const LocalTlsFiles&) = delete;

    void generate(const std::string& host, const std::string& service_user, bool explicit_user) const;
    void keep();
    std::filesystem::path certificate() const;
    std::filesystem::path key() const;

private:
    std::filesystem::path directory_;
    bool keep_{false};
};
