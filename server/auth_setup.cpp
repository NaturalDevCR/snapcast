// SPDX-License-Identifier: GPL-3.0-or-later
#include "auth_setup.hpp"

#include "authinfo.hpp"
#include "auth_tls.hpp"
#include "common/popl.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstdio>
#include <filesystem>
#include <iostream>
#include <memory>
#include <optional>
#include <sstream>
#include <string_view>
#include <system_error>

#ifdef HAS_OPENSSL
#include <fcntl.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <termios.h>
#include <unistd.h>
#if defined(__linux__)
#include <sys/xattr.h>
#elif defined(__APPLE__)
#include <sys/acl.h>
#endif
#endif

namespace
{
constexpr auto usage = "Usage: snapserver auth setup [-c <config>] [--role controller|admin|speaker] [--tls-host <host>]";

#ifdef HAS_OPENSSL
using File = std::unique_ptr<std::FILE, decltype(&std::fclose)>;

[[noreturn]] void fileError(const char* message)
{
    throw std::system_error(errno, std::generic_category(), message);
}

File openFile(int fd, const char* mode)
{
    if (fd < 0)
        fileError("Could not open configuration file");
    if (auto* file = fdopen(fd, mode))
        return File(file, std::fclose);
    const int error = errno;
    close(fd);
    throw std::system_error(error, std::generic_category(), "Could not open configuration stream");
}

std::string prompt(const char* label)
{
    std::cerr << label << std::flush;
    std::string value;
    if (!std::getline(std::cin, value))
        throw SnapException("Setup cancelled");
    return value;
}

class HiddenInput
{
public:
    HiddenInput()
    {
        if (!isatty(STDIN_FILENO))
            return;
        if (tcgetattr(STDIN_FILENO, &original_) != 0)
            fileError("Could not read terminal settings");
        auto hidden = original_;
        hidden.c_lflag &= ~ECHO;
        if (tcsetattr(STDIN_FILENO, TCSANOW, &hidden) != 0)
            fileError("Could not hide password input");
        active_ = true;
    }

    ~HiddenInput()
    {
        if (active_)
            tcsetattr(STDIN_FILENO, TCSANOW, &original_);
    }

private:
    termios original_{};
    bool active_{false};
};

std::string passwordPrompt(const char* label)
{
    HiddenInput hidden;
    auto value = prompt(label);
    std::cerr << '\n';
    return value;
}

std::vector<std::string> values(const std::shared_ptr<popl::Value<std::string>>& option)
{
    std::vector<std::string> result;
    for (size_t index = 0; index < option->count(); ++index)
        result.push_back(option->value(index));
    return result;
}

std::string readConfig(std::FILE* file)
{
    std::string contents;
    std::array<char, 8192> buffer{};
    while (const auto count = std::fread(buffer.data(), 1, buffer.size(), file))
        contents.append(buffer.data(), count);
    if (std::ferror(file))
        fileError("Could not read configuration file");
    return contents;
}

bool sameFile(const struct stat& lhs, const struct stat& rhs)
{
    return lhs.st_dev == rhs.st_dev && lhs.st_ino == rhs.st_ino;
}

void preserveAccessAcl(int source, int target)
{
#if defined(__linux__)
    constexpr auto attribute = "system.posix_acl_access";
    const auto size = fgetxattr(source, attribute, nullptr, 0);
    if (size >= 0)
    {
        std::vector<char> acl(static_cast<size_t>(size));
        if (fgetxattr(source, attribute, acl.data(), acl.size()) != size || fsetxattr(target, attribute, acl.data(), acl.size(), 0) != 0)
            fileError("Could not preserve configuration access ACL");
    }
    else if (errno == ENODATA)
    {
        if (fremovexattr(target, attribute) != 0 && errno != ENODATA)
            fileError("Could not clear inherited configuration ACL");
    }
    else if (errno != ENOTSUP)
        fileError("Could not inspect configuration access ACL");
#elif defined(__APPLE__)
    auto acl = acl_get_fd_np(source, ACL_TYPE_EXTENDED);
    if (!acl && errno == ENOTSUP)
        return;
    if (!acl && errno == ENOENT)
        acl = acl_init(0);
    if (!acl)
        fileError("Could not inspect configuration access ACL");
    const auto result = acl_set_fd_np(target, acl, ACL_TYPE_EXTENDED);
    const int error = errno;
    acl_free(acl);
    if (result != 0)
        throw std::system_error(error, std::generic_category(), "Could not preserve configuration access ACL");
#else
    std::ignore = source;
    std::ignore = target;
#endif
}

void saveConfig(const std::filesystem::path& path, const struct stat& original, std::FILE* source,
                const std::string& before, const std::string& contents)
{
    std::string temporary = path.string() + ".XXXXXX";
    const int fd = mkstemp(temporary.data());
    if (fd < 0)
        fileError("Could not create temporary configuration file");
    try
    {
        auto file = openFile(fd, "wb");
        struct stat current{};
        if (fstat(fd, &current) != 0 ||
            ((current.st_uid != original.st_uid || current.st_gid != original.st_gid) && fchown(fd, original.st_uid, original.st_gid) != 0) ||
            fchmod(fd, original.st_mode & 0777) != 0)
            fileError("Could not preserve configuration ownership and permissions");
        preserveAccessAcl(fileno(source), fd);
        if (std::fwrite(contents.data(), 1, contents.size(), file.get()) != contents.size() || std::fflush(file.get()) != 0 || fsync(fd) != 0)
            fileError("Could not write configuration file");
        if (std::fclose(file.release()) != 0)
            fileError("Could not close configuration file");
        if (std::fseek(source, 0, SEEK_SET) != 0)
            fileError("Could not check whether configuration changed during setup");
        if (readConfig(source) != before || lstat(path.c_str(), &current) != 0 || !sameFile(original, current) ||
            original.st_mode != current.st_mode || original.st_uid != current.st_uid || original.st_gid != current.st_gid || current.st_nlink != 1)
            throw SnapException("Configuration file changed during setup; try again");
        std::filesystem::rename(temporary, path);
    }
    catch (...)
    {
        std::remove(temporary.c_str());
        throw;
    }
}

void insertSettings(std::string& contents, const std::string& section, const std::string& additions)
{
    const std::string newline = contents.find("\r\n") != std::string::npos ? "\r\n" : "\n";
    std::istringstream input(contents);
    std::string line;
    size_t offset = 0;
    while (std::getline(input, line))
    {
        offset += line.size() + 1;
        line = utils::string::trim_copy(line);
        if (line.size() >= 2 && line.front() == '[' && line.back() == ']' &&
            utils::string::trim_copy(line.substr(1, line.size() - 2)) == section)
        {
            if (offset > contents.size())
            {
                contents += newline;
                offset = contents.size();
            }
            contents.insert(offset, additions);
            return;
        }
    }
    if (!contents.empty())
        contents += contents.back() == '\n' ? newline : newline + newline;
    contents += '[' + section + ']' + newline + additions;
}

void addAccount(const std::filesystem::path& path, const std::string& username, const std::string& role, const std::string& permissions,
                const std::string& verifier, const std::string& client_id, const std::string& tls_host)
{
    for (;;)
    {
        auto file = openFile(open(path.c_str(), O_RDWR | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC), "rb");
        const int fd = fileno(file.get());
        struct stat original{}, current{};
        if (fstat(fd, &original) != 0)
            fileError("Could not inspect configuration file");
        if (!S_ISREG(original.st_mode))
            throw SnapException("Configuration must be a regular file");
        if (flock(fd, LOCK_EX) != 0 || lstat(path.c_str(), &current) != 0)
            fileError("Could not lock configuration file");
        // A concurrent setup can replace the inode while we wait for its lock.
        if (!sameFile(original, current))
            continue;

        original = current;
        if (original.st_nlink != 1)
            throw SnapException("Configuration has hard links; choose a regular configuration file with one link");
        const auto before = readConfig(file.get());
        auto contents = before;
        std::istringstream input(before);
        popl::OptionParser parser;
        auto roles = parser.add<popl::Value<std::string>>("", "authorization.role", "Roles");
        auto users = parser.add<popl::Value<std::string>>("", "authorization.user", "Users");
        auto clients = parser.add<popl::Value<std::string>>("", "authorization.stream_client", "Speakers");
        auto certificate = parser.add<popl::Value<std::string>>("", "ssl.certificate", "TLS certificate");
        auto certificate_key = parser.add<popl::Value<std::string>>("", "ssl.certificate_key", "TLS key");
        auto service_user = parser.add<popl::Value<std::string>>("", "server.user", "Snapserver service user", "snapserver");
        parser.parse(input);
        auto role_entries = values(roles);
        auto user_entries = values(users);
        auto client_entries = values(clients);

        const auto role_entry = role + ':' + permissions;
        const auto user_entry = username + ':' + verifier + ':' + role;
        const std::string newline = contents.find("\r\n") != std::string::npos ? "\r\n" : "\n";
        std::string additions;
        if (std::find(role_entries.begin(), role_entries.end(), role_entry) == role_entries.end())
        {
            role_entries.push_back(role_entry);
            additions += "role = " + role_entry + newline;
        }
        user_entries.push_back(user_entry);
        additions += "user = " + user_entry + newline;
        if (!client_id.empty())
        {
            client_entries.push_back(username + ':' + client_id);
            additions += "stream_client = " + client_entries.back() + newline;
        }

        ServerSettings::Authorization auth;
        auth.init(role_entries, user_entries, client_entries);
        insertSettings(contents, "authorization", additions);
        std::optional<LocalTlsFiles> tls;
        if (!tls_host.empty())
        {
            if (certificate->is_set() || certificate_key->is_set())
                throw SnapException("A TLS certificate or key is already configured; run setup without --tls-host to keep it");
            tls.emplace(path.parent_path());
            tls->generate(tls_host, service_user->value(), service_user->is_set());
            const auto ssl = "certificate = " + tls->certificate().string() + newline + "certificate_key = " + tls->key().string() + newline;
            insertSettings(contents, "ssl", ssl);
        }
        saveConfig(path, original, file.get(), before, contents);
        if (tls)
        {
            tls->keep();
            std::cout << "Trust this local TLS certificate on your clients: " << tls->certificate() << '\n';
        }
        return;
    }
}
#endif
}

int runAuthSetup(int argc, const char* const argv[], const std::string& default_config)
{
    try
    {
        if (argc == 2 && std::string_view(argv[1]) == "--help")
        {
            std::cout << usage << '\n';
            return EXIT_SUCCESS;
        }
        if (argc < 2 || std::string_view(argv[1]) != "setup")
            throw SnapException(usage);

        popl::OptionParser options(usage);
        auto config = options.add<popl::Value<std::string>>("c", "config", "Path to the existing Snapserver configuration", default_config);
        auto preset = options.add<popl::Value<std::string>>("", "role", "Account role: controller, admin or speaker", "controller");
        auto tls_host = options.add<popl::Value<std::string>>("", "tls-host", "Generate a local TLS certificate for this DNS name or IP address", "");
        auto help = options.add<popl::Switch>("h", "help", "Show setup options");
        options.parse(argc - 1, argv + 1);
        if (!options.unknown_options().empty() || !options.non_option_args().empty())
            throw SnapException(usage);
        if (help->is_set())
        {
            std::cout << options << '\n';
            return EXIT_SUCCESS;
        }
#ifdef HAS_OPENSSL
        const auto role = preset->value();
        std::string permissions;
        if (role == "controller")
            permissions = "Server.GetStatus,Client.GetStatus,Client.SetVolume,Client.SetLatency,Group.*,Control.Notifications";
        else if (role == "admin")
            permissions = "*,-Streaming";
        else if (role == "speaker")
            permissions = "Streaming";
        else
            throw SnapException("Choose controller, admin or speaker");

        const auto path = std::filesystem::canonical(config->value());
        const auto username = prompt("Username: ");
        if (username.empty() || username.size() > 128 ||
            username.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-") != std::string::npos)
            throw SnapException("Username may contain only ASCII letters, digits, dots, underscores and hyphens");
        const auto client_id = role == "speaker" ? utils::string::trim_copy(prompt("Snapclient ID: ")) : std::string{};
        if (role == "speaker" && (client_id.empty() || std::any_of(client_id.begin(), client_id.end(), [](unsigned char ch) { return ch < 32 || ch == 127; })))
            throw SnapException("A valid Snapclient ID is required");

        const auto password = passwordPrompt("Password: ");
        if (password != passwordPrompt("Confirm password: "))
            throw SnapException("Passwords do not match");
        if (password.empty() || username.size() + 1 + password.size() > 1536)
            throw SnapException("Invalid password length");

        const auto verifier = AuthInfo::makePasswordVerifier(password);
        addAccount(path, username, "snapcast-setup-" + role, permissions, verifier, client_id, tls_host->value());
        std::cout << "Saved " << role << " account '" << username << "' in " << path << ". Authorization activates through [authorization] enabled.\n";
        return EXIT_SUCCESS;
#else
        throw SnapException("Authorization requires an OpenSSL build");
#endif
    }
    catch (const std::exception& error)
    {
        std::cerr << "snapserver auth: " << error.what() << '\n';
        return EXIT_FAILURE;
    }
}
