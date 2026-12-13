// SPDX-License-Identifier: GPL-3.0-or-later
#include "auth_tls.hpp"

#ifdef HAS_OPENSSL
#include "common/snap_exception.hpp"

#include <boost/asio/ip/address.hpp>
#include <openssl/bn.h>
#include <openssl/ec.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/x509v3.h>

#include <array>
#include <cerrno>
#include <cstdlib>
#include <cstdio>
#include <memory>
#include <pwd.h>
#include <stdexcept>
#include <sys/stat.h>
#include <system_error>
#include <unistd.h>
#ifdef __APPLE__
#include <sys/acl.h>
#endif

namespace
{
void require(bool ok, const char* message)
{
    if (!ok)
        throw SnapException(message);
}

std::string subjectAltName(const std::string& host)
{
    boost::system::error_code ec;
    auto address = boost::asio::ip::make_address(host, ec);
    if (!ec && (!address.is_v6() || address.to_v6().scope_id() == 0))
        return "IP:" + address.to_string();
    constexpr auto dns_chars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-.";
    if (host.empty() || host.size() > 253 || host.front() == '.' || host.back() == '.' || host.find_first_not_of(dns_chars) != std::string::npos)
        throw SnapException("TLS host must be a DNS name or IP address without a port");
    size_t start = 0;
    while (start < host.size())
    {
        size_t end = host.find('.', start);
        if (end == std::string::npos)
            end = host.size();
        if (end == start || end - start > 63 || host[start] == '-' || host[end - 1] == '-')
            throw SnapException("Invalid TLS hostname");
        start = end + 1;
    }
    return "DNS:" + host;
}

void addExtension(X509* certificate, int id, const char* value)
{
    X509V3_CTX context{};
    X509V3_set_ctx(&context, certificate, certificate, nullptr, nullptr, 0);
    std::unique_ptr<X509_EXTENSION, decltype(&X509_EXTENSION_free)> extension(
        X509V3_EXT_conf_nid(nullptr, &context, id, value), X509_EXTENSION_free);
    require(extension && X509_add_ext(certificate, extension.get(), -1) == 1, "Could not add TLS certificate extension");
}

template <typename Write>
void writePem(const std::filesystem::path& path, Write write)
{
    std::unique_ptr<std::FILE, decltype(&std::fclose)> file(std::fopen(path.c_str(), "wb"), std::fclose);
    require(file && write(file.get()) == 1 && std::fflush(file.get()) == 0 && fsync(fileno(file.get())) == 0, "Could not write TLS file");
    require(std::fclose(file.release()) == 0, "Could not close TLS file");
}
}

LocalTlsFiles::LocalTlsFiles(const std::filesystem::path& parent)
{
    auto directory = (parent / "snapserver-tls-XXXXXX").string();
    if (directory.find_first_of("\r\n") != std::string::npos)
        throw SnapException("TLS directory must be representable in snapserver.conf");
    if (mkdtemp(directory.data()) == nullptr)
        throw std::system_error(errno, std::generic_category(), "Could not create TLS directory");
#ifdef __APPLE__
    // Keep inherited directory ACLs from granting access to the generated key.
    const auto acl = acl_init(0);
    const int result = acl ? acl_set_file(directory.c_str(), ACL_TYPE_EXTENDED, acl) : -1;
    const int error = errno;
    if (acl)
        acl_free(acl);
    if (result != 0 && error != ENOTSUP)
    {
        rmdir(directory.c_str());
        throw std::system_error(error, std::generic_category(), "Could not secure the TLS directory ACL");
    }
#endif
    directory_ = std::move(directory);
}

LocalTlsFiles::~LocalTlsFiles()
{
    if (keep_)
        return;
    std::error_code ignored;
    std::filesystem::remove(certificate(), ignored);
    std::filesystem::remove(key(), ignored);
    std::filesystem::remove(directory_, ignored);
}

std::filesystem::path LocalTlsFiles::certificate() const
{
    return directory_ / "snapserver.crt";
}

std::filesystem::path LocalTlsFiles::key() const
{
    return directory_ / "snapserver.key";
}

void LocalTlsFiles::keep()
{
    keep_ = true;
}

void LocalTlsFiles::generate(const std::string& host, const std::string& service_user, bool explicit_user) const
{
    const auto san = subjectAltName(host);
    std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)> generator(EVP_PKEY_CTX_new_id(EVP_PKEY_EC, nullptr), EVP_PKEY_CTX_free);
    require(generator && EVP_PKEY_keygen_init(generator.get()) == 1 &&
                EVP_PKEY_CTX_set_ec_paramgen_curve_nid(generator.get(), NID_X9_62_prime256v1) == 1,
            "Could not configure TLS key generation");
    EVP_PKEY* generated = nullptr;
    require(EVP_PKEY_keygen(generator.get(), &generated) == 1, "Could not generate TLS key");
    std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> private_key(generated, EVP_PKEY_free);

    std::unique_ptr<X509, decltype(&X509_free)> cert(X509_new(), X509_free);
    std::array<unsigned char, 16> serial_bytes{};
    require(cert && X509_set_version(cert.get(), 2) == 1 && RAND_bytes(serial_bytes.data(), serial_bytes.size()) == 1,
            "Could not initialize TLS certificate");
    serial_bytes.front() |= 1;
    std::unique_ptr<BIGNUM, decltype(&BN_free)> serial(BN_bin2bn(serial_bytes.data(), serial_bytes.size(), nullptr), BN_free);
    std::unique_ptr<X509_NAME, decltype(&X509_NAME_free)> subject(X509_NAME_new(), X509_NAME_free);
    // The SAN carries the identity, including names longer than a common name can hold.
    const auto common_name = host.size() <= 64 ? host : std::string("Snapserver");
    require(serial && BN_to_ASN1_INTEGER(serial.get(), X509_get_serialNumber(cert.get())) &&
                X509_gmtime_adj(X509_getm_notBefore(cert.get()), -300) && X509_gmtime_adj(X509_getm_notAfter(cert.get()), 365L * 86400) &&
                subject && X509_NAME_add_entry_by_txt(subject.get(), "CN", MBSTRING_ASC,
                    reinterpret_cast<const unsigned char*>(common_name.data()), static_cast<int>(common_name.size()), -1, 0) == 1 &&
                X509_set_subject_name(cert.get(), subject.get()) == 1 && X509_set_issuer_name(cert.get(), subject.get()) == 1 &&
                X509_set_pubkey(cert.get(), private_key.get()) == 1,
            "Could not set TLS certificate attributes");
    addExtension(cert.get(), NID_subject_alt_name, san.c_str());
    addExtension(cert.get(), NID_basic_constraints, "critical,CA:FALSE");
    addExtension(cert.get(), NID_key_usage, "critical,digitalSignature");
    addExtension(cert.get(), NID_ext_key_usage, "serverAuth");
    require(X509_sign(cert.get(), private_key.get(), EVP_sha256()) > 0, "Could not sign TLS certificate");

    // The containing directory is private until the key permissions and owner are set.
    writePem(key(), [&](std::FILE* file) { return PEM_write_PrivateKey(file, private_key.get(), nullptr, nullptr, 0, nullptr, nullptr); });
    writePem(certificate(), [&](std::FILE* file) { return PEM_write_X509(file, cert.get()); });
    if (geteuid() == 0)
    {
        const auto* owner = getpwnam(service_user.c_str());
        if (!owner && explicit_user)
            throw SnapException("Configured Snapserver service user was not found");
        if (owner && chown(key().c_str(), owner->pw_uid, owner->pw_gid) != 0)
            throw std::system_error(errno, std::generic_category(), "Could not assign TLS key to the service user");
    }
    if (chmod(key().c_str(), 0600) != 0 || chmod(certificate().c_str(), 0644) != 0 || chmod(directory_.c_str(), 0755) != 0)
        throw std::system_error(errno, std::generic_category(), "Could not set TLS file permissions");
}
#endif
