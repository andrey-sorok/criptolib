#pragma once

#include <string>

#include <openssl/ssl.h>
#include <openssl/err.h>
#include <memory>

struct X509StoreDeleter
{
    void operator()(X509_STORE *p) const;
};

struct X509Deleter
{
    void operator()(X509* p) const;
};

struct EVPPKEYDeleter
{
    void operator()(EVP_PKEY *p) const;
};

using X509SorePtr   = std::unique_ptr<X509_STORE, X509StoreDeleter>;
using X509Ptr       = std::unique_ptr<X509, X509Deleter>;
using EVPPKEYPtr    = std::unique_ptr<EVP_PKEY, EVPPKEYDeleter>;

class PKIManager
{
 public:
    X509SorePtr     ca_store;
    X509Ptr         cert;
    EVPPKEYPtr      key;

    bool load_ca(const std::string& ca_path);
    bool load_cert(const std::string& cert_path);
    bool load_key(const std::string& key_path);
    bool load_crl(const std::string& crl_path);
    bool validate_pair() const;
};
