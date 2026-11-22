#pragma once

#include <memory>

#include <openssl/ssl.h>
#include <openssl/err.h>

class PKIManager;

struct SSLCTXDeleter
{
    void operator()(SSL_CTX *p) const;
};

using SSLCTXPtr = std::unique_ptr<SSL_CTX, SSLCTXDeleter>;


class TlsContextBuilder
{
public:
    static SSLCTXPtr build_context(PKIManager &pki, bool is_server = true, bool require_mtls = false);
};