#pragma once

#include <openssl/ssl.h>
#include <openssl/err.h>

class CertificateVerifier {
public:
    // Этот метод будет передан в SSL_CTX_set_verify
    static int verify_callback(int preverify_ok, X509_STORE_CTX *x509_ctx);
};