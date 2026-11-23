#pragma once

#include <openssl/ssl.h>
#include <openssl/err.h>
#include <openssl/x509v3.h>
#include <string>

class CertificateVerifier {
public:
    // Этот метод будет передан в SSL_CTX_set_verify
    static int verify_callback(int preverify_ok, X509_STORE_CTX *x509_ctx);

    // Ожидаемое DNS-имя сертификата. Если строка пустая — проверка DNS не выполняется.
    static void set_expected_hostname(const std::string& hostname);
    static const std::string& expected_hostname();

private:
    static std::string expected_hostname_;
};