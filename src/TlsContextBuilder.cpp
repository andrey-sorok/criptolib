#include "TlsContextBuilder.h"

#include "PKIManager.h"
#include "CertificateVerifier.h"
#include <iostream>

void SSLCTXDeleter::operator()(SSL_CTX *p) const
{
    SSL_CTX_free(p);
}

SSLCTXPtr TlsContextBuilder::build_context(PKIManager &pki, bool is_server, bool require_mtls)
{
    SSL_CTX *ctx = nullptr;
    if (is_server)
        ctx = SSL_CTX_new(TLS_server_method());
    else
        ctx = SSL_CTX_new(TLS_client_method());

    if(!ctx)
        return SSLCTXPtr();

    if (pki.ca_store) {
        X509_STORE_up_ref(pki.ca_store.get()); // <-- Защита от Double Free
        SSL_CTX_set_cert_store(ctx, pki.ca_store.get());
    } else {
        SSL_CTX_free(ctx); // Чистим контекст, если CA нет
        return SSLCTXPtr();
    }

    if (pki.cert && pki.key) {
        if (SSL_CTX_use_certificate(ctx, pki.cert.get()) != 1) {
            SSL_CTX_free(ctx); // <-- Обязательно чистим память при ошибке!
            return SSLCTXPtr();
        }
        if (SSL_CTX_use_PrivateKey(ctx, pki.key.get()) != 1) {
            SSL_CTX_free(ctx); // <-- Обязательно чистим память при ошибке!
            return SSLCTXPtr();
        }
        if (SSL_CTX_check_private_key(ctx) != 1) { 
            SSL_CTX_free(ctx);
            return SSLCTXPtr();
        }
    } else if (is_server) {
        // Если это сервер, а сертификатов нет — это критическая ошибка
        SSL_CTX_free(ctx);
        return SSLCTXPtr();
    }

    if(is_server){
        if(require_mtls){
            // Требуем сертификат от клиента (FAIL_IF_NO_PEER_CERT) и проверяем его (VERIFY_PEER)
           SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER | (is_server && require_mtls ? SSL_VERIFY_FAIL_IF_NO_PEER_CERT : 0), 
                   CertificateVerifier::verify_callback);
        }else{
            // Обычный TLS: сервер не требует сертификат клиента (но если клиент пришлет, можно проверить)
            SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, nullptr);
        }
    }else{
        // Клиент проверяет сертификат сервера (цепочку, даты, отзыв и DNS-имя)
        SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, CertificateVerifier::verify_callback);
    }

    SSLCTXPtr ssl_ctx_ptr(ctx);

    return ssl_ctx_ptr;
}