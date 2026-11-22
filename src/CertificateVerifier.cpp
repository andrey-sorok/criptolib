#include "CertificateVerifier.h"

#include <iostream>

int CertificateVerifier::verify_callback(int preverify_ok, X509_STORE_CTX *x509_ctx)
{
    // 1. Получаем контекст, чтобы узнать код ошибки и глубину цепочки
    int err = X509_STORE_CTX_get_error(x509_ctx);
    int depth = X509_STORE_CTX_get_error_depth(x509_ctx);
    
    // 2. Получаем сертификат, на котором произошла проверка (по индексу depth)
    X509* cert = X509_STORE_CTX_get_current_cert(x509_ctx);
    char buf[256];
    X509_NAME_oneline(X509_get_subject_name(cert), buf, sizeof(buf));

    // 3. Если базовая проверка OpenSSL не прошла — логируем и отклоняем
    if (preverify_ok == 0) {
        std::cerr << "[TLS Verify] ОШИБКА на глубине " << depth 
                  << ": " << X509_verify_cert_error_string(err) 
                  << "\nСертификат: " << buf << std::endl;
        return 0; // Отклоняем соединение
    }

    // 4. Если базовая проверка прошла, но это корневой CA (глубина 0 или последняя)
    // Здесь можно добавить кастомную логику (например, проверку отпечатка CA)
    
    // 5. Логируем успешную проверку (можно убрать, чтобы не спамить, если цепочка длинная)
    std::cout << "[TLS Verify] УСПЕХ на глубине " << depth << ": " << buf << std::endl;

    return 1; // Разрешаем продолжать
}