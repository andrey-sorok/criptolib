#include "CertificateVerifier.h"

#include <cstdio>
#include <iostream>

std::string CertificateVerifier::expected_hostname_;

void CertificateVerifier::set_expected_hostname(const std::string& hostname)
{
    expected_hostname_ = hostname;
}

const std::string& CertificateVerifier::expected_hostname()
{
    return expected_hostname_;
}

int CertificateVerifier::verify_callback(int preverify_ok, X509_STORE_CTX *x509_ctx)
{
    // 1. Получаем контекст, чтобы узнать код ошибки и глубину цепочки
    int err = X509_STORE_CTX_get_error(x509_ctx);
    int depth = X509_STORE_CTX_get_error_depth(x509_ctx);
    
    // 2. Получаем сертификат, на котором произошла проверка (по индексу depth)
    X509* cert = X509_STORE_CTX_get_current_cert(x509_ctx);
    char buf[256];
    if (cert)
        X509_NAME_oneline(X509_get_subject_name(cert), buf, sizeof(buf));
    else
        std::snprintf(buf, sizeof(buf), "<unknown>");

    // 3. Если базовая проверка OpenSSL не прошла — логируем и отклоняем.
    //    Сюда попадают и ошибки дат, и ошибки отзыва (CRL).
    if (preverify_ok == 0) {
        std::cerr << "[TLS Verify] ERROR at depth " << depth 
                  << ": " << X509_verify_cert_error_string(err) 
                  << "\nCertificate: " << buf << std::endl;

        // Понятная диагностика по кодам отзыва и дат
        switch (err) {
        case X509_V_ERR_CERT_NOT_YET_VALID:
            std::cerr << "            -> Certificate is not yet valid (notBefore in the future)\n";
            break;
        case X509_V_ERR_CERT_HAS_EXPIRED:
            std::cerr << "            -> Certificate has expired (notAfter in the past)\n";
            break;
        case X509_V_ERR_CERT_REVOKED:
            std::cerr << "            -> Certificate REVOKED (present in CRL)\n";
            break;
        case X509_V_ERR_UNABLE_TO_GET_CRL:
        case X509_V_ERR_UNABLE_TO_GET_CRL_ISSUER:
            std::cerr << "            -> Unable to get CRL / CRL issuer\n";
            break;
        case X509_V_ERR_CRL_NOT_YET_VALID:
            std::cerr << "            -> CRL is not yet valid\n";
            break;
        case X509_V_ERR_CRL_HAS_EXPIRED:
            std::cerr << "            -> CRL has expired\n";
            break;
        default:
            break;
        }

        return 0; // Отклоняем соединение
    }

    // 4. Явная проверка даты сертификата.
    //    OpenSSL и так проверяет дату в X509_verify_cert, но здесь можно
    //    добавить grace period или проверку на конкретную дату.
    if (cert) {
        // X509_cmp_current_time: > 0 -> время ещё не наступило (notBefore в будущем)
        if (X509_cmp_current_time(X509_get0_notBefore(cert)) > 0) {
            std::cerr << "[TLS Verify] Certificate is not yet valid: " << buf << std::endl;
            return 0;
        }
        // < 0 -> время уже прошло (notAfter в прошлом)
        if (X509_cmp_current_time(X509_get0_notAfter(cert)) < 0) {
            std::cerr << "[TLS Verify] Certificate has expired: " << buf << std::endl;
            return 0;
        }
    }

    // 5. Проверка DNS-имени (hostname) конечного сертификата.
    //    Выполняется только на стороне клиента (проверяем серверный сертификат)
    //    и только если задано ожидаемое имя. Пустая строка = проверка отключена.
    if (depth == 0 && cert && !expected_hostname_.empty()) {
        SSL* ssl = static_cast<SSL*>(X509_STORE_CTX_get_ex_data(
            x509_ctx, SSL_get_ex_data_X509_STORE_CTX_idx()));

        if (ssl && !SSL_is_server(ssl) &&
            X509_check_host(cert, expected_hostname_.c_str(),
                            expected_hostname_.size(), 0, nullptr) != 1) {
            std::cerr << "[TLS Verify] Hostname mismatch: expected \""
                      << expected_hostname_ << "\", certificate subject: "
                      << buf << std::endl;
            return 0;
        }
    }

    // 6. Логируем успешную проверку (можно убрать, чтобы не спамить, если цепочка длинная)
    std::cout << "[TLS Verify] OK at depth " << depth << ": " << buf << std::endl;

    return 1; // Разрешаем продолжать
}