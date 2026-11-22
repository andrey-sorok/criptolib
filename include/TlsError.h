#pragma once

#include <string>
#include <openssl/ssl.h>
#include <openssl/err.h>

// 1. Определяем коды ошибок через #define
#define TLS_SUCCESS             0
#define TLS_ERR_NULL_CONTEXT    -1
#define TLS_ERR_NULL_SSL        -2
#define TLS_ERR_CREATE_SSL      -3
#define TLS_ERR_SET_FD          -4
#define TLS_ERR_HANDSHAKE       -5

// 2. Функция для получения текстового описания
inline std::string get_tls_error_description(int error_code) 
{
    switch (error_code) {
        case TLS_SUCCESS:           return "Success";
        case TLS_ERR_NULL_CONTEXT:  return "Invalid SSL_CTX pointer (context is null)";
        case TLS_ERR_NULL_SSL:      return "SSL object is null or invalid";
        case TLS_ERR_CREATE_SSL:    return "Failed to allocate SSL structure";
        case TLS_ERR_SET_FD:        return "Failed to attach socket fd to SSL";
        case TLS_ERR_HANDSHAKE:     return "TLS Handshake failed";
        default:                    return "Unknown TLS error";
    }
}

// 3. Функция для логирования ошибки в stderr
// Если error_code == TLS_SUCCESS, ничего не делает (штатное поведение)
inline bool log_tls_error(int error_code, const std::string& context_msg = "")
{
    if (error_code == TLS_SUCCESS) {
        return true; // Штатное поведение
    }

    std::cerr << "[TLS ERROR] Code " << error_code << ": " << get_tls_error_description(error_code);
    if (!context_msg.empty()) {
        std::cerr << " (" << context_msg << ")";
    }
    std::cerr << std::endl;

    // Если это ошибка рукопожатия или SSL объекта, печатаем стек OpenSSL
    if (error_code == TLS_ERR_HANDSHAKE || error_code == TLS_ERR_CREATE_SSL) {
        ERR_print_errors_fp(stderr);
    }

    return false;
}