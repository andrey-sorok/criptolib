#pragma once

#include <openssl/ssl.h>
#include <openssl/err.h>
#include <iostream>

class TlsSocket {
private:
    SSL* ssl = nullptr;           // Указатель на конкретную сессию
    int fd = -1;           // Сокет (или BIO)

    void cleanup();
public:
    // Создается на базе УЖЕ СУЩЕСТВУЮЩЕГО контекста
    TlsSocket(SSL_CTX* ctx, int socket_fd);

    TlsSocket(const TlsSocket& other) = delete;
    TlsSocket& operator=(const TlsSocket& other) = delete;

    TlsSocket(TlsSocket&& other) noexcept;
    TlsSocket& operator=(TlsSocket&& other) noexcept;

    bool handshake(bool is_server);

    ssize_t read(void* buf, size_t len); 
    ssize_t write(const void* buf, size_t len);

    bool is_valid() const;
    
    ~TlsSocket();
};