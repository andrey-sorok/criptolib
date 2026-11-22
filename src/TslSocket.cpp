#include "TlsSocket.h"
#include "TlsError.h" // Подключаем наш новый файл

#include <unistd.h> 
#include <utility>  
#include <iostream>

void TlsSocket::cleanup()
{
    if (ssl) {
        SSL_shutdown(ssl); 
        SSL_free(ssl);
        ssl = nullptr;
    }
    if (fd >= 0) {
        close(fd);
        fd = -1;
    }
}

TlsSocket::TlsSocket(SSL_CTX *ctx, int socket_fd)
    : fd(socket_fd)
{
    if(!ctx) {
        log_tls_error(TLS_ERR_NULL_CONTEXT, "TlsSocket constructor");
        return;
    }
    
    if(fd < 0) {
        log_tls_error(TLS_ERR_SET_FD, "Invalid socket fd in constructor");
        return;
    }

    ssl = SSL_new(ctx);
    if(!ssl){
        log_tls_error(TLS_ERR_CREATE_SSL, "TlsSocket constructor");
        return;
    }

    if(SSL_set_fd(ssl, fd) != 1){
        log_tls_error(TLS_ERR_SET_FD, "TlsSocket constructor");
        SSL_free(ssl);
        ssl = nullptr;
    }
}

// ... (Move конструктор и оператор присваивания оставляем без изменений) ...

TlsSocket::TlsSocket(TlsSocket&& other) noexcept
    : ssl{std::exchange(other.ssl, nullptr)}, 
      fd{std::exchange(other.fd, -1)}
{}

TlsSocket &TlsSocket::operator=(TlsSocket&& other) noexcept
{
    if(this != &other){
        cleanup();
        ssl = std::exchange(other.ssl, nullptr);
        fd = std::exchange(other.fd, -1);
    }
    return *this;
}

bool TlsSocket::handshake(bool is_server)
{
    if(ssl == nullptr) {
        return log_tls_error(TLS_ERR_NULL_SSL, "Handshake called on invalid socket");
    }

    int ret = is_server ? SSL_accept(ssl) : SSL_connect(ssl);
    if(ret <= 0){
        // Вместо std::cerr пишем через нашу функцию
        int ssl_err_code = SSL_get_error(ssl, ret);
        std::string context = "SSL_get_error returned: " + std::to_string(ssl_err_code);
        
        return log_tls_error(TLS_ERR_HANDSHAKE, context);
    }

    return true; // Успех
}

ssize_t TlsSocket::read(void *buf, size_t len)
{
    if(!ssl) return -1; 
    return SSL_read(ssl, buf, len);
}

ssize_t TlsSocket::write(const void *buf, size_t len)
{
    if(!ssl) return -1; 
    return SSL_write(ssl, buf, len);
}

bool TlsSocket::is_valid() const
{
    return ssl != nullptr;
}

TlsSocket::~TlsSocket()
{
    cleanup();
}