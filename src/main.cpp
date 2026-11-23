
#include <iostream>
#include <openssl/ssl.h>
#include <openssl/err.h>
#include <filesystem>
#include <thread>
#include <chrono>

// Системные библиотеки для сокетов
#include <sys/socket.h>
#include <arpa/inet.h>
#include <unistd.h>

#include "PKIManager.h"
#include "TlsContextBuilder.h"
#include "TlsSocket.h"
#include "CertificateVerifier.h"

constexpr int PORT = 8080;

// --- Функция сервера (выполняется в отдельном потоке) ---
void run_server(SSL_CTX* ctx_server) {
    // 1. Создаем TCP сокет
    int server_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (server_fd == 0) {
        std::cerr << "[Server] Socket creation failed\n";
        return;
    }

    // Позволяем сразу переиспользовать порт (чтобы тесты не падали)
    int opt = 1;
    setsockopt(server_fd, SOL_SOCKET, SO_REUSEADDR | SO_REUSEPORT, &opt, sizeof(opt));

    // 2. Привязываем к порту
    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = INADDR_ANY;
    address.sin_port = htons(PORT);

    if (bind(server_fd, (struct sockaddr*)&address, sizeof(address)) < 0) {
        std::cerr << "[Server] Bind failed\n";
        close(server_fd);
        return;
    }

    // 3. Слушаем порт
    if (listen(server_fd, 1) < 0) {
        std::cerr << "[Server] Listen failed\n";
        close(server_fd);
        return;
    }

    std::cout << "[Server] Ждем подключения на порту " << PORT << "...\n";

    // 4. Принимаем соединение
    int client_fd = accept(server_fd, nullptr, nullptr);
    if (client_fd < 0) {
        std::cerr << "[Server] Accept failed\n";
        close(server_fd);
        return;
    }

    std::cout << "[Server] Клиент подключился (TCP). Начинаем TLS handshake...\n";

    // 5. Оборачиваем сокет в TlsSocket и делаем handshake
    TlsSocket tls_socket(ctx_server, client_fd);
    if (!tls_socket.handshake(true)) {
        std::cerr << "[Server] mTLS Handshake FAILED!\n";
        close(server_fd);
        return;
    }

    std::cout << "[Server] mTLS Handshake УСПЕШЕН! Сертификат клиента проверен.\n";

    // 6. Читаем сообщение от клиента
    char buffer[1024] = {0};
    ssize_t bytes_read = tls_socket.read(buffer, sizeof(buffer) - 1);
    if (bytes_read > 0) {
        std::cout << "[Server] Получено сообщение: " << buffer << "\n";
    }

    // 7. Отправляем ответ
    const char* reply = "Hello from Server via mTLS!";
    tls_socket.write(reply, strlen(reply));

    close(server_fd);
    std::cout << "[Server] Завершение работы.\n";
}

int main()
{
    std::cout << "Текущая рабочая директория: " << std::filesystem::current_path() << std::endl;
    //OPENSSL_init_ssl(0, nullptr);
    
    PKIManager pkiServer;
    pkiServer.load_ca("pki/ca/ca.crt");
    pkiServer.load_cert("pki/server/server.crt");
    pkiServer.load_key("pki/server/server.key");

    // Загружаем CRL. Если файла нет — проверка отзыва просто не включится.
    if(!pkiServer.load_crl("pki/ca/ca.crl")) {
        std::cerr << "[WARN] Failed to load CRL for server (revocation check disabled)\n";
    }

    if(!pkiServer.validate_pair()) {
        std::cerr << "Ошибка валидации серверных ключей\n";
        return 1;
    }
 
    auto ctx_server = TlsContextBuilder::build_context(pkiServer, true, true);
    if (!ctx_server) {
        std::cerr << "Не удалось создать серверный контекст\n";
        return 1;
    }

    PKIManager pkiClient;
    pkiClient.load_ca("pki/ca/ca.crt");
    pkiClient.load_cert("pki/client/client.crt");
    pkiClient.load_key("pki/client/client.key");

    if(!pkiClient.load_crl("pki/ca/ca.crl")) {
        std::cerr << "[WARN] Failed to load CRL for client (revocation check disabled)\n";
    }

    if(!pkiClient.validate_pair()) {
        std::cerr << "Ошибка валидации клиентских ключей\n";
        return 1;
    }

    auto ctx_client = TlsContextBuilder::build_context(pkiClient, false);
    if (!ctx_client) {
        std::cerr << "Не удалось создать клиентский контекст\n";
        return 1;
    }

    // ==========================================
    // 3. Запуск сервера в фоновом потоке
    // ==========================================
    std::thread server_thread(run_server, ctx_server.get());

    // Даем серверу время запуститься (чтобы bind и listen успели выполниться)
    std::this_thread::sleep_for(std::chrono::milliseconds(500));

    // ==========================================
    // 4. Клиент подключается к серверу
    // ==========================================
    int sock = socket(AF_INET, SOCK_STREAM, 0);
    sockaddr_in serv_addr{};
    serv_addr.sin_family = AF_INET;
    serv_addr.sin_port = htons(PORT);
    inet_pton(AF_INET, "127.0.0.1", &serv_addr.sin_addr);

    std::cout << "[Client] Подключаемся к серверу...\n";
    if (connect(sock, (struct sockaddr*)&serv_addr, sizeof(serv_addr)) < 0) {
        std::cerr << "[Client] Ошибка TCP подключения\n";
        server_thread.join();
        return 1;
    }

    // 5. Проверяем DNS-имя сертификата сервера на стороне клиента.
    //    Если строка пустая — проверка отключена.
    CertificateVerifier::set_expected_hostname("localhost");

    // 6. Делаем TLS handshake на клиенте
    TlsSocket tls_client(ctx_client.get(), sock);
    if (!tls_client.handshake(false)) {
        std::cerr << "[Client] mTLS Handshake FAILED!\n";
        server_thread.join();
        return 1;
    }

    std::cout << "[Client] mTLS Handshake УСПЕШЕН! Сертификат сервера проверен.\n";

    // 6. Отправляем данные
    const char* msg = "Hello from Client via mTLS!";
    tls_client.write(msg, strlen(msg));

    // 7. Читаем ответ
    char buffer[1024] = {0};
    ssize_t bytes_read = tls_client.read(buffer, sizeof(buffer) - 1);
    if (bytes_read > 0) {
        std::cout << "[Client] Получен ответ: " << buffer << "\n";
    }

    server_thread.join(); // Ждем завершения сервера
    return 0;
}
