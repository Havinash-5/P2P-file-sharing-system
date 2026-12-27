#pragma once

#include <array>
#include <condition_variable>
#include <cstdint>
#include <functional>
#include <mutex>
#include <queue>
#include <string>
#include <thread>
#include <vector>

namespace p2p {

using Message = std::vector<std::string>;
constexpr std::size_t pieceSize = 512 * 1024;
constexpr std::uint64_t maxFileSize = 1024ULL * 1024 * 1024;
constexpr std::size_t maxFrame = 16 * 1024 * 1024;

class Fd {
public:
    explicit Fd(int fd = -1) : fd_(fd) {}
    ~Fd();
    Fd(Fd&& other) noexcept;
    Fd& operator=(Fd&& other) noexcept;
    Fd(const Fd&) = delete;
    Fd& operator=(const Fd&) = delete;
    int get() const { return fd_; }
    explicit operator bool() const { return fd_ >= 0; }
private:
    int fd_;
};

struct Endpoint {
    std::string ip;
    std::uint16_t port = 0;
    std::string str() const;
};

Endpoint parseEndpoint(const std::string& text);
std::array<Endpoint, 2> readTrackers(const std::string& path);
std::uint64_t number(const std::string& text);
std::uint64_t unixTime();
Fd connectTo(const Endpoint& endpoint, const std::string& sourceIp = {}, int timeoutSeconds = 5);
Message rpc(const Endpoint& endpoint, const Message& request,
            const std::string& sourceIp = {}, int timeoutSeconds = 5);
bool receiveMessage(int fd, Message& message);
void sendMessage(int fd, const Message& message);
std::string encode(const Message& message);
Message decode(const std::string& payload);
bool readAt(int fd, char* data, std::size_t size, std::uint64_t offset);
void writeAt(int fd, const char* data, std::size_t size, std::uint64_t offset);
std::vector<std::string> splitCommand(const std::string& line);
std::string randomToken();
std::string sha1(const std::string& bytes);
std::string passwordVerifier(const std::string& password, const std::string& salt);
bool isDigest(const std::string& text);

struct FileInfo {
    std::uint64_t size = 0;
    std::string hash;
    std::vector<std::string> pieces;
};
std::size_t pieceCount(std::uint64_t size);
std::size_t pieceLength(std::uint64_t size, std::size_t index);
FileInfo hashFile(int fd, bool includePieces = true);
FileInfo parseFileInfo(const Message& message, std::size_t start);
void appendFileInfo(Message& message, const FileInfo& file);

class Pool {
public:
    Pool(std::size_t workers, std::size_t queueLimit);
    ~Pool();
    bool submit(std::function<void()> job);
    void stop();
private:
    std::mutex mutex_;
    std::condition_variable ready_;
    std::queue<std::function<void()>> jobs_;
    std::vector<std::thread> threads_;
    std::size_t queueLimit_;
    bool stopping_ = false;
};

class Server {
public:
    using Handler = std::function<Message(const Message&, const std::string&)>;
    Server(const Endpoint& endpoint, std::size_t workers, Handler handler);
    ~Server();
    void stop();
private:
    Fd listener_;
    Pool pool_;
    std::thread acceptor_;
};

} // namespace p2p
