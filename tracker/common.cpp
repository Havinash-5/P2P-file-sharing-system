#include "common.hpp"

#include <algorithm>
#include <arpa/inet.h>
#include <cerrno>
#include <charconv>
#include <chrono>
#include <cstring>
#include <fcntl.h>
#include <fstream>
#include <netinet/in.h>
#include <poll.h>
#include <sstream>
#include <stdexcept>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>
#include <utility>

namespace p2p {
namespace {

constexpr int connectTimeoutMs = 750;
void socketTimeouts(int fd, int timeoutSeconds) {
    timeval timeout{timeoutSeconds, 0};
    if (setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) ||
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout))) {
        throw std::runtime_error("Could not set socket timeouts");
    }
}

sockaddr_in socketAddress(const Endpoint& endpoint) {
    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_port = htons(endpoint.port);
    if (inet_pton(AF_INET, endpoint.ip.c_str(), &address.sin_addr) != 1) {
        throw std::runtime_error("Expected an IPv4 address");
    }
    return address;
}

bool receiveAll(int fd, char* data, std::size_t size) {
    std::size_t received = 0;
    while (received < size) {
        const auto n = recv(fd, data + received, size - received, 0);
        if (n < 0 && errno == EINTR) continue;
        if (n == 0 && received == 0) return false;
        if (n <= 0) throw std::runtime_error("Connection closed or timed out during receive");
        received += static_cast<std::size_t>(n);
    }
    return true;
}

void sendAll(int fd, const char* data, std::size_t size) {
    while (size) {
        const auto n = send(fd, data, size, MSG_NOSIGNAL);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) throw std::runtime_error("Connection closed or timed out during send");
        data += n;
        size -= static_cast<std::size_t>(n);
    }
}

void appendWord(std::string& output, std::uint32_t value) {
    const auto word = htonl(value);
    output.append(reinterpret_cast<const char*>(&word), sizeof(word));
}

std::uint32_t takeWord(const std::string& input, std::size_t& offset) {
    if (input.size() - offset < 4) throw std::runtime_error("Truncated protocol field");
    std::uint32_t word;
    std::memcpy(&word, input.data() + offset, sizeof(word));
    offset += sizeof(word);
    return ntohl(word);
}

class Sha1 {
public:
    using Digest = std::array<unsigned char, 20>;

    void update(const char* bytes, std::size_t size) {
        total_ += size;
        while (size) {
            const auto count = std::min(size, block_.size() - used_);
            std::memcpy(block_.data() + used_, bytes, count);
            used_ += count;
            bytes += count;
            size -= count;
            if (used_ == block_.size()) {
                transform();
                used_ = 0;
            }
        }
    }

    Digest finish() {
        const std::uint64_t bits = total_ * 8;
        const char marker = static_cast<char>(0x80);
        update(&marker, 1);
        const std::array<char, 64> zeros{};
        const auto padding = (56 + 64 - used_) % 64;
        update(zeros.data(), padding);
        std::array<char, 8> length{};
        for (std::size_t i = 0; i < length.size(); ++i) {
            length[i] = static_cast<char>(bits >> ((7 - i) * 8));
        }
        update(length.data(), length.size());
        Digest digest{};
        for (std::size_t i = 0; i < digest.size(); ++i) {
            digest[i] = static_cast<unsigned char>(state_[i / 4] >> ((3 - i % 4) * 8));
        }
        return digest;
    }

private:
    static std::uint32_t rotate(std::uint32_t value, unsigned count) {
        return (value << count) | (value >> (32 - count));
    }

    void transform() {
        std::array<std::uint32_t, 80> words{};
        for (std::size_t i = 0; i < 16; ++i) {
            for (std::size_t j = 0; j < 4; ++j) {
                words[i] = (words[i] << 8) | block_[i * 4 + j];
            }
        }
        for (std::size_t i = 16; i < words.size(); ++i) {
            words[i] = rotate(words[i - 3] ^ words[i - 8] ^ words[i - 14] ^ words[i - 16], 1);
        }

        auto [a, b, c, d, e] = state_;
        for (std::size_t i = 0; i < words.size(); ++i) {
            std::uint32_t function;
            std::uint32_t constant;
            if (i < 20) {
                function = (b & c) | (~b & d);
                constant = 0x5a827999;
            } else if (i < 40) {
                function = b ^ c ^ d;
                constant = 0x6ed9eba1;
            } else if (i < 60) {
                function = (b & c) | (b & d) | (c & d);
                constant = 0x8f1bbcdc;
            } else {
                function = b ^ c ^ d;
                constant = 0xca62c1d6;
            }
            const auto next = rotate(a, 5) + function + e + constant + words[i];
            e = d;
            d = c;
            c = rotate(b, 30);
            b = a;
            a = next;
        }
        state_[0] += a;
        state_[1] += b;
        state_[2] += c;
        state_[3] += d;
        state_[4] += e;
    }

    std::array<std::uint32_t, 5> state_{0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0};
    std::array<unsigned char, 64> block_{};
    std::uint64_t total_ = 0;
    std::size_t used_ = 0;
};

std::string hex(const unsigned char* data, std::size_t size) {
    const char digits[] = "0123456789abcdef";
    std::string result;
    result.reserve(size * 2);
    for (std::size_t i = 0; i < size; ++i) {
        result.push_back(digits[data[i] >> 4]);
        result.push_back(digits[data[i] & 15]);
    }
    return result;
}

} // namespace

Fd::~Fd() {
    if (fd_ >= 0) close(fd_);
}

Fd::Fd(Fd&& other) noexcept : fd_(std::exchange(other.fd_, -1)) {}

Fd& Fd::operator=(Fd&& other) noexcept {
    if (this != &other) {
        if (fd_ >= 0) close(fd_);
        fd_ = std::exchange(other.fd_, -1);
    }
    return *this;
}

std::uint64_t number(const std::string& text) {
    std::uint64_t value = 0;
    const auto end = text.data() + text.size();
    const auto result = std::from_chars(text.data(), end, value);
    if (result.ec != std::errc{} || result.ptr != end) throw std::runtime_error("Invalid number");
    return value;
}

std::uint64_t unixTime() {
    return std::chrono::duration_cast<std::chrono::seconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
}

std::string Endpoint::str() const { return ip + ":" + std::to_string(port); }

Endpoint parseEndpoint(const std::string& text) {
    const auto colon = text.find(':');
    if (colon == std::string::npos) throw std::runtime_error("Expected IPv4:PORT");
    const auto port = number(text.substr(colon + 1));
    if (port == 0 || port > 65535) throw std::runtime_error("Invalid port");
    Endpoint endpoint{text.substr(0, colon), static_cast<std::uint16_t>(port)};
    socketAddress(endpoint);
    return endpoint;
}

std::array<Endpoint, 2> readTrackers(const std::string& path) {
    std::ifstream input(path);
    if (!input) throw std::runtime_error("Could not read tracker configuration: " + path);
    std::vector<Endpoint> trackers;
    std::string line;
    while (std::getline(input, line)) {
        const auto comment = line.find('#');
        if (comment != std::string::npos) line.erase(comment);
        std::istringstream fields(line);
        std::string address, port, extra;
        if (!(fields >> address)) continue;
        if (fields >> port) address += ":" + port;
        if (fields >> extra) throw std::runtime_error("Unexpected tracker configuration field");
        trackers.push_back(parseEndpoint(address));
    }
    if (trackers.size() != 2 || trackers[0].str() == trackers[1].str()) {
        throw std::runtime_error("Configure exactly two distinct trackers");
    }
    return {trackers[0], trackers[1]};
}

Fd connectTo(const Endpoint& endpoint, const std::string& sourceIp, int timeoutSeconds) {
    const auto address = socketAddress(endpoint);
    Fd fd(socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0));
    if (!fd) throw std::runtime_error("Could not open socket");
    if (!sourceIp.empty()) {
        const auto source = socketAddress({sourceIp, 0});
        if (bind(fd.get(), reinterpret_cast<const sockaddr*>(&source), sizeof(source))) {
            throw std::runtime_error("Could not bind outgoing socket");
        }
    }
    if (connect(fd.get(), reinterpret_cast<const sockaddr*>(&address), sizeof(address)) < 0) {
        if (errno != EINPROGRESS) throw std::runtime_error("Could not connect to " + endpoint.str());
        pollfd event{fd.get(), POLLOUT, 0};
        int result;
        do {
            result = poll(&event, 1, connectTimeoutMs);
        } while (result < 0 && errno == EINTR);
        int error = 0;
        socklen_t length = sizeof(error);
        if (result <= 0 || getsockopt(fd.get(), SOL_SOCKET, SO_ERROR, &error, &length) || error) {
            throw std::runtime_error("Could not connect to " + endpoint.str());
        }
    }
    if (fcntl(fd.get(), F_SETFL, 0) < 0) throw std::runtime_error("Could not configure socket");
    socketTimeouts(fd.get(), timeoutSeconds);
    return fd;
}

std::string encode(const Message& message) {
    std::string payload;
    appendWord(payload, message.size());
    for (const auto& field : message) {
        if (field.size() > maxFrame - 4 || payload.size() > maxFrame - 4 - field.size()) {
            throw std::runtime_error("Protocol frame too large");
        }
        appendWord(payload, field.size());
        payload.append(field);
    }
    return payload;
}

Message decode(const std::string& payload) {
    std::size_t offset = 0;
    const auto count = takeWord(payload, offset);
    if (count > (payload.size() - offset) / 4) throw std::runtime_error("Invalid field count");
    Message message;
    message.reserve(count);
    for (std::uint32_t i = 0; i < count; ++i) {
        const auto length = takeWord(payload, offset);
        if (length > payload.size() - offset) throw std::runtime_error("Truncated protocol field");
        message.emplace_back(payload.data() + offset, length);
        offset += length;
    }
    if (offset != payload.size()) throw std::runtime_error("Unexpected trailing protocol data");
    return message;
}

bool receiveMessage(int fd, Message& message) {
    std::uint32_t header;
    if (!receiveAll(fd, reinterpret_cast<char*>(&header), sizeof(header))) return false;
    const auto length = ntohl(header);
    if (length < 4 || length > maxFrame) throw std::runtime_error("Invalid frame length");
    std::string payload(length, '\0');
    if (!receiveAll(fd, payload.data(), payload.size())) throw std::runtime_error("Missing frame");
    message = decode(payload);
    return true;
}

void sendMessage(int fd, const Message& message) {
    const auto payload = encode(message);
    const auto header = htonl(payload.size());
    sendAll(fd, reinterpret_cast<const char*>(&header), sizeof(header));
    sendAll(fd, payload.data(), payload.size());
}

Message rpc(const Endpoint& endpoint, const Message& request, const std::string& sourceIp, int timeoutSeconds) {
    const auto fd = connectTo(endpoint, sourceIp, timeoutSeconds);
    sendMessage(fd.get(), request);
    Message reply;
    if (!receiveMessage(fd.get(), reply) || reply.empty()) throw std::runtime_error("No response");
    return reply;
}

bool readAt(int fd, char* data, std::size_t size, std::uint64_t offset) {
    while (size) {
        const auto n = pread(fd, data, size, static_cast<off_t>(offset));
        if (n < 0 && errno == EINTR) continue;
        if (n < 0) throw std::runtime_error("File read failed");
        if (n == 0) return false;
        data += n;
        size -= static_cast<std::size_t>(n);
        offset += static_cast<std::size_t>(n);
    }
    return true;
}

void writeAt(int fd, const char* data, std::size_t size, std::uint64_t offset) {
    while (size) {
        const auto n = pwrite(fd, data, size, static_cast<off_t>(offset));
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) throw std::runtime_error("File write failed");
        data += n;
        size -= static_cast<std::size_t>(n);
        offset += static_cast<std::size_t>(n);
    }
}

std::vector<std::string> splitCommand(const std::string& line) {
    std::vector<std::string> result;
    std::string token;
    char quote = 0;
    bool started = false;
    for (const char c : line) {
        if (quote) {
            if (quote == c) quote = 0;
            else token += c;
        } else if (c == '"' || c == '\'') {
            quote = c;
            started = true;
        } else if (c == ' ' || c == '\t' || c == '\r') {
            if (started) result.push_back(std::exchange(token, {}));
            started = false;
        } else {
            token += c;
            started = true;
        }
    }
    if (quote) throw std::runtime_error("Unclosed quote");
    if (started) result.push_back(std::move(token));
    return result;
}

std::string randomToken() {
    std::array<unsigned char, 32> bytes{};
    Fd fd(open("/dev/urandom", O_RDONLY | O_CLOEXEC));
    if (!fd) throw std::runtime_error("Could not open random source");
    std::size_t used = 0;
    while (used < bytes.size()) {
        const auto n = read(fd.get(), bytes.data() + used, bytes.size() - used);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) throw std::runtime_error("Could not read random source");
        used += static_cast<std::size_t>(n);
    }
    return hex(bytes.data(), bytes.size());
}

std::string sha1(const std::string& bytes) {
    Sha1 hash;
    hash.update(bytes.data(), bytes.size());
    const auto digest = hash.finish();
    return hex(digest.data(), digest.size());
}

std::string passwordVerifier(const std::string& password, const std::string& salt) {
    // PBKDF2-HMAC-SHA1 with one 20-byte output block.
    constexpr int iterations = 600000;
    std::string key = password;
    if (key.size() > 64) {
        Sha1 hash;
        hash.update(key.data(), key.size());
        const auto digest = hash.finish();
        key.assign(reinterpret_cast<const char*>(digest.data()), digest.size());
    }
    key.resize(64, '\0');
    std::array<char, 64> innerPad{}, outerPad{};
    for (std::size_t i = 0; i < key.size(); ++i) {
        innerPad[i] = key[i] ^ 0x36;
        outerPad[i] = key[i] ^ 0x5c;
    }
    Sha1 inner, outer;
    inner.update(innerPad.data(), innerPad.size());
    outer.update(outerPad.data(), outerPad.size());
    const auto hmac = [&](const char* bytes, std::size_t size) {
        auto first = inner;
        first.update(bytes, size);
        const auto digest = first.finish();
        auto second = outer;
        second.update(reinterpret_cast<const char*>(digest.data()), digest.size());
        return second.finish();
    };
    const auto block = salt + std::string("\0\0\0\1", 4);
    auto current = hmac(block.data(), block.size());
    auto result = current;
    for (int i = 1; i < iterations; ++i) {
        current = hmac(reinterpret_cast<const char*>(current.data()), current.size());
        for (std::size_t j = 0; j < result.size(); ++j) result[j] ^= current[j];
    }
    return hex(result.data(), result.size());
}

bool isDigest(const std::string& text) {
    return text.size() == 40 && text.find_first_not_of("0123456789abcdef") == std::string::npos;
}

std::size_t pieceCount(std::uint64_t size) { return (size + pieceSize - 1) / pieceSize; }

std::size_t pieceLength(std::uint64_t size, std::size_t index) {
    if (index >= pieceCount(size)) throw std::runtime_error("Invalid piece index");
    return std::min<std::uint64_t>(pieceSize, size - index * pieceSize);
}

FileInfo hashFile(int fd, bool includePieces) {
    struct stat before{}, after{};
    if (fstat(fd, &before) || !S_ISREG(before.st_mode) || before.st_size < 0 ||
        static_cast<std::uint64_t>(before.st_size) > maxFileSize) {
        throw std::runtime_error("Expected a regular file of at most 1 GiB");
    }
    FileInfo info;
    info.size = static_cast<std::uint64_t>(before.st_size);
    Sha1 whole;
    std::string buffer;
    for (std::size_t i = 0; i < pieceCount(info.size); ++i) {
        buffer.resize(pieceLength(info.size, i));
        if (!readAt(fd, buffer.data(), buffer.size(), i * pieceSize)) {
            throw std::runtime_error("File changed while hashing");
        }
        whole.update(buffer.data(), buffer.size());
        if (includePieces) info.pieces.push_back(sha1(buffer));
    }
    if (fstat(fd, &after) || after.st_size != before.st_size ||
        after.st_mtim.tv_sec != before.st_mtim.tv_sec || after.st_mtim.tv_nsec != before.st_mtim.tv_nsec ||
        after.st_ctim.tv_sec != before.st_ctim.tv_sec || after.st_ctim.tv_nsec != before.st_ctim.tv_nsec) {
        throw std::runtime_error("File changed while hashing");
    }
    const auto digest = whole.finish();
    info.hash = hex(digest.data(), digest.size());
    return info;
}

FileInfo parseFileInfo(const Message& message, std::size_t start) {
    if (start > message.size() || message.size() - start < 2) throw std::runtime_error("Missing file information");
    FileInfo file;
    file.size = number(message[start]);
    file.hash = message[start + 1];
    if (file.size > maxFileSize || !isDigest(file.hash) ||
        message.size() - start - 2 != pieceCount(file.size)) {
        throw std::runtime_error("Invalid file information");
    }
    file.pieces.assign(message.begin() + start + 2, message.end());
    if (!std::all_of(file.pieces.begin(), file.pieces.end(), isDigest)) {
        throw std::runtime_error("Invalid piece hash");
    }
    return file;
}

void appendFileInfo(Message& message, const FileInfo& file) {
    message.push_back(std::to_string(file.size));
    message.push_back(file.hash);
    message.insert(message.end(), file.pieces.begin(), file.pieces.end());
}

Pool::Pool(std::size_t workers, std::size_t queueLimit) : queueLimit_(queueLimit) {
    try {
        for (std::size_t i = 0; i < workers; ++i) {
            threads_.emplace_back([this] {
                for (;;) {
                    std::function<void()> job;
                    {
                        std::unique_lock<std::mutex> lock(mutex_);
                        ready_.wait(lock, [this] { return stopping_ || !jobs_.empty(); });
                        if (jobs_.empty()) return;
                        job = std::move(jobs_.front());
                        jobs_.pop();
                    }
                    try { job(); }
                    catch (...) { /* A failed job must leave the worker available. */ }
                }
            });
        }
    } catch (...) {
        stop();
        throw;
    }
}

Pool::~Pool() { stop(); }

bool Pool::submit(std::function<void()> job) {
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (stopping_ || jobs_.size() >= queueLimit_) return false;
        jobs_.push(std::move(job));
    }
    ready_.notify_one();
    return true;
}

void Pool::stop() {
    {
        std::lock_guard<std::mutex> lock(mutex_);
        stopping_ = true;
    }
    ready_.notify_all();
    for (auto& thread : threads_) thread.join();
    threads_.clear();
}

Server::Server(const Endpoint& endpoint, std::size_t workers, Handler handler)
    : listener_(socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0)), pool_(workers, workers * 4) {
    if (!listener_) throw std::runtime_error("Could not create listener");
    const int reuse = 1;
    const auto address = socketAddress(endpoint);
    if (setsockopt(listener_.get(), SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse)) ||
        bind(listener_.get(), reinterpret_cast<const sockaddr*>(&address), sizeof(address)) ||
        listen(listener_.get(), 64)) {
        throw std::runtime_error("Could not listen on " + endpoint.str() + ": " + std::strerror(errno));
    }
    acceptor_ = std::thread([this, handler = std::move(handler)] {
        for (;;) {
            sockaddr_in remote{};
            socklen_t length = sizeof(remote);
            const int connection = accept4(listener_.get(), reinterpret_cast<sockaddr*>(&remote), &length, SOCK_CLOEXEC);
            if (connection < 0) {
                if (errno == EINTR || errno == ECONNABORTED) continue;
                return;
            }
            char ip[INET_ADDRSTRLEN]{};
            inet_ntop(AF_INET, &remote.sin_addr, ip, sizeof(ip));
            try {
                if (pool_.submit([connection, handler, source = std::string(ip)] {
                    Fd fd(connection);
                    try {
                        socketTimeouts(fd.get(), 5);
                        Message request;
                        if (receiveMessage(fd.get(), request)) sendMessage(fd.get(), handler(request, source));
                    } catch (const std::exception& error) {
                        try { sendMessage(fd.get(), {"ERR", error.what()}); }
                        catch (...) { /* The caller may already have disconnected. */ }
                    }
                })) continue;
            } catch (...) { /* Release the accepted socket if the queue could not take it. */ }
            close(connection);
        }
    });
}

Server::~Server() { stop(); }

void Server::stop() {
    if (acceptor_.joinable()) {
        shutdown(listener_.get(), SHUT_RDWR);
        acceptor_.join();
    }
    pool_.stop();
}

} // namespace p2p
