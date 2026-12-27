#include "common.hpp"

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <fcntl.h>
#include <iostream>
#include <map>
#include <memory>
#include <set>
#include <utility>
#include <stdexcept>
#include <sys/stat.h>
#include <tuple>
#include <unistd.h>

namespace {
using namespace p2p;

std::mutex consoleMutex;

void print(const std::string& line) {
    std::lock_guard<std::mutex> lock(consoleMutex);
    std::cout << line << std::endl;
}

class TrackerConnection {
public:
    explicit TrackerConnection(std::array<Endpoint, 2> endpoints) : endpoints_(std::move(endpoints)) {}

    Message request(const Message& fields) {
        const auto preferred = preferred_.load();
        for (std::size_t attempt = 0; attempt < 4; ++attempt) {
            const auto index = (preferred + attempt) % 2;
            Message reply;
            try {
                reply = rpc(endpoints_[index], fields);
            } catch (const std::runtime_error&) {
                continue;
            }
            if (preferred_.exchange(index) != index) {
                print("Connected to tracker " + std::to_string(index + 1) + " at " + endpoints_[index].str());
            }
            return reply;
        }
        throw std::runtime_error("Both trackers are unreachable");
    }

    Message mutate(const std::string& session, const std::string& operation, const Message& arguments = {}) {
        Message fields{"MUTATE", randomToken(), session, operation};
        fields.insert(fields.end(), arguments.begin(), arguments.end());
        return request(fields);
    }

private:
    std::array<Endpoint, 2> endpoints_;
    std::atomic<std::size_t> preferred_{0};
};

Message checked(Message reply) {
    if (reply.empty() || reply[0] != "OK") {
        throw std::runtime_error(reply.size() > 1 ? reply[1] : "Invalid server response");
    }
    return reply;
}

std::string responseText(const Message& reply) {
    return reply.size() > 1 ? reply[1] : "OK";
}

std::string filenameOf(const std::string& path) {
    const auto slash = path.find_last_of('/');
    const auto name = slash == std::string::npos ? path : path.substr(slash + 1);
    if (name.empty() || name == "." || name == "..") throw std::runtime_error("Expected a filename");
    return name;
}

std::string destinationFor(const std::string& path, const std::string& filename) {
    if (filename.empty() || filename == "." || filename == ".." || filename.find('/') != std::string::npos) {
        throw std::runtime_error("Invalid filename");
    }
    if (path.empty()) throw std::runtime_error("Destination path required");
    struct stat info{};
    if (stat(path.c_str(), &info) == 0 && S_ISDIR(info.st_mode)) {
        return path + (path.back() == '/' ? "" : "/") + filename;
    }
    if (path.back() == '/') throw std::runtime_error("Destination directory does not exist");
    return path;
}

class TemporaryFile {
public:
    TemporaryFile(const std::string& destination, std::uint64_t size) {
        const auto slash = destination.find_last_of('/');
        const auto directory = slash == std::string::npos ? "./" : destination.substr(0, slash + 1);
        std::string pattern = directory + ".p2p-download-XXXXXX";
        fd_ = Fd(mkstemp(pattern.data()));
        if (!fd_) throw std::runtime_error("Could not create temporary file in destination directory");
        path_ = std::move(pattern);
        if (fcntl(fd_.get(), F_SETFD, FD_CLOEXEC) || ftruncate(fd_.get(), static_cast<off_t>(size))) {
            unlink(path_.c_str());
            throw std::runtime_error("Could not prepare temporary file");
        }
    }

    ~TemporaryFile() { unlink(path_.c_str()); }
    int fd() const { return fd_.get(); }

    void synchronize() const {
        if (fsync(fd_.get())) throw std::runtime_error("Could not synchronize downloaded file");
    }

    void publish(const std::string& destination) const {
        if (link(path_.c_str(), destination.c_str())) {
            if (errno == EEXIST) throw std::runtime_error("Destination file already exists");
            throw std::runtime_error("Could not publish downloaded file");
        }
    }

private:
    Fd fd_;
    std::string path_;
};

struct SharedFile {
    std::string path;
    FileInfo info;
};

using ShareKey = std::tuple<std::string, std::string, std::string>;

struct Download {
    std::string group, filename, destination, session, grant;
    FileInfo info;
    std::atomic<bool> canceled{false};
    std::atomic<std::size_t> completedPieces{0};
    enum class State { pending, running, complete, failed };
    State state = State::pending;
    std::string error;
};

class PeerCooldowns {
public:
    bool ready(const std::string& endpoint) {
        std::lock_guard<std::mutex> guard(mutex_);
        const auto entry = retryAfter_.find(endpoint);
        return entry == retryAfter_.end() || entry->second <= std::chrono::steady_clock::now();
    }

    void unreachable(const std::string& endpoint) {
        std::lock_guard<std::mutex> guard(mutex_);
        retryAfter_[endpoint] = std::chrono::steady_clock::now() + std::chrono::milliseconds(250);
    }

private:
    std::mutex mutex_;
    std::map<std::string, std::chrono::steady_clock::time_point> retryAfter_;
};

class Client {
public:
    Client(Endpoint endpoint, std::array<Endpoint, 2> trackers)
        : endpoint_(std::move(endpoint)), trackers_(std::move(trackers)), downloads_(3, 16),
          server_(endpoint_, 12, [this](const Message& request, const std::string&) { return serve(request); }) {}

    ~Client() {
        std::string token;
        {
            std::lock_guard<std::mutex> guard(mutex_);
            token = std::move(session_);
            shares_.clear();
            for (auto& download : history_) download->canceled.store(true);
        }
        if (!token.empty()) {
            try { trackers_.mutate(token, "LOGOUT"); }
            catch (const std::exception&) { /* Best-effort cleanup when exiting. */ }
        }
        downloads_.stop();
        server_.stop();
    }

    bool command(Message fields) {
        if (fields.empty()) return true;
        static const std::map<std::string, std::string> twoWord{
            {"create user", "create_user"}, {"create group", "create_group"}, {"join group", "join_group"},
            {"leave group", "leave_group"}, {"list groups", "list_groups"}, {"list requests", "list_requests"},
            {"accept request", "accept_request"}, {"upload file", "upload_file"}, {"list files", "list_files"},
            {"download file", "download_file"}, {"show downloads", "show_downloads"}, {"stop share", "stop_share"}
        };
        if (fields.size() >= 2) {
            const auto command = twoWord.find(fields[0] + " " + fields[1]);
            if (command != twoWord.end()) {
                fields[0] = command->second;
                fields.erase(fields.begin() + 1);
            }
        }
        const auto& name = fields[0];
        if (name == "quit" && fields.size() == 1) return false;
        if (name == "create_user" && fields.size() == 3) {
            print(responseText(checked(trackers_.mutate({}, "CREATE_USER", {fields[1], fields[2]}))));
        } else if (name == "login" && fields.size() == 3) {
            login(fields[1], fields[2]);
        } else if (name == "logout" && fields.size() == 1) {
            logout();
        } else if (name == "create_group" && fields.size() == 2) {
            mutate("CREATE_GROUP", {fields[1]});
        } else if (name == "join_group" && fields.size() == 2) {
            mutate("JOIN_GROUP", {fields[1]});
        } else if (name == "leave_group" && fields.size() == 2) {
            leave(fields[1]);
        } else if (name == "accept_request" && fields.size() == 3) {
            mutate("ACCEPT_REQUEST", {fields[1], fields[2]});
        } else if (name == "list_groups" && fields.size() == 1) {
            list({"LIST_GROUPS", session()});
        } else if (name == "list_requests" && fields.size() == 2) {
            list({"LIST_REQUESTS", session(), fields[1]});
        } else if (name == "list_files" && fields.size() == 2) {
            list({"LIST_FILES", session(), fields[1]});
        } else if (name == "upload_file" && fields.size() == 3) {
            upload(fields[1], fields[2]);
        } else if (name == "stop_share" && fields.size() == 3) {
            stopShare(fields[1], fields[2]);
        } else if (name == "download_file" && fields.size() == 4) {
            download(fields[1], fields[2], fields[3]);
        } else if (name == "show_downloads" && fields.size() == 1) {
            showDownloads();
        } else {
            throw std::runtime_error("Unknown command or wrong number of arguments");
        }
        return true;
    }

private:
    std::string session() {
        std::lock_guard<std::mutex> guard(mutex_);
        if (session_.empty()) throw std::runtime_error("Login required");
        return session_;
    }

    void login(const std::string& user, const std::string& password) {
        {
            std::lock_guard<std::mutex> guard(mutex_);
            if (!session_.empty()) throw std::runtime_error("Log out before signing in again");
        }
        const auto token = randomToken();
        const auto reply = checked(trackers_.mutate({}, "LOGIN", {user, password, token, endpoint_.str()}));
        {
            std::lock_guard<std::mutex> guard(mutex_);
            session_ = token;
        }
        print(responseText(reply));
    }

    void logout() {
        std::lock_guard<std::mutex> sharing(sharingMutex_);
        const auto token = session();
        const auto reply = trackers_.mutate(token, "LOGOUT");
        // An expired or superseded token has no remaining server-side session.
        if (responseText(reply) != "Session expired or signed out") checked(reply);
        {
            std::lock_guard<std::mutex> guard(mutex_);
            session_.clear();
            shares_.clear();
            for (auto& item : history_) item->canceled.store(true);
        }
        print(reply[0] == "OK" ? responseText(reply) : "Signed out locally. The tracker session had already ended");
    }

    void leave(const std::string& group) {
        std::lock_guard<std::mutex> sharing(sharingMutex_);
        const auto reply = checked(trackers_.mutate(session(), "LEAVE_GROUP", {group}));
        {
            std::lock_guard<std::mutex> guard(mutex_);
            for (auto entry = shares_.begin(); entry != shares_.end();) {
                if (std::get<0>(entry->first) == group) entry = shares_.erase(entry);
                else ++entry;
            }
            for (auto& item : history_) {
                if (item->group == group) item->canceled.store(true);
            }
        }
        print(responseText(reply));
    }

    void mutate(const std::string& operation, const Message& args) {
        print(responseText(checked(trackers_.mutate(session(), operation, args))));
    }

    void list(const Message& request) {
        const auto reply = checked(trackers_.request(request));
        std::lock_guard<std::mutex> lock(consoleMutex);
        if (reply.size() == 1) std::cout << "(none)\n";
        for (std::size_t i = 1; i < reply.size(); ++i) std::cout << reply[i] << '\n';
        std::cout << std::flush;
    }

    void upload(const std::string& group, const std::string& path) {
        const auto token = session();
        const auto filename = filenameOf(path);
        const Fd fd(open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NONBLOCK));
        if (!fd) throw std::runtime_error("Could not open upload file");
        auto file = std::make_shared<SharedFile>(SharedFile{path, hashFile(fd.get())});
        print(responseText(registerShare(group, filename, token, file)));
    }

    Message registerShare(const std::string& group, const std::string& filename, const std::string& token,
                          const std::shared_ptr<SharedFile>& file, const std::atomic<bool>* canceled = nullptr) {
        std::lock_guard<std::mutex> sharing(sharingMutex_);
        const ShareKey key{group, filename, file->info.hash};
        std::shared_ptr<SharedFile> previous;
        {
            std::lock_guard<std::mutex> guard(mutex_);
            if (session_ != token || (canceled && canceled->load())) throw std::runtime_error("Sharing canceled");
            auto& current = shares_[key];
            previous = std::exchange(current, file);
        }
        try {
            Message args{group, filename};
            appendFileInfo(args, file->info);
            return checked(trackers_.mutate(token, "UPLOAD", args));
        } catch (...) {
            std::lock_guard<std::mutex> guard(mutex_);
            if (previous) shares_[key] = std::move(previous);
            else shares_.erase(key);
            throw;
        }
    }

    void stopShare(const std::string& group, const std::string& filename) {
        std::lock_guard<std::mutex> sharing(sharingMutex_);
        const auto reply = checked(trackers_.mutate(session(), "STOP_SHARE", {group, filename}));
        {
            std::lock_guard<std::mutex> guard(mutex_);
            for (auto entry = shares_.begin(); entry != shares_.end();) {
                if (std::get<0>(entry->first) == group && std::get<1>(entry->first) == filename) {
                    entry = shares_.erase(entry);
                } else {
                    ++entry;
                }
            }
        }
        print(responseText(reply));
    }

    void withdraw(const ShareKey& key, const std::shared_ptr<SharedFile>& share, const std::string& token) {
        std::lock_guard<std::mutex> sharing(sharingMutex_);
        {
            std::lock_guard<std::mutex> guard(mutex_);
            const auto current = shares_.find(key);
            if (current == shares_.end() || current->second != share || session_ != token) return;
            shares_.erase(current);
        }
        const auto& [group, filename, hash] = key;
        try { trackers_.mutate(token, "WITHDRAW", {group, filename, hash}); }
        catch (const std::exception&) { /* The local copy has already been withdrawn. */ }
    }

    Message serve(const Message& request) {
        if (request.size() != 6 || request[0] != "PIECE") return {"ERR", "Invalid piece request"};
        const auto& group = request[1];
        const auto& filename = request[2];
        const auto& hash = request[3];
        const ShareKey key{group, filename, hash};
        std::shared_ptr<SharedFile> share;
        std::string token;
        {
            std::lock_guard<std::mutex> guard(mutex_);
            const auto found = shares_.find(key);
            if (found == shares_.end() || session_.empty()) return {"ERR", "Piece is not shared here"};
            share = found->second;
            token = session_;
        }
        const auto index = number(request[4]);
        if (index >= share->info.pieces.size()) return {"ERR", "Invalid piece index"};
        checked(trackers_.request({"CHECK", token, group, filename, hash, request[5]}));
        std::string bytes(pieceLength(share->info.size, index), '\0');
        try {
            const Fd file(open(share->path.c_str(), O_RDONLY | O_CLOEXEC | O_NONBLOCK));
            struct stat details{};
            if (!file || fstat(file.get(), &details) || !S_ISREG(details.st_mode) ||
                static_cast<std::uint64_t>(details.st_size) != share->info.size ||
                !readAt(file.get(), bytes.data(), bytes.size(), index * pieceSize) ||
                sha1(bytes) != share->info.pieces[index]) throw std::runtime_error("Local file changed or is unavailable");
        } catch (const std::exception&) {
            withdraw(key, share, token);
            throw;
        }
        return {"OK", std::move(bytes)};
    }

    void download(const std::string& group, const std::string& filename, const std::string& path) {
        const auto token = session();
        const auto target = destinationFor(path, filename);
        struct stat existing{};
        if (lstat(target.c_str(), &existing) == 0 || errno != ENOENT) {
            throw std::runtime_error("Destination exists or could not be checked");
        }
        auto item = std::make_shared<Download>();
        item->group = group;
        item->filename = filename;
        item->destination = target;
        item->session = token;
        item->info = parseFileInfo(checked(trackers_.request({"DETAILS", token, group, filename})), 1);
        item->grant = randomToken();
        {
            std::lock_guard<std::mutex> guard(mutex_);
            for (const auto& other : history_) {
                if (other->destination == target &&
                    (other->state == Download::State::pending || other->state == Download::State::running)) {
                    throw std::runtime_error("A download is already using that destination");
                }
            }
            history_.push_back(item);
        }
        if (!downloads_.submit([this, item] { runDownload(item); })) {
            std::lock_guard<std::mutex> guard(mutex_);
            history_.pop_back();
            throw std::runtime_error("Download queue is full");
        }
        print("Download queued: " + filename);
    }

    std::vector<std::string> sources(const Download& item) {
        const auto reply = checked(trackers_.request({"SOURCES", item.session, item.group, item.filename, item.info.hash}));
        std::vector<std::string> peers;
        for (std::size_t i = 1; i < reply.size(); ++i) {
            if (reply[i] != endpoint_.str()) peers.push_back(reply[i]);
        }
        return peers;
    }

    std::string fetchPiece(const Download& item, std::size_t index, const std::vector<std::string>& initial,
                           const std::atomic<bool>& failed, PeerCooldowns& cooldowns) {
        auto peers = initial;
        std::set<std::string> badPeers;
        for (int round = 0; round < 3 && !item.canceled.load() && !failed.load(); ++round) {
            if (round != 0 || peers.empty()) {
                std::this_thread::sleep_for(std::chrono::milliseconds(150));
                try { peers = sources(item); }
                catch (const std::runtime_error&) { continue; }
            }
            for (std::size_t slot = 0; slot < peers.size() && !item.canceled.load() && !failed.load(); ++slot) {
                const auto& peer = peers[(slot + index) % peers.size()];
                if (badPeers.count(peer) || !cooldowns.ready(peer)) continue;
                Message reply;
                try {
                    reply = rpc(parseEndpoint(peer),
                        {"PIECE", item.group, item.filename, item.info.hash, std::to_string(index), item.grant});
                } catch (const std::runtime_error&) {
                    cooldowns.unreachable(peer);
                    continue;
                }
                if (reply[0] != "OK") continue;
                if (reply.size() != 2 || reply[1].size() != pieceLength(item.info.size, index) ||
                    sha1(reply[1]) != item.info.pieces[index]) {
                    badPeers.insert(peer);
                    continue;
                }
                return std::move(reply[1]);
            }
        }
        throw std::runtime_error("Could not fetch a verified copy of piece " + std::to_string(index));
    }

    void writePieces(const Download& item, int fd, const std::vector<std::string>& peers,
                     std::atomic<std::size_t>& completedPieces) {
        std::atomic<std::size_t> next{0};
        std::atomic<bool> failed{false};
        std::mutex failureMutex;
        std::exception_ptr failure;
        std::vector<std::thread> workers;
        PeerCooldowns cooldowns;
        const auto copyPieces = [&] {
            try {
                while (!item.canceled.load() && !failed.load()) {
                    const auto index = next.fetch_add(1);
                    if (index >= item.info.pieces.size()) return;
                    const auto bytes = fetchPiece(item, index, peers, failed, cooldowns);
                    writeAt(fd, bytes.data(), bytes.size(), index * pieceSize);
                    completedPieces.fetch_add(1);
                }
            } catch (...) {
                std::lock_guard<std::mutex> guard(failureMutex);
                if (!failure) failure = std::current_exception();
                failed.store(true);
            }
        };
        auto join = [&] { for (auto& worker : workers) worker.join(); };
        try {
            const auto count = std::min<std::size_t>(4, item.info.pieces.size());
            for (std::size_t i = 0; i < count; ++i) workers.emplace_back(copyPieces);
        } catch (...) {
            failed.store(true);
            join();
            throw;
        }
        join();
        if (failure) std::rethrow_exception(failure);
    }

    void runDownload(const std::shared_ptr<Download>& item) {
        try {
            {
                std::lock_guard<std::mutex> guard(mutex_);
                if (item->canceled.load()) throw std::runtime_error("Download canceled");
                item->state = Download::State::running;
            }
            TemporaryFile output(item->destination, item->info.size);
            checked(trackers_.mutate(item->session, "GRANT",
                {item->group, item->filename, sha1(item->grant), item->info.hash}));
            const auto peers = sources(*item);
            writePieces(*item, output.fd(), peers, item->completedPieces);
            if (item->canceled.load()) throw std::runtime_error("Download canceled");
            if (hashFile(output.fd(), false).hash != item->info.hash) {
                throw std::runtime_error("Whole-file SHA-1 verification failed");
            }
            output.synchronize();
            {
                std::lock_guard<std::mutex> sharing(sharingMutex_);
                std::lock_guard<std::mutex> guard(mutex_);
                if (item->canceled.load() || session_ != item->session) throw std::runtime_error("Download canceled");
                output.publish(item->destination);
                item->state = Download::State::complete;
            }
        } catch (const std::exception& problem) {
            std::string failure;
            {
                std::lock_guard<std::mutex> guard(mutex_);
                item->state = Download::State::failed;
                item->error = item->canceled.load() ? "Download canceled" : problem.what();
                failure = item->error;
            }
            print("Download failed: " + item->filename + " (" + failure + ")");
            return;
        }
        print("Downloaded: " + item->filename);
        try {
            auto share = std::make_shared<SharedFile>(SharedFile{item->destination, item->info});
            registerShare(item->group, item->filename, item->session, share, &item->canceled);
        } catch (const std::exception& problem) {
            if (!item->canceled.load()) print("Automatic sharing failed: " + std::string(problem.what()));
        }
    }

    void showDownloads() {
        std::lock_guard<std::mutex> guard(mutex_);
        std::lock_guard<std::mutex> output(consoleMutex);
        if (history_.empty()) std::cout << "(none)\n";
        for (const auto& item : history_) {
            const auto name = "[" + item->group + "] " + item->filename;
            if (item->state == Download::State::complete) std::cout << "[C] " << name << '\n';
            else if (item->state == Download::State::failed) std::cout << "[F] " << name << " (" << item->error << ")\n";
            else std::cout << "[D] " << name << " (" << item->completedPieces.load() << '/'
                           << item->info.pieces.size() << " pieces)\n";
        }
        std::cout << std::flush;
    }

    Endpoint endpoint_;
    TrackerConnection trackers_;
    std::mutex sharingMutex_, mutex_;
    std::string session_;
    std::map<ShareKey, std::shared_ptr<SharedFile>> shares_;
    std::vector<std::shared_ptr<Download>> history_;
    Pool downloads_;
    Server server_;
};

} // namespace

int main(int argc, char** argv) {
    try {
        if (argc != 3) throw std::runtime_error("Usage: ./client <IPv4>:<PORT> tracker_info.txt");
        Client client(p2p::parseEndpoint(argv[1]), p2p::readTrackers(argv[2]));
        print("Client listening on " + std::string(argv[1]));
        std::string input;
        while (std::getline(std::cin, input)) {
            try {
                if (!client.command(p2p::splitCommand(input))) break;
            } catch (const std::exception& error) {
                print("Error: " + std::string(error.what()));
            }
        }
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
