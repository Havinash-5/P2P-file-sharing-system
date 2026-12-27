#include "common.hpp"

#include <algorithm>
#include <arpa/inet.h>
#include <chrono>
#include <fcntl.h>
#include <iostream>
#include <map>
#include <set>
#include <stdexcept>
#include <sys/file.h>
#include <sys/stat.h>
#include <tuple>
#include <unistd.h>

namespace {
using namespace p2p;
constexpr std::uint64_t sessionLifetime = 24 * 60 * 60;
constexpr std::uint64_t grantLifetime = 4 * 60 * 60;
constexpr std::size_t syncBatch = 32;
constexpr std::size_t maxJournalRecord = 256 * 1024;

Message ok(const std::string& text) { return {"OK", text}; }
Message error(const std::string& text) { return {"ERR", text}; }

bool validName(const std::string& name) {
    return !name.empty() && name.size() <= 255 && name != "." && name != ".." &&
        std::none_of(name.begin(), name.end(), [](unsigned char c) {
            return c < 32 || c == 127 || c == '/';
        });
}

bool validToken(const std::string& token) {
    return token.size() == 64 && token.find_first_not_of("0123456789abcdef") == std::string::npos;
}

bool equalVerifier(const std::string& a, const std::string& b) {
    if (a.size() != b.size()) return false;
    unsigned char difference = 0;
    for (std::size_t i = 0; i < a.size(); ++i) difference |= a[i] ^ b[i];
    return difference == 0;
}

struct Event {
    std::size_t origin;
    std::uint64_t sequence;
    std::uint64_t clock;
    std::uint64_t time;
    std::string id;
    std::string session;
    std::string operation;
    Message arguments;

    std::string serialize() const {
        Message fields{std::to_string(origin), std::to_string(sequence), std::to_string(clock),
            std::to_string(time), id, session, operation};
        fields.insert(fields.end(), arguments.begin(), arguments.end());
        return encode(fields);
    }

    static Event parse(const std::string& record) {
        const auto fields = decode(record);
        if (fields.size() < 7 || !validToken(fields[4]) ||
            (!fields[5].empty() && !isDigest(fields[5]))) {
            throw std::runtime_error("Invalid journal record");
        }
        const auto origin = number(fields[0]);
        if (origin > 1) throw std::runtime_error("Invalid journal origin");
        return {static_cast<std::size_t>(origin), number(fields[1]), number(fields[2]),
            number(fields[3]), fields[4], fields[5], fields[6],
            Message(fields.begin() + 7, fields.end())};
    }
};

struct User {
    std::string salt;
    std::string verifier;
    std::string session;
    std::string endpoint;
    std::uint64_t expires = 0;
};

struct SharedFile {
    FileInfo info;
    std::set<std::string> seeders;
};

struct Group {
    std::string instance;
    std::string owner;
    std::vector<std::string> members; // The earliest remaining member succeeds the owner.
    std::set<std::string> pending;
    std::map<std::string, SharedFile> files;

    bool contains(const std::string& user) const {
        return std::find(members.begin(), members.end(), user) != members.end();
    }
};

struct Grant {
    std::string session, group, instance, filename, hash;
    std::uint64_t expires;
};

class Tracker {
public:
    Tracker(std::array<Endpoint, 2> endpoints, std::size_t index, const std::string& logPath)
        : endpoints_(std::move(endpoints)), index_(index),
          log_(open(logPath.c_str(), O_CREAT | O_RDWR | O_CLOEXEC, 0600)) {
        if (!log_ || flock(log_.get(), LOCK_EX | LOCK_NB)) {
            throw std::runtime_error("Could not open or lock journal: " + logPath);
        }
        loadJournal();
    }

    Message handle(const Message& request, const std::string& source) {
        if (request.empty()) return error("Empty request");
        const auto& operation = request[0];
        if (operation == "PULL" || operation == "PUSH") {
            if (source != endpoints_[peer()].ip) return error("Invalid replication source");
            std::lock_guard<std::mutex> guard(stateMutex_);
            return replication(request);
        }
        if (operation == "MUTATE") return mutate(request);
        std::lock_guard<std::mutex> guard(stateMutex_);
        return read(request);
    }

    void synchronize(std::uint64_t through = 0) {
        std::lock_guard<std::mutex> syncGuard(syncMutex_);
        if (through == 0 && std::chrono::steady_clock::now() < retrySyncAfter_) return;
        try {
            exchangeJournal(through);
        } catch (...) {
            retrySyncAfter_ = std::chrono::steady_clock::now() + std::chrono::milliseconds(400);
            throw;
        }
    }

private:
    void exchangeJournal(std::uint64_t through) {
        for (;;) {
            std::uint64_t have;
            {
                std::lock_guard<std::mutex> guard(stateMutex_);
                have = journals_[peer()].size();
            }
            const auto reply = rpc(endpoints_[peer()], {"PULL", std::to_string(have)}, endpoints_[index_].ip, 1);
            if (reply.size() < 2 || reply[0] != "OK") throw std::runtime_error("Tracker synchronization failed");
            const auto remoteHas = number(reply[1]);
            Message push{"PUSH"};
            std::uint64_t sentThrough = remoteHas;
            {
                std::lock_guard<std::mutex> guard(stateMutex_);
                ingest(Message(reply.begin() + 2, reply.end()));
                const auto& local = journals_[index_];
                if (remoteHas > local.size()) throw std::runtime_error("Peer is ahead of the local journal");
                const auto limit = std::min<std::uint64_t>(local.size(), remoteHas + syncBatch);
                for (auto i = remoteHas; i < limit; ++i) push.push_back(local[i].serialize());
                sentThrough = limit;
            }
            if (push.size() > 1) {
                const auto accepted = rpc(endpoints_[peer()], push, endpoints_[index_].ip, 1);
                if (accepted[0] != "OK") throw std::runtime_error("Tracker journal update failed");
            }
            if (through != 0) {
                if (sentThrough >= through) return;
            } else if (reply.size() < syncBatch + 2 && push.size() < syncBatch + 1) {
                return;
            }
        }
    }

    std::size_t peer() const { return 1 - index_; }

    void loadJournal() {
        struct stat state{};
        if (fstat(log_.get(), &state) || state.st_size < 0) throw std::runtime_error("Could not inspect journal");
        const auto length = static_cast<std::uint64_t>(state.st_size);
        while (length - logEnd_ >= sizeof(std::uint32_t)) {
            std::uint32_t header{};
            if (!readAt(log_.get(), reinterpret_cast<char*>(&header), sizeof(header), logEnd_)) break;
            const auto size = ntohl(header);
            if (size == 0 || size > maxJournalRecord) throw std::runtime_error("Invalid journal record length");
            if (size > length - logEnd_ - sizeof(header)) break;
            std::string record(size, '\0');
            if (!readAt(log_.get(), record.data(), record.size(), logEnd_ + sizeof(header))) break;
            auto event = Event::parse(record);
            auto& journal = journals_[event.origin];
            if (event.sequence != journal.size() + 1 || (!journal.empty() && event.clock <= journal.back().clock)) {
                throw std::runtime_error("Invalid journal order");
            }
            clock_ = std::max(clock_, event.clock);
            journal.push_back(std::move(event));
            logEnd_ += sizeof(header) + size;
        }
        if (logEnd_ != length && ftruncate(log_.get(), static_cast<off_t>(logEnd_))) {
            throw std::runtime_error("Could not remove partial journal record");
        }
        rebuild();
    }

    void persist(const std::vector<Event>& events) {
        auto position = logEnd_;
        try {
            for (const auto& event : events) {
                const auto bytes = event.serialize();
                if (bytes.size() > maxJournalRecord) throw std::runtime_error("Journal record too large");
                const auto header = htonl(bytes.size());
                writeAt(log_.get(), reinterpret_cast<const char*>(&header), sizeof(header), position);
                position += sizeof(header);
                writeAt(log_.get(), bytes.data(), bytes.size(), position);
                position += bytes.size();
            }
            if (fdatasync(log_.get())) throw std::runtime_error("Could not synchronize journal");
        } catch (...) {
            if (ftruncate(log_.get(), static_cast<off_t>(logEnd_))) {
                throw std::runtime_error("Could not roll back failed journal append");
            }
            throw;
        }
        logEnd_ = position;
    }

    void ingest(const Message& records) {
        if (records.size() > syncBatch) throw std::runtime_error("Too many replication records");
        auto& journal = journals_[peer()];
        std::vector<Event> additions;
        for (const auto& record : records) {
            if (record.size() > maxJournalRecord) throw std::runtime_error("Journal record too large");
            auto event = Event::parse(record);
            if (event.origin != peer() || event.sequence == 0) throw std::runtime_error("Unexpected journal origin");
            if (event.sequence <= journal.size()) {
                if (event.serialize() != journal[event.sequence - 1].serialize()) {
                    throw std::runtime_error("Replicas disagree on a journal record");
                }
                continue;
            }
            const auto previousClock = additions.empty() ?
                (journal.empty() ? 0 : journal.back().clock) : additions.back().clock;
            if (event.sequence != journal.size() + additions.size() + 1 || event.clock <= previousClock) {
                throw std::runtime_error("Replication gap");
            }
            additions.push_back(std::move(event));
        }
        if (additions.empty()) return;
        if (journal.size() + additions.size() > journal.capacity()) {
            journal.reserve(std::max(journal.capacity() * 2, journal.size() + additions.size()));
        }
        persist(additions);
        const bool ordered = additions.front().clock > clock_;
        clock_ = std::max(clock_, additions.back().clock);
        for (auto& event : additions) {
            journal.push_back(std::move(event));
            if (ordered) applyOnce(journal.back());
        }
        if (!ordered) rebuild();
    }

    void rebuild() {
        users_.clear();
        sessions_.clear();
        groups_.clear();
        grants_.clear();
        results_.clear();
        std::array<std::size_t, 2> positions{};
        while (positions[0] < journals_[0].size() || positions[1] < journals_[1].size()) {
            const bool takeFirst = positions[1] == journals_[1].size() ||
                (positions[0] < journals_[0].size() &&
                 journals_[0][positions[0]].clock <= journals_[1][positions[1]].clock);
            const std::size_t origin = takeFirst ? 0 : 1;
            applyOnce(journals_[origin][positions[origin]++]);
        }
    }

    void applyOnce(const Event& event) {
        if (results_.count(event.id)) return;
        try {
            results_.emplace(event.id, apply(event));
        } catch (const std::runtime_error& problem) {
            results_.emplace(event.id, error(problem.what()));
        }
    }

    Message replication(const Message& request) {
        if (request[0] == "PUSH") {
            ingest(Message(request.begin() + 1, request.end()));
            return ok("Journal received");
        }
        if (request.size() != 2) return error("Invalid pull request");
        const auto have = number(request[1]);
        const auto& local = journals_[index_];
        if (have > local.size()) return error("Local tracker journal is missing records");
        Message reply{"OK", std::to_string(journals_[peer()].size())};
        const auto limit = std::min<std::uint64_t>(local.size(), have + syncBatch);
        for (auto i = have; i < limit; ++i) reply.push_back(local[i].serialize());
        return reply;
    }

    Message mutate(const Message& request) {
        if (request.size() < 4 || !validToken(request[1])) return error("Invalid mutation request");
        const auto& id = request[1];
        const auto& token = request[2];
        const auto& operation = request[3];
        Message arguments(request.begin() + 4, request.end());
        std::uint64_t sequence = 0;
        Message response;
        if (operation == "CREATE_USER" || operation == "LOGIN") {
            if (arguments.size() != (operation == "LOGIN" ? 4U : 2U) || !validName(arguments[0]) ||
                arguments[1].empty() || arguments[1].size() > 256) return error("Invalid account arguments");
            {
                std::lock_guard<std::mutex> guard(stateMutex_);
                if (results_.count(id)) {
                    sequence = journals_[index_].size();
                    response = results_.at(id);
                }
            }
            if (response.empty()) {
                const auto prepared = prepareAccount(operation, arguments);
                if (prepared[0] == "ERR") return prepared;
                arguments.assign(prepared.begin() + 1, prepared.end());
            }
        }
        if (response.empty()) {
            if (operation != "CREATE_USER" && operation != "LOGIN" && !validToken(token)) {
                return error("Login required");
            }
            std::lock_guard<std::mutex> guard(stateMutex_);
            auto& local = journals_[index_];
            if (!results_.count(id)) {
                if (operation != "CREATE_USER" && operation != "LOGIN") {
                    if (userFor(sha1(token), unixTime()).empty()) return error("Session expired or signed out");
                    if (operation != "CREATE_GROUP" && operation != "LOGOUT") {
                        if (arguments.empty()) return error("Group required");
                        auto group = groups_.find(arguments[0]);
                        if (group == groups_.end()) return error("Group does not exist");
                        arguments.insert(arguments.begin() + 1, group->second.instance);
                    }
                }
                Event event{index_, local.size() + 1, clock_ + 1, unixTime(), id,
                    token.empty() ? "" : sha1(token), operation, std::move(arguments)};
                if (local.size() == local.capacity()) {
                    local.reserve(std::max<std::size_t>(16, local.size() * 2));
                }
                persist({event});
                clock_ = event.clock;
                local.push_back(std::move(event));
                applyOnce(local.back());
            }
            sequence = local.size();
            response = results_.at(id);
        }
        try {
            synchronize(sequence);
            std::lock_guard<std::mutex> guard(stateMutex_);
            response = results_.at(id);
        } catch (const std::exception&) {
            // A live tracker still accepts writes during an outage or partition.
            // Its journal supplies the missing operations when the peer returns.
        }
        return response;
    }

    Message prepareAccount(const std::string& operation, const Message& args) {
        if (operation == "CREATE_USER") {
            const auto salt = randomToken();
            return {"OK", args[0], salt, passwordVerifier(args[1], salt)};
        }
        if (!validToken(args[2])) return error("Invalid session token");
        const auto endpoint = parseEndpoint(args[3]).str();
        std::string salt, verifier;
        {
            std::lock_guard<std::mutex> guard(stateMutex_);
            const auto user = users_.find(args[0]);
            if (user == users_.end()) return error("Invalid user ID or password");
            salt = user->second.salt;
            verifier = user->second.verifier;
        }
        if (!equalVerifier(passwordVerifier(args[1], salt), verifier)) return error("Invalid user ID or password");
        return {"OK", args[0], salt, sha1(args[2]), endpoint};
    }

    std::string userFor(const std::string& session, std::uint64_t now) const {
        const auto entry = sessions_.find(session);
        if (entry == sessions_.end() || users_.at(entry->second).expires <= now) return {};
        return entry->second;
    }

    static bool removeSeeder(Group& group, const std::string& filename, const std::string& user) {
        const auto file = group.files.find(filename);
        if (file == group.files.end() || !file->second.seeders.erase(user)) return false;
        if (file->second.seeders.empty()) group.files.erase(file);
        return true;
    }

    static void removeShares(Group& group, const std::string& user) {
        for (auto file = group.files.begin(); file != group.files.end();) {
            file->second.seeders.erase(user);
            if (file->second.seeders.empty()) file = group.files.erase(file);
            else ++file;
        }
    }

    void endSession(const std::string& name) {
        auto& user = users_.at(name);
        sessions_.erase(user.session);
        for (auto grant = grants_.begin(); grant != grants_.end();) {
            if (grant->second.session == user.session) grant = grants_.erase(grant);
            else ++grant;
        }
        user.session.clear();
        user.endpoint.clear();
        user.expires = 0;
        for (auto& [id, group] : groups_) {
            if (group.contains(name)) removeShares(group, name);
        }
    }

    std::set<std::string> endpointsFor(const SharedFile& file, std::uint64_t now,
                                       const std::string& exclude = {}) const {
        std::set<std::string> endpoints;
        for (const auto& name : file.seeders) {
            const auto& user = users_.at(name);
            if (name != exclude && user.expires > now && !user.endpoint.empty()) endpoints.insert(user.endpoint);
        }
        return endpoints;
    }

    Message apply(const Event& event) {
        const auto& op = event.operation;
        const auto& args = event.arguments;
        if (op == "CREATE_USER") {
            if (args.size() != 3 || !validName(args[0]) || !validToken(args[1]) || !isDigest(args[2])) {
                return error("Invalid registration");
            }
            if (!users_.emplace(args[0], User{args[1], args[2], {}, {}, 0}).second) {
                return error("User ID already exists");
            }
            return ok("User created");
        }
        if (op == "LOGIN") {
            if (args.size() != 4 || !isDigest(args[2])) return error("Invalid login");
            auto user = users_.find(args[0]);
            if (user == users_.end() || user->second.salt != args[1]) return error("Account changed");
            if (sessions_.count(args[2])) return error("Session token already in use");
            endSession(args[0]);
            user->second.session = args[2];
            user->second.endpoint = parseEndpoint(args[3]).str();
            user->second.expires = event.time + sessionLifetime;
            sessions_.emplace(args[2], args[0]);
            return ok("Logged in");
        }
        const auto actor = userFor(event.session, event.time);
        if (actor.empty()) return error("Session expired or signed out");
        if (op == "LOGOUT") {
            if (!args.empty()) return error("Invalid logout");
            endSession(actor);
            return ok("Logged out");
        }
        if (op == "CREATE_GROUP") {
            if (args.size() != 1 || !validName(args[0])) return error("Invalid group ID");
            if (!groups_.emplace(args[0], Group{event.id, actor, {actor}, {}, {}}).second) {
                return error("Group already exists");
            }
            return ok("Group created");
        }
        if (args.size() < 2) return error("Group required");
        auto groupEntry = groups_.find(args[0]);
        if (groupEntry == groups_.end() || groupEntry->second.instance != args[1]) {
            return error("Group was removed or replaced");
        }
        auto& group = groupEntry->second;
        if (op == "JOIN_GROUP" && args.size() == 2) {
            if (group.contains(actor)) return error("Already a group member");
            group.pending.insert(actor);
            return ok("Join request pending");
        }
        if (!group.contains(actor)) return error("Group membership required");
        if (op == "ACCEPT_REQUEST" && args.size() == 3) {
            if (group.owner != actor) return error("Only the group owner may accept requests");
            if (!group.pending.erase(args[2])) return error("No pending request for that user");
            group.members.push_back(args[2]);
            return ok("Join request accepted");
        }
        if (op == "LEAVE_GROUP" && args.size() == 2) {
            removeShares(group, actor);
            group.members.erase(std::find(group.members.begin(), group.members.end(), actor));
            if (group.members.empty()) {
                groups_.erase(groupEntry);
                return ok("Left group. Group deleted");
            }
            if (group.owner == actor) {
                group.owner = group.members.front();
                return ok("Left group. New owner: " + group.owner);
            }
            return ok("Left group");
        }
        if (args.size() < 3 || !validName(args[2])) return error("Invalid filename");
        const auto& filename = args[2];
        if (op == "UPLOAD") {
            if (args.size() < 5) return error("Missing file information");
            auto info = parseFileInfo(args, 3);
            auto file = group.files.find(filename);
            if (file == group.files.end()) {
                group.files.emplace(filename, SharedFile{std::move(info), {actor}});
            } else {
                if (file->second.info.hash != info.hash || file->second.info.size != info.size ||
                    file->second.info.pieces != info.pieces) return error("Filename is already used for different content");
                file->second.seeders.insert(actor);
            }
            return ok("File is shared");
        }
        if ((op == "STOP_SHARE" && args.size() == 3) || (op == "WITHDRAW" && args.size() == 4)) {
            if (op == "WITHDRAW") {
                const auto file = group.files.find(filename);
                if (file == group.files.end() || file->second.info.hash != args[3]) {
                    return error("Shared content has already changed");
                }
            }
            if (!removeSeeder(group, filename, actor)) return error("You are not sharing that file");
            return ok("Stopped sharing");
        }
        if (op == "GRANT" && args.size() == 5 && isDigest(args[3])) {
            const auto file = group.files.find(filename);
            if (file == group.files.end() || file->second.info.hash != args[4] ||
                endpointsFor(file->second, event.time, actor).empty()) {
                return error("No seeder available for that file");
            }
            if (!grants_.emplace(args[3], Grant{event.session, args[0], args[1], filename,
                file->second.info.hash, event.time + grantLifetime}).second) return error("Download grant already in use");
            return ok("Download authorized");
        }
        return error("Invalid tracker operation");
    }

    Message read(const Message& request) const {
        if (request.size() < 2 || !validToken(request[1])) return error("Login required");
        const auto now = unixTime();
        const auto actor = userFor(sha1(request[1]), now);
        if (actor.empty()) return error("Session expired or signed out");
        if (request[0] == "LIST_GROUPS" && request.size() == 2) {
            Message result{"OK"};
            for (const auto& [id, group] : groups_) result.push_back(id);
            return result;
        }
        if (request.size() < 3) return error("Group required");
        const auto groupEntry = groups_.find(request[2]);
        if (groupEntry == groups_.end()) return error("Group does not exist");
        const auto& group = groupEntry->second;
        if (!group.contains(actor)) return error("Group membership required");
        if (request[0] == "LIST_REQUESTS" && request.size() == 3) {
            if (group.owner != actor) return error("Only the group owner may list requests");
            Message result{"OK"};
            result.insert(result.end(), group.pending.begin(), group.pending.end());
            return result;
        }
        if (request[0] == "LIST_FILES" && request.size() == 3) {
            Message result{"OK"};
            for (const auto& [name, file] : group.files) {
                if (!endpointsFor(file, now).empty()) result.push_back(name);
            }
            return result;
        }
        if (request.size() < 4) return error("Filename required");
        const auto file = group.files.find(request[3]);
        if (file == group.files.end()) return error("File is unavailable");
        if (request[0] == "DETAILS" && request.size() == 4) {
            Message result{"OK"};
            appendFileInfo(result, file->second.info);
            return result;
        }
        if (request[0] == "SOURCES" && request.size() == 5 && request[4] == file->second.info.hash) {
            const auto endpoints = endpointsFor(file->second, now, actor);
            Message result{"OK"};
            result.insert(result.end(), endpoints.begin(), endpoints.end());
            return result;
        }
        if (request[0] == "CHECK" && request.size() == 6 && request[4] == file->second.info.hash &&
            validToken(request[5]) && file->second.seeders.count(actor)) {
            const auto grant = grants_.find(sha1(request[5]));
            if (grant != grants_.end() && grant->second.expires > now &&
                grant->second.group == request[2] && grant->second.instance == group.instance &&
                grant->second.filename == request[3] && grant->second.hash == request[4] &&
                group.contains(userFor(grant->second.session, now))) return ok("Piece authorized");
            return error("Download authorization expired or revoked");
        }
        return error("Invalid tracker operation");
    }

    std::array<Endpoint, 2> endpoints_;
    std::size_t index_;
    Fd log_;
    std::uint64_t logEnd_ = 0, clock_ = 0;
    std::array<std::vector<Event>, 2> journals_;
    std::map<std::string, User> users_;
    std::map<std::string, std::string> sessions_;
    std::map<std::string, Group> groups_;
    std::map<std::string, Grant> grants_;
    std::map<std::string, Message> results_;
    std::mutex stateMutex_, syncMutex_;
    std::chrono::steady_clock::time_point retrySyncAfter_{};
};
} // namespace

int main(int argc, char** argv) {
    try {
        if (argc != 3) throw std::runtime_error("Usage: ./tracker tracker_info.txt <1|2>");
        const auto id = p2p::number(argv[2]);
        if (id != 1 && id != 2) throw std::runtime_error("Tracker number must be 1 or 2");
        const auto endpoints = p2p::readTrackers(argv[1]);
        Tracker tracker(endpoints, id - 1, std::string(argv[1]) + ".tracker" + argv[2] + ".log");
        try { tracker.synchronize(); }
        catch (const std::exception&) { /* Accept local clients while the other tracker is unavailable. */ }
        p2p::Server server(endpoints[id - 1], 16,
            [&](const p2p::Message& request, const std::string& source) { return tracker.handle(request, source); });
        std::mutex mutex;
        std::condition_variable wake;
        bool stopping = false;
        std::thread replication([&] {
            std::unique_lock<std::mutex> lock(mutex);
            while (!stopping) {
                lock.unlock();
                try { tracker.synchronize(); }
                catch (const std::exception&) { /* Retry after a transient connection failure. */ }
                lock.lock();
                wake.wait_for(lock, std::chrono::milliseconds(500), [&] { return stopping; });
            }
        });
        std::cout << "Tracker " << id << " listening on " << endpoints[id - 1].str() << std::endl;
        std::string line;
        while (std::getline(std::cin, line) && line != "quit") {
            std::cout << "Enter quit to stop the tracker" << std::endl;
        }
        {
            std::lock_guard<std::mutex> guard(mutex);
            stopping = true;
        }
        wake.notify_one();
        replication.join();
        server.stop();
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
