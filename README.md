# Peer-to-Peer Distributed File Sharing

AOS Assignment 3. The two trackers replicate accounts, sessions, groups, file metadata, and seeder registrations. Clients send file pieces directly over TCP.

## Build and run

Build on Linux with GNU Make and a C++17 compiler. The build uses POSIX/Linux system calls, the C++ standard library, and threads.

```sh
make -j2
```

The example `tracker_info.txt` contains two distinct IPv4 endpoints. Each line accepts `IP:PORT` or `IP PORT`. Use reachable IPv4 addresses when running on multiple hosts.

Run the following in separate terminals from the project directory.

```sh
./tracker/tracker tracker_info.txt 1
./tracker/tracker tracker_info.txt 2
./client/client 127.0.0.1:9101 tracker_info.txt
./client/client 127.0.0.1:9102 tracker_info.txt
./client/client 127.0.0.1:9103 tracker_info.txt
```

A tracker exits on `quit` or end of input and reloads its journal when restarted. A client exits on `quit` or end of input and attempts to log out. Each tracker creates its own sidecar file, `tracker_info.txt.tracker1.log` or `tracker_info.txt.tracker2.log`. Use a separate configuration file in a temporary directory for an independent test run.

## Commands

| Command | Behavior |
|---|---|
| `create user <user_id> <password>` | Register an account. |
| `login <user_id> <password>` | Start a 24-hour session and advertise the client's listening address. |
| `create group <group_id>` | Create a group and become its owner. |
| `join group <group_id>` | Submit a pending membership request. |
| `list groups` | List the groups visible to a signed-in user. |
| `list requests <group_id>` | List pending requests as the owner. |
| `accept request <group_id> <user_id>` | Approve a pending request as the owner. |
| `leave group <group_id>` | Leave and withdraw your shares in that group. Ownership transfers to the earliest remaining member. The last member's departure deletes the group. |
| `upload file <group_id> <file_path>` | Register an existing local file for sharing. |
| `list files <group_id>` | List files with a registered seeder whose session is current. |
| `download file <group_id> <file_name> <destination_path>` | Queue a download. Pass an existing directory to keep the original name, or a new file path to choose a name. |
| `show downloads` | Show queued or running downloads as `[D]`, completed downloads as `[C] [group_id] filename`, and failed downloads as `[F]`. |
| `stop share <group_id> <file_name>` | Remove your own seeder registration for that group and file. |
| `logout` | End the session, withdraw its shares, and cancel its active downloads. Group membership and ownership persist. |

Underscore spellings such as `create_user` and `upload_file` are also accepted. Quote arguments that contain spaces. An account has one active session at a time. A new login for that account replaces its old session, and the new client can explicitly upload its shares again.

## Architecture and data

- The tracker indexes users, session verifiers, and groups by ID. Each group keeps its member join order, a set of pending requests, and a map from filename to size, SHA-1 hashes, and seeders. Group creations have distinct identities so delayed operations can be checked against the correct group.
- Each tracker stores an append-only journal. An operation has an origin, sequence number, Lamport timestamp, and client-generated operation ID. Trackers exchange missing records over TCP, deduplicate operation IDs, and replay records in Lamport timestamp and tracker-number order. Trackers replay from disk on startup.
- A client tries the other tracker when a TCP request fails. The same session token and mutation ID travel with the retry. With both trackers reachable, the receiving tracker journals and attempts to replicate a mutation before replying. A tracker can accept a local write during an outage. Changes confirmed by both trackers remain available after either tracker fails.
- Files are read in 512 KiB pieces and can be up to 1 GiB. Three download jobs can run at once, with up to four piece workers per job. Workers rotate the starting seeder by piece number and refresh the seeder list on retries. Each received piece is verified before writing at its offset. The client verifies the whole file, publishes it without overwriting an existing path, and attempts to become a seeder.
- A tracker issues a download grant scoped to the requester, group, and file. The requester presents that grant to the seeder, and the seeder validates it with a tracker before serving a piece. A piece already authorized can finish during a brief tracker outage. New piece authorizations can use either available tracker.

## Wire protocol

All links use TCP. A frame starts with a four-byte unsigned big-endian payload length. The payload starts with a four-byte field count and then stores each field as a four-byte length followed by that many bytes. A field can hold text or binary data. The servers bound frame sizes and loop until complete headers and fields have been read. Replies start with `OK` or `ERR`.

| Link | Message examples |
|---|---|
| Client → tracker | `MUTATE, operation_id, token, operation, ...`. Reads include `LIST_GROUPS, token` and `SOURCES, token, group, filename, hash`. |
| Client → client | `PIECE, group, filename, hash, zero_based_index, grant` → `OK, binary_piece` or `ERR, description`. |
| Tracker → tracker | `PULL, known_remote_sequence` → `OK, known_sender_sequence, ...records`. `PUSH, ...records` appends new records and returns `OK` after journaling them. |

The protocol is intended for an assignment network with trusted tracker hosts. TCP traffic is plaintext, and the replication listener checks the other configured tracker IP. A client that crashes can leave a registered seeder that appears in discovery until its session expires or is replaced. Downloaders handle unreachable seeders with connection timeouts and retries.

During a network partition, trackers can accept different operations. Once connectivity returns, deterministic replay resolves conflicts. An operation acknowledged by only one tracker can be superseded by a conflicting record. A session available on only one tracker during a partition can fail over once its record reaches the other tracker. A healthy tracker also needs its journal to survive process restarts.

## Validation

1. Start two trackers and log in three clients. Create a group, request to join from the other clients, and verify that only the owner can accept requests.
2. Upload the same binary from two clients. Download it on the third. Compare the source and destination with `cmp` or `sha1sum`. Try an empty file, a file under 512 KiB, a file of exactly 512 KiB, one with a partial final piece, and a large file. Queue multiple downloads.
3. During a download, stop Tracker 1. Run `list groups` and start another download without logging in again. Restart Tracker 1, allow the journals to synchronize, then stop Tracker 2 and verify that the existing sessions and shares remain usable.
4. While a file has two seeders, disconnect one seeder or change its local file. The download should either find another valid copy of each piece or fail without publishing a partial file.
5. Have the owner leave. Check that the earliest remaining member can see and accept new join requests. Have the last member leave and verify that the group disappears.
