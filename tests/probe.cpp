// Copyright (c) 2026 QuanuX
// SPDX-License-Identifier: AGPL-3.0-only
// Synthetic fault-injection probe. The target owns the only store. The origin
// has a dedicated, pinned tunnel and never chooses its authenticated identity.
#include <hivedb/fence.hpp>

#include <algorithm>
#include <array>
#include <bit>
#include <cerrno>
#include <charconv>
#include <chrono>
#include <csignal>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <iostream>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <thread>
#include <unistd.h>

namespace {
using namespace hivedb;
using namespace std::chrono_literals;
using Clock = std::chrono::steady_clock;
using U = std::uint64_t;
using Words = std::vector<U>;
constexpr U origin_id = 11, standby_id = 22;
constexpr U initial = 2048, batch = 256, samples = 100;
constexpr U stream = 101, epoch = 7, file_id = 301;
static_assert(std::endian::native == std::endian::little);

void check(bool ok, const char *stage) {
  if (!ok)
    throw std::runtime_error(stage);
}

U ns(Clock::duration d) {
  return static_cast<U>(std::chrono::duration_cast<std::chrono::nanoseconds>(d).count());
}

void nonblocking(int fd) {
  const int flags = ::fcntl(fd, F_GETFL);
  check(flags >= 0 && ::fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0, "nonblocking");
}

// Each side knows the exact frame size for each step. No peer length controls
// allocation. The deadline covers partial reads/writes as well as idle time.
bool exchange_bytes(int fd, void *data, std::size_t size, bool send, Clock::time_point end) {
  auto *p = static_cast<unsigned char *>(data);
  while (size) {
    const auto left = std::chrono::ceil<std::chrono::milliseconds>(end - Clock::now()).count();
    if (left <= 0)
      return false;
    pollfd item{fd, static_cast<short>(send ? POLLOUT : POLLIN), 0};
    const auto ready = ::poll(&item, 1, static_cast<int>(left));
    if (ready < 0 && errno == EINTR)
      continue;
    check(ready >= 0 && !(item.revents & POLLNVAL), "poll");
    if (!ready)
      return false;
    const auto n = send ? ::write(fd, p, size) : ::read(fd, p, size);
    if (n < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK))
      continue;
    if (!n || (n < 0 && (errno == EPIPE || errno == ECONNRESET)))
      return false;
    check(n > 0, "channel_io");
    p += n;
    size -= static_cast<std::size_t>(n);
  }
  return true;
}

void put(int fd, std::span<U> words) {
  check(exchange_bytes(fd, words.data(), words.size_bytes(), true, Clock::now() + 10s), "send");
}

void get(int fd, std::span<U> words) {
  check(exchange_bytes(fd, words.data(), words.size_bytes(), false, Clock::now() + 10s), "receive");
}

std::vector<Row> ticks(U prior, U count) {
  std::vector<Row> rows;
  rows.reserve(count);
  for (U i = prior + 1; i <= prior + count; ++i) {
    const auto t = static_cast<std::int64_t>(i);
    rows.push_back({i, t * 100, t * 100 - (t % 5) * 50, t * 13 - 40000});
  }
  return rows;
}

// Fixed little-endian words. The stream, epoch and file are pinned at both ends.
// The request carries the last acknowledged head, term, ID and all four row fields.
Words request(const MirrorHead &parent, U term, U id, U count) {
  Words result{term, id, parent.generation, parent.last_seq, 0, 0, 0, 0};
  std::memcpy(result.data() + 4, parent.root.data(), parent.root.size());
  result.reserve(8 + 4 * count);
  for (const auto &r : ticks(parent.last_seq, count))
    result.insert(result.end(), {r.arrival_seq, std::bit_cast<U>(r.ingress_ns),
                                 std::bit_cast<U>(r.exchange_ns), std::bit_cast<U>(r.value)});
  return result;
}

std::vector<Row> receive(int fd, const MirrorHead &parent, U term, U id, U count) {
  const auto expected = request(parent, term, id, count);
  Words wire(expected.size());
  get(fd, wire);
  check(wire == expected, "wire_request");
  std::vector<Row> rows;
  for (std::size_t i = 8; i < wire.size(); i += 4)
    rows.push_back({wire[i], std::bit_cast<std::int64_t>(wire[i + 1]),
                    std::bit_cast<std::int64_t>(wire[i + 2]),
                    std::bit_cast<std::int64_t>(wire[i + 3])});
  return rows;
}

using Reply = std::array<U, 8>;

void origin(int in, int out) {
  nonblocking(in);
  nonblocking(out);
  MirrorHead parent{file_id, stream, epoch, 0, 0, {}};
  std::array<U, samples> elapsed{};
  Reply reply{};
  for (U id = 1; id <= samples + 1; ++id) {
    const U count = id == 1 ? initial : batch;
    auto frame = request(parent, 1, id, count);
    const auto start = Clock::now();
    put(out, frame);
    get(in, reply);
    if (id > 1)
      elapsed[id - 2] = ns(Clock::now() - start);
    check(reply[0] == id && reply[1] == id && reply[2] == parent.last_seq + 1 &&
              reply[3] == parent.last_seq + count,
          "ack");
    parent.generation = reply[1];
    parent.last_seq = reply[3];
    std::memcpy(parent.root.data(), reply.data() + 4, parent.root.size());
  }
  put(out, elapsed);
  std::array<U, 1> control{};
  get(in, control);
  check(control[0] == 2, "handoff");
  for (U term : {1U, 2U}) {
    auto frame = request(parent, term, samples + 2, batch);
    put(out, frame);
    get(in, control);
    check(control[0] == 0, "expected_rejection");
  }
  get(in, control);
  check(control[0] == 3, "handback");
  auto pending = request(parent, 3, samples + 2, batch);
  put(out, pending);
  // No ACK for this request. Only echo liveness challenges until host loss.
  for (;;) {
    get(in, control);
    put(out, control);
  }
}

bool heartbeat(int fd, U nonce, Clock::time_point end) {
  U echo{};
  if (!exchange_bytes(fd, &nonce, sizeof(nonce), true, end) ||
      !exchange_bytes(fd, &echo, sizeof(echo), false, end))
    return false;
  check(echo == nonce, "heartbeat");
  return true;
}

struct Scratch {
  std::filesystem::path root;
  Scratch() {
    auto pattern = (std::filesystem::temp_directory_path() / "hive-fence-XXXXXX").string();
    check(::mkdtemp(pattern.data()) != nullptr, "scratch");
    root = pattern;
  }
  ~Scratch() {
    std::error_code ec;
    std::filesystem::remove_all(root, ec);
  }
};

void target(int fd, pid_t child) {
  nonblocking(fd);
  Scratch tmp;
  const auto dir = tmp.root / "authority";
  auto state = FencedStore::create(dir, stream, epoch, file_id, 302);
  std::vector<Receipt> receipts;
  receipts.reserve(samples + 3);
  double recovery_us{};
  {
    FencedStore store(dir, state);
    const auto grant = [&](U owner, U term) {
      const auto previous = store.state();
      state = store.grant(previous, owner);
      check(state.owner == owner && state.grants.generation == term &&
                state.data == previous.data && store.state() == state,
            "grant");
    };
    grant(origin_id, 1);
    for (U id = 1; id <= samples + 1; ++id) {
      const auto parent = store.state().data;
      const auto rows = receive(fd, parent, 1, id, id == 1 ? initial : batch);
      const auto r = store.append(origin_id, 1, parent, id, rows);
      receipts.push_back(r);
      Reply reply{r.request_id, r.generation, r.first_seq, r.last_seq};
      std::memcpy(reply.data() + 4, r.root.data(), r.root.size());
      put(fd, reply);
    }
    std::array<U, samples> elapsed{};
    get(fd, elapsed);
    std::ranges::sort(elapsed);
    check(elapsed.front() > 0, "timings");

    grant(standby_id, 2);
    std::array<U, 1> control{2};
    put(fd, control);
    const auto parent = state.data;
    constexpr U pending_id = samples + 2;
    for (U term : {1U, 2U}) {
      const auto rows = receive(fd, parent, term, pending_id, batch);
      try {
        (void)store.append(origin_id, term, parent, pending_id, rows);
        throw std::runtime_error("stale_origin_admitted");
      } catch (const Error &e) {
        check(e.code() == Errc::stale_head && store.state() == state, "rejection");
      }
      control[0] = 0;
      put(fd, control);
    }
    grant(origin_id, 3);
    control[0] = 3;
    put(fd, control);
    const auto pending = receive(fd, parent, 3, pending_id, batch);
    const auto committed = store.append(origin_id, 3, parent, pending_id, pending);
    const auto successor = store.state().data;
    check(heartbeat(fd, 1000, Clock::now() + 2s), "live_origin");
    std::cout << "HIVEQ WARM n=" << samples << " ticks_per_ack=" << batch
              << " p50_us=" << elapsed[49] / 1000.0 << " p99_us=" << elapsed[98] / 1000.0
              << " max_us=" << elapsed.back() / 1000.0 << " stale_denied=2\n"
              << "HIVEQ READY" << std::endl;
    if (child > 0)
      check(::kill(child, SIGKILL) == 0, "kill_origin");
    const auto stop = Clock::now() + 200s;
    for (U nonce = 1001;; ++nonce) {
      const auto now = Clock::now();
      check(now < stop, "origin_not_lost");
      if (!heartbeat(fd, nonce, std::min(stop, now + 2s))) {
        check(Clock::now() < stop, "origin_deadline");
        break;
      }
      std::this_thread::sleep_for(50ms);
    }
    const auto detected = Clock::now();
    grant(standby_id, 4);
    const auto retried = store.append(standby_id, 4, parent, pending_id, pending);
    check(retried == committed && store.state().data == successor, "exact_retry");
    const auto next = ticks(successor.last_seq, batch);
    const auto final = store.append(standby_id, 4, successor, pending_id + 1, next);
    recovery_us = ns(Clock::now() - detected) / 1000.0;
    receipts.push_back(retried);
    receipts.push_back(final);
    state = store.state();
  }
  {
    FencedStore reopened(dir, state);
    check(reopened.state() == state && state.owner == standby_id && state.grants.generation == 4,
          "reopen");
  }
  const auto image = open_snapshot(dir / "data.d02");
  const auto all = ticks(0, initial + (samples + 2) * batch);
  check(!image.degraded() && image.generation() == receipts.size() &&
            image.root() == state.data.root && image.file_id() == file_id &&
            image.stream() == stream && image.epoch() == epoch &&
            std::ranges::equal(image.rows(), all) && std::ranges::equal(image.receipts(), receipts),
        "replay");
  std::cout << "HIVEQ PASS detected_to_write_us=" << recovery_us
            << " heartbeat_ms=50 timeout_ms=2000 acknowledged=" << initial + samples * batch
            << " retried=" << batch << " new=" << batch << " replayed=" << image.rows().size()
            << " receipts=" << image.receipts().size() << " term=4 identical=1" << std::endl;
}

int tunnel(std::string_view port) {
  unsigned number{};
  const auto end = port.data() + port.size();
  const auto parsed = std::from_chars(port.data(), end, number);
  check(parsed.ec == std::errc{} && parsed.ptr == end && number && number <= 65535, "port");
  sockaddr_in addr{};
  addr.sin_family = AF_INET;
  addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  addr.sin_port = htons(static_cast<std::uint16_t>(number));
  const int fd = ::socket(AF_INET, SOCK_STREAM, 0);
  const int on = 1;
  check(fd >= 0 && !::setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &on, sizeof(on)) &&
            !::connect(fd, reinterpret_cast<sockaddr *>(&addr), sizeof(addr)),
        "tunnel");
  return fd;
}

void local() {
  int pair[2];
  check(!::socketpair(AF_UNIX, SOCK_STREAM, 0, pair), "socketpair");
  const auto child = ::fork();
  check(child >= 0, "fork");
  if (!child) {
    ::close(pair[0]);
    try {
      origin(pair[1], pair[1]);
    } catch (...) {
      ::_exit(2);
    }
    ::_exit(3);
  }
  ::close(pair[1]);
  try {
    target(pair[0], child);
  } catch (...) {
    ::kill(child, SIGKILL);
    while (::waitpid(child, nullptr, 0) < 0 && errno == EINTR) {
    }
    throw;
  }
  ::close(pair[0]);
  int status{};
  pid_t got;
  do {
    got = ::waitpid(child, &status, 0);
  } while (got < 0 && errno == EINTR);
  check(got == child && WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL, "origin_status");
}
} // namespace

int main(int argc, char **argv) try {
  std::signal(SIGPIPE, SIG_IGN);
  const std::string_view mode = argc > 1 ? argv[1] : "";
  if (argc == 2 && mode == "origin")
    origin(STDIN_FILENO, STDOUT_FILENO);
  else if (argc == 2 && mode == "local")
    local();
  else if (argc == 3 && mode == "target")
    target(tunnel(argv[2]), -1);
  else
    throw std::runtime_error("arguments");
  return 0;
} catch (const std::exception &e) {
  std::cerr << "HIVEQ FAIL stage=" << e.what() << std::endl;
  return 1;
}
