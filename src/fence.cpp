// Copyright (c) 2026 QuanuX
// SPDX-License-Identifier: AGPL-3.0-only
#include <algorithm>
#include <bit>
#include <fcntl.h>
#include <fstream>
#include <hivedb/fence.hpp>
#include <sys/stat.h>
#include <unistd.h>

namespace hivedb {
namespace {
using U = std::uint64_t;
using I = std::int64_t;
using Path = std::filesystem::path;

void check(bool ok, Errc code, const char *message) {
  if (!ok)
    throw Error(code, message);
}

Snapshot image(const Path &path) {
  std::ifstream input(path, std::ios::binary | std::ios::ate);
  const auto size = input.tellg();
  check(size > 0 && size <= std::streamoff(Limits{}.max_bytes), Errc::corrupt,
        "invalid image size");
  std::vector<std::uint8_t> bytes(static_cast<std::size_t>(size));
  input.seekg(0);
  check(bool(input.read(reinterpret_cast<char *>(bytes.data()), size)) &&
            input.peek() == std::char_traits<char>::eof(),
        Errc::io, "incomplete authority read");
  auto result = decode_exact(bytes);
  check(!result.degraded(), Errc::outcome_unknown, "degraded authority or data");
  return result;
}

MirrorHead at(const Snapshot &s, U generation) {
  check(generation <= s.receipts().size(), Errc::stale_head, "missing pinned history");
  MirrorHead h{s.file_id(), s.stream(), s.epoch(), generation, 0, {}};
  if (generation) {
    const auto &r = s.receipts()[generation - 1];
    h.last_seq = r.last_seq;
    h.root = r.root;
  }
  return h;
}

MirrorHead advance(MirrorHead h, const Receipt &r) {
  h.root = r.root;
  h.last_seq = r.last_seq;
  h.generation = r.generation;
  return h;
}

// Encode the complete data frontier into three ordinary D02 rows. Packing
// byte-by-byte fixes the on-disk word order across architectures.
std::array<Row, 3> assignment(U term, U owner, const MirrorHead &data) {
  auto word = [&](U offset) {
    U value = 0;
    for (U i = 0; i < 8; ++i)
      value |= U(data.root[offset + i]) << (8 * i);
    return std::bit_cast<I>(value);
  };
  const U seq = 3 * term;
  return {{{seq - 2, std::bit_cast<I>(owner), std::bit_cast<I>(data.file_id), I(data.generation)},
           {seq - 1, word(0), word(8), word(16)},
           {seq, word(24), I(data.last_seq), I(term)}}};
}

FenceState verify(const Snapshot &log, const Snapshot &data, U term, U generation) {
  auto g = at(log, term);
  auto d = at(data, generation);
  check(g.file_id != d.file_id && g.stream == d.stream && g.epoch == d.epoch &&
            g.last_seq == 3 * term && (term || !generation),
        Errc::corrupt, "invalid authority pair");
  U owner = 0, previous = 0;
  for (U t = 1; t <= term; ++t) {
    const auto &r = log.receipts()[t - 1];
    const auto rows = log.rows().subspan((t - 1) * 3, 3);
    owner = std::bit_cast<U>(rows.front().ingress_ns);
    const U base = U(rows.front().value);
    check(owner && r.request_id == t && r.first_seq == 3 * t - 2 && r.last_seq == 3 * t &&
              (t != 1 || base == 0) && base >= previous && base <= generation &&
              std::ranges::equal(rows, assignment(t, owner, at(data, base))),
          Errc::corrupt, "invalid grant or divergent data history");
    previous = base;
  }
  return {g, d, owner};
}

// After a process restart a visible final publication may still require
// synchronization. Retry its exact verified input under the retained lock.
void reconcile(AppendSession &session, const Snapshot &s) {
  if (!s.generation())
    return;
  const auto &r = s.receipts().back();
  const auto rows = s.rows().subspan(r.first_seq - 1, r.last_seq - r.first_seq + 1);
  check(session.append(at(s, s.generation() - 1).root, r.request_id, rows) == r,
        Errc::outcome_unknown, "failed to confirm durable head");
}
} // namespace

struct FencedStore::Impl {
  const pid_t pid = ::getpid();
  AppendSession grants, data;
  FenceState current{};
  std::optional<MirrorHead> previous;
  U last_id{};
  bool valid = true;

  Impl(const Path &dir, const FenceState &expected, bool pending_data = false,
       bool pending_grant = false)
      : grants(dir / "grants.d02", expected.grants.file_id),
        data(dir / "data.d02", expected.data.file_id) {
    const auto g = image(dir / "grants.d02");
    const auto d = image(dir / "data.d02");
    const auto term = expected.grants.generation, generation = expected.data.generation;
    check(verify(g, d, term, generation) == expected && g.generation() - term <= U(pending_grant) &&
              d.generation() - generation <= U(pending_data),
          Errc::stale_head, "checkpoint mismatch");
    current = verify(g, d, g.generation(), d.generation());
    if (g.generation() != term) {
      check(
          std::ranges::equal(g.rows().last(3), assignment(term + 1, current.owner, expected.data)),
          Errc::conflict, "grant does not bind the witnessed data head");
    }
    if (d.generation()) {
      previous = at(d, d.generation() - 1);
      last_id = d.receipts().back().request_id;
    }
    reconcile(grants, g);
    reconcile(data, d);
  }

  Receipt publish(AppendSession &session, const Digest &parent, U id, std::span<const Row> rows) {
    // Poison on any exception with possibly ambiguous publication. Known
    // precondition errors from the native writer do not require recovery.
    valid = false;
    try {
      auto result = session.append(parent, id, rows);
      valid = true;
      return result;
    } catch (const Error &e) {
      valid = e.code() == Errc::invalid_input || e.code() == Errc::capacity ||
              e.code() == Errc::conflict;
      throw;
    }
  }
};

FenceState FencedStore::create(const Path &dir, U stream, U epoch, U file_id, U grants_id) {
  check(!dir.empty() && dir.has_filename() && dir.native().find(char(0)) == std::string::npos &&
            stream && epoch && file_id && grants_id && file_id != grants_id,
        Errc::invalid_input, "invalid authority identity");
  check(::mkdir(dir.c_str(), 0700) == 0, Errc::io, "target directory must be new");
  hivedb::create(dir / "data.d02", stream, epoch, file_id);
  hivedb::create(dir / "grants.d02", stream, epoch, grants_id);
  const auto parent = dir.has_parent_path() ? dir.parent_path() : Path(".");
  int fd = ::open(parent.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
  check(fd >= 0, Errc::outcome_unknown, "open parent for sync");
  const bool ok = ::fsync(fd) == 0;
  check(::close(fd) == 0 && ok, Errc::outcome_unknown, "sync target directory entry");
  return {{grants_id, stream, epoch, 0, 0, {}}, {file_id, stream, epoch, 0, 0, {}}, 0};
}

FencedStore::FencedStore(const Path &dir, const FenceState &expected)
    : impl_(std::make_unique<Impl>(dir, expected)) {}

FencedStore::FencedStore(const Path &dir, const FenceState &expected, AppendRequest pending)
    : impl_(std::make_unique<Impl>(dir, expected, true, false)) {
  (void)append(expected.owner, expected.grants.generation, expected.data, pending.request_id,
               pending.rows);
}

FencedStore::FencedStore(const Path &dir, const FenceState &expected, U next_owner)
    : impl_(std::make_unique<Impl>(dir, expected, false, true)) {
  if (state() == expected)
    (void)grant(expected, next_owner);
  else
    check(next_owner && state().owner == next_owner, Errc::conflict, "unwitnessed grant");
}
FencedStore::~FencedStore() = default;

FenceState FencedStore::state() const {
  check(impl_->pid == ::getpid() && impl_->valid, Errc::outcome_unknown,
        "reopen under trusted checkpoint");
  return impl_->current;
}

FenceState FencedStore::grant(const FenceState &expected, U next_owner) {
  check(next_owner, Errc::invalid_input, "zero owner");
  check(state() == expected, Errc::stale_head, "authority or data changed");
  const auto term = expected.grants.generation + 1;
  auto rows = assignment(term, next_owner, expected.data);
  auto receipt = impl_->publish(impl_->grants, expected.grants.root, term, rows);
  impl_->current = {advance(expected.grants, receipt), expected.data, next_owner};
  return impl_->current;
}

Receipt FencedStore::append(U owner, U term, const MirrorHead &parent, U request_id,
                            std::span<const Row> rows) {
  const auto s = state();
  check(owner && s.owner == owner && s.grants.generation == term, Errc::stale_head,
        "writer fenced");
  const bool retry = impl_->previous && parent == *impl_->previous && impl_->last_id == request_id;
  check(retry || parent == s.data, Errc::stale_head, "not the current head or latest retry");
  auto result = impl_->publish(impl_->data, parent.root, request_id, rows);
  if (!retry) {
    impl_->previous = parent;
    impl_->last_id = request_id;
    impl_->current.data = advance(parent, result);
  }
  return result;
}
} // namespace hivedb
