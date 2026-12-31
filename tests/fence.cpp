// Copyright (c) 2026 QuanuX
// SPDX-License-Identifier: AGPL-3.0-only
#include <cstdlib>
#include <fstream>
#include <hivedb/fence.hpp>
#include <iostream>
#include <sys/wait.h>
#include <unistd.h>

namespace {
using namespace hivedb;
namespace fs = std::filesystem;
struct Scratch {
  fs::path dir;
  Scratch() {
    auto name = (fs::temp_directory_path() / "fence-test-XXXXXX").string();
    if (!::mkdtemp(name.data()))
      throw std::runtime_error("scratch");
    dir = name;
  }
  ~Scratch() {
    std::error_code ec;
    fs::remove_all(dir, ec);
  }
};
void expect(bool ok) {
  if (!ok)
    throw std::runtime_error("invariant failed");
}
template <typename F> void deny(F fn, std::optional<Errc> code = {}) {
  try {
    fn();
  } catch (const Error &e) {
    if (code && *code != e.code())
      throw;
    return;
  }
  throw std::runtime_error("expected refusal");
}

// A forked child inherits the descriptor, but cannot exercise the parent's grant.
// A refusal with any other error would obscure an uncertain ownership transition.
void check_inherited_store(FencedStore &store, const FenceState &assigned,
                           std::uint64_t local) {
  const auto pid = ::fork();
  expect(pid >= 0);
  if (!pid) {
    try {
      (void)store.grant(assigned, local);
    } catch (const Error &e) {
      ::_exit(e.code() == Errc::outcome_unknown ? 0 : 2);
    }
    ::_exit(1);
  }
  int status{};
  expect(::waitpid(pid, &status, 0) == pid && WIFEXITED(status) && WEXITSTATUS(status) == 0);
}

// Test trailing bytes in each file independently before truncating the journal.
void check_damaged_files(const fs::path &a, const FenceState &finished) {
  for (auto name : {"data.d02", "grants.d02"}) {
    const auto path = a / name;
    auto size = fs::file_size(path);
    std::ofstream(path, std::ios::binary | std::ios::app).put('x');
    deny([&] { FencedStore trailing(a, finished); });
    fs::resize_file(path, size);
  }
  fs::resize_file(a / "grants.d02", 1024);
  deny([&] { FencedStore damaged(a, finished); });
}

void run() {
  Scratch root;
  const auto a = root.dir / "A", b = root.dir / "B";
  constexpr std::uint64_t remote = 0xfedcba9876543210ULL, local = 17;
  const auto first = FencedStore::create(a, 11, 22, 33, 44);
  deny([&] { (void)FencedStore::create(a, 11, 22, 33, 44); });
  deny([&] { (void)FencedStore::create(b, 11, 22, 33, 33); }, Errc::invalid_input);
  const std::array<Row, 1> one{{{1, -1, 2, 3}}}, other{{{1, -1, 2, 4}}}, two{{{2, 0, 1, 2}}};
  FenceState assigned, written, second, finished;
  Receipt original;
  {
    FencedStore store(a, first);
    deny([&] { (void)store.append(0, 0, first.data, 1, one); }, Errc::stale_head);
    deny([&] { (void)store.grant(first, 0); }, Errc::invalid_input);
    assigned = store.grant(first, remote);
    deny([&] { (void)store.grant(first, local); }, Errc::stale_head);
    deny([&] { FencedStore competitor(a, assigned); }, Errc::busy);
    check_inherited_store(store, assigned, local);
  }
  // Preserve a valid pre-append copy to distinguish rollback from corruption.
  fs::copy(a, b, fs::copy_options::recursive);
  {
    FencedStore restarted(a, first, remote);
    expect(restarted.state() == assigned);
    original = restarted.append(remote, 1, first.data, 99, one);
    written = restarted.state();
    deny([&] { (void)restarted.grant(assigned, local); }, Errc::stale_head);
    deny([&] { (void)restarted.append(remote, 1, first.data, 99, other); }, Errc::conflict);
    deny([&] { (void)restarted.append(remote, 1, first.data, 98, one); }, Errc::stale_head);
    expect(restarted.state() == written);
  }
  deny([&] { FencedStore stale(a, assigned); }, Errc::stale_head);
  deny([&] { FencedStore wrong(a, assigned, AppendRequest{99, other}); }, Errc::conflict);
  deny([&] { FencedStore wrong(a, assigned, AppendRequest{98, one}); }, Errc::stale_head);
  deny([&] { FencedStore rolled_back(b, written); }, Errc::stale_head);
  {
    FencedStore retry(a, assigned, AppendRequest{99, one});
    expect(retry.state() == written);
    FencedStore separate(b, assigned, local);
    expect(separate.state().owner == local);
  }
  // Same term and owner in a valid journal made before the witnessed append.
  fs::copy_file(b / "grants.d02", root.dir / "wrong-grants");
  fs::copy_file(a / "grants.d02", b / "grants.d02", fs::copy_options::overwrite_existing);
  fs::copy_file(root.dir / "wrong-grants", a / "grants.d02", fs::copy_options::overwrite_existing);
  deny([&] { FencedStore wrong(a, written, local); }, Errc::conflict);
  fs::copy_file(b / "grants.d02", a / "grants.d02", fs::copy_options::overwrite_existing);
  {
    FencedStore independent(b, assigned, AppendRequest{99, one});
    expect(independent.state() == written);
    FencedStore transfer(a, written, local);
    second = transfer.state();
    expect(second.grants.generation == 2 && second.data == written.data);
  }
  deny([&] { FencedStore wrong(a, written, remote); }, Errc::conflict);
  deny([&] { FencedStore old(a, written); }, Errc::stale_head);
  deny([&] { FencedStore old(b, second); }, Errc::stale_head);
  {
    FencedStore store(a, written, local);
    expect(store.state() == second);
    // A superseded owner cannot recover an old receipt or submit a fresh write
    // by guessing the previous, current or next term.
    for (auto term : {1U, 2U, 3U}) {
      deny([&] { (void)store.append(remote, term, first.data, 99, one); }, Errc::stale_head);
      deny([&] { (void)store.append(remote, term, written.data, 100, two); }, Errc::stale_head);
    }
    deny([&] { (void)store.append(local, 1, written.data, 100, two); }, Errc::stale_head);
    expect(store.append(local, 2, first.data, 99, one) == original && store.state() == second);
    auto forged = written.data;
    forged.epoch++;
    deny([&] { (void)store.append(local, 2, forged, 100, two); }, Errc::stale_head);
    expect(store.append(local, 2, written.data, 100, two).generation == 2);
    deny([&] { (void)store.append(local, 2, first.data, 99, one); }, Errc::stale_head);
    finished = store.grant(store.state(), remote);
    deny([&] { (void)store.append(remote, 1, written.data, 100, two); }, Errc::stale_head);
  }
  {
    FencedStore store(a, finished);
    expect(store.state() == finished);
  }
  auto forged = finished;
  forged.owner = local;
  deny([&] { FencedStore wrong(a, forged); }, Errc::stale_head);
  check_damaged_files(a, finished);
  std::cout << "PASS fence checkpoints grants retries process exclusion rollback corruption\n";
}
} // namespace
int main() try {
  run();
  return 0;
} catch (const std::exception &e) {
  std::cerr << e.what() << '\n';
  return 1;
}
