// Copyright (c) 2026 QuanuX
// SPDX-License-Identifier: AGPL-3.0-only
#pragma once
#include <hivedb/mirrored_writer.hpp>

namespace hivedb {
// Pin both heads outside the target. Generation of grants is the writer term.
struct FenceState {
  MirrorHead grants, data;
  std::uint64_t owner;
  bool operator==(const FenceState &) const = default;
};

// Trusted target process, exclusive local storage, one dispatch thread. Never
// expose grant() on the writer channel. Map the authenticated session to the
// owner independently of request bytes. No fork, path replacement or raw access.
class FencedStore final {
public:
  static FenceState create(const std::filesystem::path &directory, std::uint64_t stream,
                           std::uint64_t epoch, std::uint64_t file_id, std::uint64_t grants_id);
  FencedStore(const std::filesystem::path &directory, const FenceState &expected);
  // Resolve a single externally witnessed command after loss of its outcome.
  // Accept only the named parent or its exact successor, completing if absent.
  FencedStore(const std::filesystem::path &directory, const FenceState &expected,
              AppendRequest pending);
  FencedStore(const std::filesystem::path &directory, const FenceState &expected,
              std::uint64_t pending_owner);
  ~FencedStore();
  FencedStore(const FencedStore &) = delete;
  FencedStore &operator=(const FencedStore &) = delete;

  [[nodiscard]] FenceState state() const;
  [[nodiscard]] FenceState grant(const FenceState &expected, std::uint64_t next_owner);
  [[nodiscard]] Receipt append(std::uint64_t authenticated_owner, std::uint64_t term,
                               const MirrorHead &parent, std::uint64_t request_id,
                               std::span<const Row> rows);

private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};
} // namespace hivedb
