/*
©AngelaMos | 2026
Engine.hpp

Template-driven crack engine orchestrating threads, attacks, and progress

Engine::crack<H, A> is the single function that runs an entire crack
session. It creates a ThreadPool, spawns one attack instance per thread
(each partitioned to a disjoint slice of the keyspace or wordlist), and
runs a background jthread for progress display updates. Each worker
thread hashes candidates through the Hasher H, prepending or appending
salt if configured, and checks against the target hash. The first match
sets SharedState::found atomically and stores the plaintext. Candidate
counts are flushed from thread-local accumulators to the shared atomic
counter every 1024 iterations to reduce contention. Returns a CrackResult
on success or CrackError::Exhausted when all candidates are spent.

Key exports:
  Engine::crack<H, A> - Runs a full crack session for Hasher H and AttackStrategy A

Connects to:
  config/Config.hpp           - reads CrackConfig options, produces CrackResult
  core/Concepts.hpp           - Hasher and AttackStrategy concept constraints
  threading/ThreadPool.hpp    - ThreadPool for parallel worker dispatch
  display/Progress.hpp        - Progress for live terminal feedback
  attack/BruteForceAttack.hpp - instantiated when A = BruteForceAttack
  attack/DictionaryAttack.hpp - instantiated when A = DictionaryAttack
  attack/RuleAttack.hpp       - instantiated when A = RuleAttack
  main.cpp                    - called from dispatch_attack
*/

#pragma once

#include "src/attack/BruteForceAttack.hpp"
#include "src/attack/DictionaryAttack.hpp"
#include "src/attack/RuleAttack.hpp"
#include "src/config/Config.hpp"
#include "src/core/Concepts.hpp"
#include "src/core/Checkpoint.hpp"
#include "src/display/Progress.hpp"
#include "src/threading/ThreadPool.hpp"
#include <chrono>
#include <algorithm>
#include <cstdio>
#include <expected>
#include <filesystem>
#include <optional>
#include <print>
#include <string>
#include <thread>
#include <vector>

class Engine {
  public:
    template <Hasher H, AttackStrategy A>
    static auto crack(const CrackConfig &cfg) -> std::expected<CrackResult, CrackError>;
};

template <Hasher H, AttackStrategy A>
auto Engine::crack(const CrackConfig &cfg) -> std::expected<CrackResult, CrackError> {
    unsigned thread_count = cfg.thread_count > 0 ? cfg.thread_count
                                                 : std::max(1u, std::thread::hardware_concurrency());

    ThreadPool pool(thread_count);

    std::optional<checkpoint::Snapshot> resumed;
    std::vector<std::atomic<std::size_t>> safe_next;
    double previous_elapsed = 0;
    if constexpr (std::same_as<A, BruteForceAttack>) {
        if (!cfg.checkpoint_path.empty()) {
            safe_next = std::vector<std::atomic<std::size_t>>(thread_count);
            if (!cfg.resume_checkpoint && std::filesystem::exists(cfg.checkpoint_path)) {
                std::println(stderr, "Error: checkpoint already exists; use --resume or another path");
                return std::unexpected(CrackError::InvalidConfig);
            }
            if (cfg.resume_checkpoint) {
                resumed = checkpoint::load(cfg.checkpoint_path);
                if (!resumed || !checkpoint::matches(*resumed, cfg, thread_count)) {
                    std::println(stderr, "Error: checkpoint is corrupt or incompatible with this search");
                    return std::unexpected(CrackError::InvalidConfig);
                }
                previous_elapsed = resumed->elapsed_seconds;
            }
            std::size_t completed = 0;
            for (unsigned tid = 0; tid < thread_count; ++tid) {
                BruteForceAttack partition(cfg.charset, cfg.max_length, tid, thread_count);
                auto index = resumed ? resumed->next_indices[tid] : partition.start_index();
                if (!partition.resume_at(index)) {
                    std::println(stderr, "Error: checkpoint contains an invalid thread position");
                    return std::unexpected(CrackError::InvalidConfig);
                }
                completed += index - partition.start_index();
                safe_next[tid].store(index);
            }
            if (resumed && completed != resumed->candidates_tested) {
                std::println(stderr, "Error: checkpoint candidate count is inconsistent");
                return std::unexpected(CrackError::InvalidConfig);
            }
            pool.state().tested_count.store(completed);
            if (resumed) {
                std::println(stderr, "Resuming: {} candidates already completed", completed);
            }
        }
    }

    auto attack_name = [&]() -> std::string_view {
        if (cfg.bruteforce) {
            return "Brute Force";
        }
        if (cfg.use_rules) {
            return "Rules";
        }
        return "Dictionary";
    }();

    auto total_estimate = [&]() -> std::size_t {
        if constexpr (std::same_as<A, BruteForceAttack>) {
            BruteForceAttack probe(cfg.charset, cfg.max_length, 0, 1);
            return probe.total();
        } else if constexpr (std::same_as<A, RuleAttack>) {
            auto probe = DictionaryAttack::create(cfg.wordlist_path, 0, 1);
            if (!probe) {
                return 0;
            }
            return probe->total() * 2005;
        } else {
            auto probe = DictionaryAttack::create(cfg.wordlist_path, 0, 1);
            if (!probe) {
                return 0;
            }
            return probe->total();
        }
    }();

    Progress progress(H::name(), attack_name, thread_count, total_estimate, pool.state().found,
                      pool.state().tested_count, cfg.hash_type_auto);

    if (Progress::is_tty()) {
        progress.print_banner();
        std::puts("");
        std::puts("");
        std::puts("");
    } else {
        std::println(stderr, "Algorithm: {}", progress.algorithm_note());
    }

    auto start = std::chrono::steady_clock::now();

    auto save_checkpoint = [&]() {
        checkpoint::Snapshot snapshot;
        snapshot.target_hash = cfg.target_hash;
        snapshot.hash_type = cfg.hash_type;
        snapshot.charset = cfg.charset;
        snapshot.salt = cfg.salt;
        snapshot.salt_position = cfg.salt_position;
        snapshot.max_length = cfg.max_length;
        snapshot.threads = thread_count;
        snapshot.elapsed_seconds = previous_elapsed +
            std::chrono::duration<double>(std::chrono::steady_clock::now() - start).count();
        for (unsigned tid = 0; tid < thread_count; ++tid) {
            auto index = safe_next[tid].load();
            snapshot.next_indices.push_back(index);
            BruteForceAttack partition(cfg.charset, cfg.max_length, tid, thread_count);
            snapshot.candidates_tested += index - partition.start_index();
        }
        return checkpoint::save(cfg.checkpoint_path, snapshot);
    };

    std::jthread checkpoint_thread;
    std::atomic<bool> checkpoint_failed{false};
    if constexpr (std::same_as<A, BruteForceAttack>) {
        if (!cfg.checkpoint_path.empty()) {
            if (!save_checkpoint()) {
                std::println(stderr, "Error: cannot write checkpoint '{}'", cfg.checkpoint_path);
                return std::unexpected(CrackError::InvalidConfig);
            }
            std::println(stderr, "Checkpoint: '{}' (every 1 second)", cfg.checkpoint_path);
            checkpoint_thread = std::jthread([&](std::stop_token stop) {
                while (!stop.stop_requested()) {
                    std::this_thread::sleep_for(std::chrono::seconds(1));
                    if (!stop.stop_requested() && !save_checkpoint()) {
                        checkpoint_failed.store(true);
                        return;
                    }
                }
            });
        }
    }

    std::jthread display_thread;
    if (Progress::is_tty()) {
        display_thread = std::jthread([&](std::stop_token st) {
            while (!st.stop_requested() && !pool.state().found.load(std::memory_order_relaxed)) {
                progress.update();
                std::this_thread::sleep_for(std::chrono::milliseconds(config::PROGRESS_UPDATE_MS));
            }
        });
    }

    pool.run([&](unsigned tid, unsigned total, SharedState &state) {
        H hasher;

        auto create_attack = [&]() {
            if constexpr (std::same_as<A, BruteForceAttack>) {
                return std::expected<BruteForceAttack, CrackError>(
                    BruteForceAttack(cfg.charset, cfg.max_length, tid, total));
            } else if constexpr (std::same_as<A, RuleAttack>) {
                return RuleAttack::create(cfg.wordlist_path, cfg.chain_rules, tid, total);
            } else {
                return DictionaryAttack::create(cfg.wordlist_path, tid, total);
            }
        };

        auto attack = create_attack();
        if (!attack.has_value()) {
            return;
        }
        if constexpr (std::same_as<A, BruteForceAttack>) {
            if (resumed && !attack->resume_at(resumed->next_indices[tid])) return;
        }

        std::size_t local_count = 0;
        while (!state.found.load(std::memory_order_relaxed)) {
            auto candidate = attack->next();
            if (!candidate.has_value()) {
                break;
            }

            std::string to_hash = *candidate;
            if (!cfg.salt.empty()) {
                if (cfg.salt_position == "prepend") {
                    to_hash = cfg.salt + to_hash;
                } else {
                    to_hash = to_hash + cfg.salt;
                }
            }

            if (hasher.hash(to_hash) == cfg.target_hash) {
                state.tested_count.fetch_add(local_count, std::memory_order_relaxed);
                state.set_result(std::move(*candidate));
                break;
            }

            ++local_count;
            if constexpr (std::same_as<A, BruteForceAttack>) {
                // Publish only after hashing and comparing this candidate.
                if (!safe_next.empty()) safe_next[tid].store(attack->next_index());
            }
            if ((local_count & 0x3FF) == 0) {
                state.tested_count.fetch_add(local_count, std::memory_order_relaxed);
                local_count = 0;
            }
        }
        state.tested_count.fetch_add(local_count, std::memory_order_relaxed);
    });

    if (checkpoint_thread.joinable()) {
        checkpoint_thread.request_stop();
        checkpoint_thread.join();
        if (!pool.state().found.load() && !save_checkpoint()) checkpoint_failed.store(true);
    }

    if (display_thread.joinable()) {
        display_thread.request_stop();
        display_thread.join();
    }

    auto end = std::chrono::steady_clock::now();
    double elapsed = std::chrono::duration<double>(end - start).count();
    auto tested = pool.state().tested_count.load(std::memory_order_relaxed);
    elapsed += previous_elapsed;

    if (checkpoint_failed.load()) {
        std::println(stderr, "Error: could not save checkpoint '{}'", cfg.checkpoint_path);
        return std::unexpected(CrackError::InvalidConfig);
    }

    auto &state = pool.state();
    if (state.found.load(std::memory_order_relaxed) && state.result.has_value()) {
        if (!cfg.checkpoint_path.empty()) {
            std::error_code error;
            std::filesystem::remove(cfg.checkpoint_path, error);
        }
        double speed = (elapsed > 0.0) ? static_cast<double>(tested) / elapsed : 0.0;
        CrackResult result{.plaintext = *state.result,
                           .hash = cfg.target_hash,
                           .algorithm = std::string(H::name()),
                           .elapsed_seconds = elapsed,
                           .candidates_tested = tested,
                           .hashes_per_second = speed};

        progress.print_cracked(result);
        return result;
    }

    progress.print_exhausted(cfg.target_hash, H::name());
    return std::unexpected(CrackError::Exhausted);
}
