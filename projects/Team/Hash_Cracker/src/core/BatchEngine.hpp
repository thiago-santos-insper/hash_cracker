#pragma once

#include "src/attack/BruteForceAttack.hpp"
#include "src/attack/DictionaryAttack.hpp"
#include "src/attack/RuleAttack.hpp"
#include "src/config/Config.hpp"
#include "src/core/Concepts.hpp"
#include "src/display/Progress.hpp"
#include "src/threading/ThreadPool.hpp"
#include <algorithm>
#include <atomic>
#include <cctype>
#include <chrono>
#include <concepts>
#include <cstdio>
#include <expected>
#include <fstream>
#include <mutex>
#include <print>
#include <string>
#include <string_view>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace batch {

struct TargetLine {
    std::size_t number;
    std::string hash;
    bool valid;
};

template <Hasher H, AttackStrategy A>
int run(const CrackConfig &cfg, const std::string &path) {
    std::ifstream input(path);
    if (!input) {
        std::println(stderr, "Error: cannot open hash file '{}'", path);
        return 1;
    }

    std::vector<TargetLine> lines;
    std::unordered_set<std::string> targets;
    std::string hash;
    while (std::getline(input, hash)) {
        if (!hash.empty() && hash.back() == '\r') {
            hash.pop_back();
        }
        bool valid = hash.size() == H::digest_length() &&
                     std::all_of(hash.begin(), hash.end(), [](unsigned char c) {
                         return std::isxdigit(c) != 0;
                     });
        if (valid) {
            std::transform(hash.begin(), hash.end(), hash.begin(), [](unsigned char c) {
                return static_cast<char>(std::tolower(c));
            });
            targets.insert(hash);
        }
        lines.push_back({lines.size() + 1, hash, valid});
    }
    if (input.bad()) {
        std::println(stderr, "Error: could not read hash file '{}'", path);
        return 1;
    }
    if (lines.empty()) {
        std::println(stderr, "Error: hash file is empty");
        return 1;
    }

    std::unordered_map<std::string, std::string> found;
    std::mutex found_mutex;
    std::atomic<std::size_t> remaining{targets.size()};
    auto make_attack = [&](unsigned tid, unsigned total) -> std::expected<A, CrackError> {
        if constexpr (std::same_as<A, BruteForceAttack>) {
            return A(cfg.charset, cfg.max_length, tid, total);
        } else if constexpr (std::same_as<A, RuleAttack>) {
            return A::create(cfg.wordlist_path, cfg.chain_rules, tid, total);
        } else {
            return A::create(cfg.wordlist_path, tid, total);
        }
    };
    auto probe = make_attack(0, 1);
    if (!probe) {
        std::println(stderr, "Error: {}", crack_error_message(probe.error()));
        return 1;
    }

    if (!targets.empty()) {
        unsigned thread_count = cfg.thread_count > 0 ? cfg.thread_count
                                                   : std::max(1u, std::thread::hardware_concurrency());
        ThreadPool pool(thread_count);
        std::string_view attack_name = cfg.bruteforce ? "Brute Force" :
                                       cfg.use_rules ? "Rules" : "Dictionary";
        std::size_t estimate = probe->total();
        if constexpr (std::same_as<A, RuleAttack>) {
            estimate *= 2005;
        }
        Progress progress(H::name(), attack_name, thread_count, estimate,
                          pool.state().found, pool.state().tested_count);
        std::jthread display_thread;
        if (Progress::is_tty()) {
            progress.print_banner();
            std::puts("");
            std::puts("");
            std::puts("");
            display_thread = std::jthread([&](std::stop_token stop) {
                while (!stop.stop_requested() && remaining.load() != 0) {
                    progress.update();
                    std::this_thread::sleep_for(
                        std::chrono::milliseconds(config::PROGRESS_UPDATE_MS));
                }
            });
        }

        std::atomic<bool> worker_failed{false};
        pool.run([&](unsigned tid, unsigned total, SharedState &state) {
            H hasher;
            auto attack = make_attack(tid, total);
            if (!attack) {
                worker_failed.store(true);
                return;
            }
            while (remaining.load(std::memory_order_relaxed) != 0) {
                auto candidate = attack->next();
                if (!candidate) {
                    break;
                }
                std::string to_hash = *candidate;
                if (!cfg.salt.empty()) {
                    to_hash = cfg.salt_position == "prepend" ? cfg.salt + to_hash
                                                               : to_hash + cfg.salt;
                }
                auto digest = hasher.hash(to_hash);
                state.tested_count.fetch_add(1, std::memory_order_relaxed);
                if (!targets.contains(digest)) {
                    continue;
                }
                std::lock_guard lock(found_mutex);
                if (found.emplace(digest, *candidate).second) {
                    remaining.fetch_sub(1, std::memory_order_relaxed);
                }
            }
        });
        if (display_thread.joinable()) {
            display_thread.request_stop();
            display_thread.join();
        }
        std::println("Candidates tested: {}", pool.state().tested_count.load());
        if (worker_failed.load()) {
            std::println(stderr, "Error: an attack worker could not start");
            return 1;
        }
    }

    bool all_found = true;
    for (const auto &line : lines) {
        if (!line.valid) {
            std::println("line {}: INVALID hash (expected {} hexadecimal characters)",
                         line.number, H::digest_length());
            all_found = false;
        } else if (auto it = found.find(line.hash); it != found.end()) {
            std::println("line {}: FOUND {} -> {}", line.number, line.hash, it->second);
        } else {
            std::println("line {}: NOT FOUND {}", line.number, line.hash);
            all_found = false;
        }
    }
    return all_found ? 0 : 1;
}

template <Hasher H>
int dispatch(const CrackConfig &cfg, const std::string &path) {
    if (cfg.bruteforce) {
        return run<H, BruteForceAttack>(cfg, path);
    }
    if (cfg.use_rules) {
        return run<H, RuleAttack>(cfg, path);
    }
    return run<H, DictionaryAttack>(cfg, path);
}

} // namespace batch
