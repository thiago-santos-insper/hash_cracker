#pragma once

#include "src/attack/BruteForceAttack.hpp"
#include "src/attack/DictionaryAttack.hpp"
#include "src/core/Checkpoint.hpp"
#include "src/hash/MD5Hasher.hpp"
#include "src/hash/SHA256Hasher.hpp"
#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <filesystem>
#include <fstream>
#include <mutex>
#include <print>
#include <string>
#include <string_view>
#include <thread>
#include <type_traits>
#include <vector>

namespace benchmark {

struct Measurement {
    std::size_t candidates = 0;
    std::size_t hash_operations = 0;
    double seconds = 0;
    std::size_t checkpoint_writes = 0;
    std::size_t recoverable_candidates = 0;
    bool valid = false;
};

struct Row {
    std::string algorithm;
    std::string mode;
    unsigned threads;
    unsigned repetition;
    Measurement value;
};

struct Summary {
    std::string algorithm;
    std::string mode;
    unsigned threads;
    std::size_t operations;
    double median_seconds;
    double min_seconds;
    double max_seconds;
    double median_rate;
    std::size_t median_writes;
    std::size_t median_recoverable;
};

inline constexpr std::string_view charset = "abcdefghijklmnopqrstuvwxyz0123456789";
inline constexpr std::string_view wordlist = "wordlists/10k-most-common.txt";

template <typename H, typename A>
Measurement measure(unsigned threads, unsigned passes, std::size_t max_length = 3,
                    const std::string &checkpoint_path = {}) {
    Measurement result;
    if (threads == 0 || passes == 0 || (!checkpoint_path.empty() &&
                                        (!std::is_same_v<A, BruteForceAttack> || passes != 1))) {
        return result;
    }
    auto make_attack = [&](unsigned tid) -> std::expected<A, CrackError> {
        if constexpr (std::is_same_v<A, BruteForceAttack>) {
            return A(charset, max_length, tid, threads);
        } else {
            return A::create(wordlist, tid, threads);
        }
    };
    auto probe = make_attack(0);
    if (!probe) {
        std::println(stderr, "Benchmark error: could not open the workload");
        return result;
    }
    std::size_t expected = probe->total();
    if constexpr (std::is_same_v<A, DictionaryAttack>) {
        // DictionaryAttack::total() describes one thread's partition.
        // Add all partitions before comparing with the combined worker count.
        for (unsigned tid = 1; tid < threads; ++tid) {
            auto partition = make_attack(tid);
            if (!partition) {
                std::println(stderr, "Benchmark error: could not open dictionary partition {}", tid);
                return result;
            }
            expected += partition->total();
        }
    }
    expected *= passes;

    std::vector<std::atomic<std::size_t>> safe_next(threads);
    if (!checkpoint_path.empty()) {
        for (unsigned tid = 0; tid < threads; ++tid) {
            BruteForceAttack partition(charset, max_length, tid, threads);
            safe_next[tid].store(partition.start_index());
        }
    }
    std::atomic<std::size_t> operations{0};
    std::atomic<bool> failed{false};
    std::atomic<std::uint64_t> sink{0};
    std::mutex save_mutex;
    auto start = std::chrono::steady_clock::now();
    auto save_progress = [&](bool periodic) {
        checkpoint::Snapshot snapshot;
        snapshot.target_hash = "benchmark-no-target";
        snapshot.hash_type = std::string(H::name());
        snapshot.charset = std::string(charset);
        snapshot.max_length = max_length;
        snapshot.threads = threads;
        snapshot.elapsed_seconds = std::chrono::duration<double>(
            std::chrono::steady_clock::now() - start).count();
        for (unsigned tid = 0; tid < threads; ++tid) {
            BruteForceAttack partition(charset, max_length, tid, threads);
            auto index = safe_next[tid].load();
            snapshot.next_indices.push_back(index);
            snapshot.candidates_tested += index - partition.start_index();
        }
        if (!checkpoint::save(checkpoint_path, snapshot)) failed.store(true);
        if (periodic) result.recoverable_candidates = snapshot.candidates_tested;
        ++result.checkpoint_writes;
    };

    if (!checkpoint_path.empty()) save_progress(false);
    std::atomic<std::int64_t> next_save_ms{1000};
    {
        std::vector<std::jthread> workers;
        workers.reserve(threads);
        for (unsigned tid = 0; tid < threads; ++tid) {
            workers.emplace_back([&, tid] {
                H hasher;
                std::size_t local_count = 0;
                std::uint64_t local_sink = 0;
                for (unsigned pass = 0; pass < passes; ++pass) {
                    auto attack = make_attack(tid);
                    if (!attack) { failed.store(true); return; }
                    while (auto candidate = attack->next()) {
                        auto digest = hasher.hash(*candidate);
                        if (digest.empty()) { failed.store(true); return; }
                        local_sink += static_cast<unsigned char>(digest[0]);
                        ++local_count;
                        if (!checkpoint_path.empty()) {
                            if constexpr (std::is_same_v<A, BruteForceAttack>) {
                                safe_next[tid].store(attack->next_index());
                            }
                            if ((local_count & 1023U) == 0) {
                                auto elapsed_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                                    std::chrono::steady_clock::now() - start).count();
                                auto deadline = next_save_ms.load();
                                if (elapsed_ms >= deadline &&
                                    next_save_ms.compare_exchange_strong(deadline, elapsed_ms + 1000)) {
                                    std::lock_guard lock(save_mutex);
                                    save_progress(true);
                                }
                            }
                        }
                    }
                }
                operations.fetch_add(local_count, std::memory_order_relaxed);
                sink.fetch_add(local_sink, std::memory_order_relaxed);
            });
        }
    }
    if (!checkpoint_path.empty()) {
        std::lock_guard lock(save_mutex);
        save_progress(false);
        std::error_code error;
        std::filesystem::remove(checkpoint_path, error);
        if (error) failed.store(true);
    }
    result.seconds = std::chrono::duration<double>(std::chrono::steady_clock::now() - start).count();
    result.candidates = operations.load();
    result.hash_operations = operations.load();
    result.valid = !failed.load() && result.hash_operations == expected && result.seconds > 0;
    if (!result.valid) {
        std::println(stderr, "Benchmark error: expected {} hashes, completed {} (worker failure: {})",
                     expected, result.hash_operations, failed.load());
    }
    (void)sink.load();
    return result;
}

inline double median(std::vector<double> values) {
    std::sort(values.begin(), values.end());
    auto middle = values.size() / 2;
    return values.size() % 2 ? values[middle] : (values[middle - 1] + values[middle]) / 2;
}

inline std::string cpu_model() {
    std::ifstream info("/proc/cpuinfo");
    std::string line;
    while (std::getline(info, line)) {
        if (line.starts_with("model name")) {
            auto colon = line.find(':');
            if (colon != std::string::npos) return line.substr(colon + 2);
        }
    }
    return "unknown";
}

inline std::string csv_field(const std::string &value) {
    std::string escaped = "\"";
    for (char c : value) {
        if (c == '"') escaped += '"';
        escaped += c;
    }
    return escaped + '"';
}

inline int run(const std::string &output_path) {
    if (output_path.empty()) {
        std::println(stderr, "Error: benchmark output path is empty");
        return 1;
    }
    std::vector<Row> rows;
    std::vector<Summary> summaries;
    auto record = [&](const std::string &algorithm, const std::string &mode,
                      unsigned threads, auto measure_once) {
        if (!measure_once().valid) return false; // warm-up
        std::vector<double> seconds;
        std::vector<double> rates;
        std::vector<double> writes;
        std::vector<double> recoverable;
        for (unsigned repetition = 1; repetition <= 5; ++repetition) {
            auto value = measure_once();
            if (!value.valid) return false;
            seconds.push_back(value.seconds);
            rates.push_back(static_cast<double>(value.hash_operations) / value.seconds);
            writes.push_back(static_cast<double>(value.checkpoint_writes));
            recoverable.push_back(static_cast<double>(value.recoverable_candidates));
            rows.push_back({algorithm, mode, threads, repetition, value});
        }
        auto [low, high] = std::minmax_element(seconds.begin(), seconds.end());
        summaries.push_back({algorithm, mode, threads, rows.back().value.hash_operations,
                             median(seconds), *low, *high, median(rates),
                             static_cast<std::size_t>(median(writes)),
                             static_cast<std::size_t>(median(recoverable))});
        std::println("{} {} ({} thread(s)): {} operations; median {:.4f} s, range {:.4f}-{:.4f} s; median {:.0f} hashes/s",
                     algorithm, mode, threads, rows.back().value.hash_operations,
                     median(seconds), *low, *high, median(rates));
        return true;
    };
    std::println("Hardware: {} | logical CPUs: {}", cpu_model(),
                 std::thread::hardware_concurrency());
    std::println("Workload: dictionary={} (10 passes); brute force=lower+digits, lengths 1..3 (5 passes)", wordlist);
    for (unsigned threads : {1U, 2U}) {
        if (!record("MD5", "dictionary", threads, [&] {
                return measure<MD5Hasher, DictionaryAttack>(threads, 10);
            }) ||
            !record("SHA256", "dictionary", threads, [&] {
                return measure<SHA256Hasher, DictionaryAttack>(threads, 10);
            }) ||
            !record("MD5", "bruteforce", threads, [&] {
                return measure<MD5Hasher, BruteForceAttack>(threads, 5);
            }) ||
            !record("SHA256", "bruteforce", threads, [&] {
                return measure<SHA256Hasher, BruteForceAttack>(threads, 5);
            })) {
            std::println(stderr, "Error: benchmark workload failed");
            return 1;
        }
    }
    auto path = std::filesystem::temp_directory_path() /
        ("hashcracker-benchmark-" +
         std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()) + ".chk");
    std::println("Checkpoint comparison: SHA256 brute force, lower+digits, lengths 1..4, 2 threads");
    if (!record("SHA256", "checkpoint_off", 2, [&] {
            return measure<SHA256Hasher, BruteForceAttack>(2, 1, 4);
        }) ||
        !record("SHA256", "checkpoint_on", 2, [&] {
            return measure<SHA256Hasher, BruteForceAttack>(2, 1, 4, path.string());
        })) {
        std::println(stderr, "Error: checkpoint benchmark failed");
        return 1;
    }
    const auto &without = summaries[summaries.size() - 2];
    const auto &with = summaries.back();
    std::println("Checkpoint overhead: median {:.4f} s ({:+.1f}%); median {} writes; {} candidates recoverable at last periodic save",
                 with.median_seconds - without.median_seconds,
                 (with.median_seconds / without.median_seconds - 1.0) * 100.0,
                 with.median_writes, with.median_recoverable);

    std::ofstream csv(output_path);
    if (!csv) { std::println(stderr, "Error: cannot write '{}'", output_path); return 1; }
    auto hardware = cpu_model();
    auto logical_cpus = std::thread::hardware_concurrency();
    csv << "record_type,algorithm,mode,threads,repetition,candidates,hash_operations,seconds,hashes_per_second,checkpoint_writes,recoverable_candidates,median_seconds,min_seconds,max_seconds,median_hashes_per_second,cpu_model,logical_cpus\n";
    for (const auto &row : rows) {
        csv << "sample," << row.algorithm << ',' << row.mode << ',' << row.threads << ',' << row.repetition
            << ',' << row.value.candidates << ',' << row.value.hash_operations << ','
            << row.value.seconds << ',' << static_cast<double>(row.value.hash_operations) / row.value.seconds
            << ',' << row.value.checkpoint_writes << ',' << row.value.recoverable_candidates
            << ",,,,," << csv_field(hardware) << ',' << logical_cpus << '\n';
    }
    for (const auto &summary : summaries) {
        csv << "summary," << summary.algorithm << ',' << summary.mode << ',' << summary.threads
            << ",,," << summary.operations << ",,," << summary.median_writes << ','
            << summary.median_recoverable << ',' << summary.median_seconds << ','
            << summary.min_seconds << ',' << summary.max_seconds << ',' << summary.median_rate
            << ',' << csv_field(hardware) << ',' << logical_cpus << '\n';
    }
    csv.close();
    if (!csv) { std::println(stderr, "Error: could not finish CSV file"); return 1; }
    std::println("Saved {} measurements to {}", rows.size(), output_path);
    return 0;
}

} // namespace benchmark
