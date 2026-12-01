#include "src/core/Benchmark.hpp"
#include <chrono>
#include <filesystem>
#include <gtest/gtest.h>

TEST(BenchmarkTest, ProcessesEveryCandidateWithTwoThreads) {
    auto dictionary = benchmark::measure<MD5Hasher, DictionaryAttack>(2, 1);
    EXPECT_TRUE(dictionary.valid);
    EXPECT_EQ(dictionary.candidates, 10000);
    EXPECT_EQ(dictionary.hash_operations, 10000);

    auto brute = benchmark::measure<SHA256Hasher, BruteForceAttack>(2, 2, 1);
    EXPECT_TRUE(brute.valid);
    EXPECT_EQ(brute.candidates, 72);
    EXPECT_EQ(brute.hash_operations, 72);
}

TEST(BenchmarkTest, MeasuresCheckpointOnIdenticalSearch) {
    auto path = std::filesystem::temp_directory_path() /
        ("hashcracker-benchmark-test-" +
         std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
    auto baseline = benchmark::measure<SHA256Hasher, BruteForceAttack>(2, 1, 1);
    auto with_checkpoint = benchmark::measure<SHA256Hasher, BruteForceAttack>(
        2, 1, 1, path.string());

    ASSERT_TRUE(baseline.valid);
    ASSERT_TRUE(with_checkpoint.valid);
    EXPECT_EQ(baseline.hash_operations, with_checkpoint.hash_operations);
    EXPECT_GE(with_checkpoint.checkpoint_writes, 2);
    EXPECT_FALSE(std::filesystem::exists(path));
}
