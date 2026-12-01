#include "src/core/Checkpoint.hpp"
#include "src/core/Engine.hpp"
#include "src/hash/MD5Hasher.hpp"
#include <chrono>
#include <filesystem>
#include <fstream>
#include <gtest/gtest.h>

namespace {
std::filesystem::path checkpoint_path() {
    return std::filesystem::temp_directory_path() /
           ("hashcracker_checkpoint_" +
            std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
}

checkpoint::Snapshot partial(const CrackConfig &cfg) {
    checkpoint::Snapshot snapshot;
    snapshot.target_hash = cfg.target_hash;
    snapshot.hash_type = cfg.hash_type;
    snapshot.charset = cfg.charset;
    snapshot.salt = cfg.salt;
    snapshot.salt_position = cfg.salt_position;
    snapshot.max_length = cfg.max_length;
    snapshot.threads = 2;
    snapshot.candidates_tested = 3;
    snapshot.next_indices = {2, 4}; // Completed: a, b, ab. Remaining: aa, ba, bb.
    return snapshot;
}
} // namespace

TEST(CheckpointTest, ResumesBothPartitionsWithoutSkippingCandidates) {
    auto path = checkpoint_path();
    for (const auto &candidate : {"aa", "ba", "bb"}) {
        CrackConfig cfg;
        cfg.target_hash = MD5Hasher{}.hash(candidate);
        cfg.hash_type = "md5";
        cfg.charset = "ab";
        cfg.max_length = 2;
        cfg.thread_count = 2;
        cfg.bruteforce = true;
        cfg.checkpoint_path = path.string();
        cfg.resume_checkpoint = true;
        ASSERT_TRUE(checkpoint::save(cfg.checkpoint_path, partial(cfg)));

        auto result = Engine::crack<MD5Hasher, BruteForceAttack>(cfg);
        ASSERT_TRUE(result.has_value());
        EXPECT_EQ(result->plaintext, candidate);
        EXPECT_FALSE(std::filesystem::exists(path));
    }
}

TEST(CheckpointTest, RejectsCorruptAndIncompatibleFiles) {
    auto path = checkpoint_path();
    CrackConfig cfg;
    cfg.target_hash = MD5Hasher{}.hash("bb");
    cfg.hash_type = "md5";
    cfg.charset = "ab";
    cfg.max_length = 2;
    cfg.thread_count = 2;
    cfg.bruteforce = true;
    cfg.checkpoint_path = path.string();
    cfg.resume_checkpoint = true;
    ASSERT_TRUE(checkpoint::save(cfg.checkpoint_path, partial(cfg)));

    cfg.charset = "abc";
    auto incompatible = Engine::crack<MD5Hasher, BruteForceAttack>(cfg);
    ASSERT_FALSE(incompatible.has_value());
    EXPECT_EQ(incompatible.error(), CrackError::InvalidConfig);
    cfg.charset = "ab";

    {
        std::ofstream out(path, std::ios::app);
        out << "corruption";
    }
    auto corrupt = Engine::crack<MD5Hasher, BruteForceAttack>(cfg);
    ASSERT_FALSE(corrupt.has_value());
    EXPECT_EQ(corrupt.error(), CrackError::InvalidConfig);
    std::filesystem::remove(path);
}
