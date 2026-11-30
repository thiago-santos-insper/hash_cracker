#include "src/core/BatchEngine.hpp"
#include "src/hash/MD5Hasher.hpp"
#include "src/hash/EVPHasher.hpp"
#include <chrono>
#include <filesystem>
#include <fstream>
#include <gtest/gtest.h>

namespace {
std::filesystem::path target_file() {
    return std::filesystem::temp_directory_path() /
           ("hashcracker_batch_" +
            std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()) +
            ".txt");
}
} // namespace

TEST(BatchTest, ReportsFoundMissingInvalidAndDuplicateLines) {
    auto path = target_file();
    {
        std::ofstream out(path);
        out << "5f4dcc3b5aa765d61d8327deb882cf99\n"; // password
        out << "5F4DCC3B5AA765D61D8327DEB882CF99\n"; // same target, upper case
        out << "900150983cd24fb0d6963f7d28e17f72\n"; // abc: absent
        out << "invalid\n";
    }
    CrackConfig cfg;
    cfg.wordlist_path = "tests/data/small_wordlist.txt";
    cfg.thread_count = 2;
    testing::internal::CaptureStdout();
    int status = batch::run<MD5Hasher, DictionaryAttack>(cfg, path.string());
    auto output = testing::internal::GetCapturedStdout();
    std::filesystem::remove(path);

    EXPECT_EQ(status, 1);
    EXPECT_NE(output.find("line 1: FOUND"), std::string::npos);
    EXPECT_NE(output.find("line 2: FOUND"), std::string::npos);
    EXPECT_NE(output.find("line 3: NOT FOUND"), std::string::npos);
    EXPECT_NE(output.find("line 4: INVALID"), std::string::npos);
    EXPECT_NE(output.find("Candidates tested: 10"), std::string::npos);
}

TEST(BatchTest, UsesExplicitSHA3Algorithm) {
    auto path = target_file();
    {
        std::ofstream out(path);
        out << "c0067d4af4e87f00dbac63b6156828237059172d1bbeac67427345d6a9fda484\n";
    }
    CrackConfig cfg;
    cfg.wordlist_path = "tests/data/small_wordlist.txt";
    cfg.thread_count = 2;
    testing::internal::CaptureStdout();
    int status = batch::run<SHA3_256Hasher, DictionaryAttack>(cfg, path.string());
    auto output = testing::internal::GetCapturedStdout();
    std::filesystem::remove(path);

    EXPECT_EQ(status, 0);
    EXPECT_NE(output.find("FOUND"), std::string::npos);
    EXPECT_NE(output.find("-> password"), std::string::npos);
}
