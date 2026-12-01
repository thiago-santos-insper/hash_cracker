#pragma once

#include "src/config/Config.hpp"
#include <cstdint>
#include <cmath>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iterator>
#include <optional>
#include <sstream>
#include <string>
#include <vector>

namespace checkpoint {

struct Snapshot {
    std::string target_hash;
    std::string hash_type;
    std::string charset;
    std::string salt;
    std::string salt_position;
    std::size_t max_length = 0;
    unsigned threads = 0;
    double elapsed_seconds = 0;
    std::size_t candidates_tested = 0;
    std::vector<std::size_t> next_indices;
};

inline std::uint64_t checksum(const std::string &text) {
    std::uint64_t value = 14695981039346656037ULL;
    for (unsigned char c : text) {
        value = (value ^ c) * 1099511628211ULL;
    }
    return value;
}

inline std::string encode(const Snapshot &s) {
    std::ostringstream out;
    out << "HCCKPT1\n" << std::quoted(s.target_hash) << '\n'
        << std::quoted(s.hash_type) << '\n' << std::quoted(s.charset) << '\n'
        << std::quoted(s.salt) << '\n' << std::quoted(s.salt_position) << '\n'
        << s.max_length << ' ' << s.threads << ' ' << std::setprecision(17)
        << s.elapsed_seconds << ' ' << s.candidates_tested << '\n';
    for (auto index : s.next_indices) out << index << '\n';
    return out.str();
}

inline bool save(const std::string &path, const Snapshot &s) {
    auto payload = encode(s);
    auto temporary = std::filesystem::path(path + ".tmp");
    {
        std::ofstream out(temporary, std::ios::binary | std::ios::trunc);
        if (!out) return false;
        out << payload << std::hex << checksum(payload) << '\n';
        out.flush();
        out.close();
        if (!out) return false;
    }
    std::error_code error;
    // The temporary file is in the same directory, so rename replaces atomically on POSIX.
    std::filesystem::rename(temporary, path, error);
    return !error;
}

inline std::optional<Snapshot> load(const std::string &path) {
    std::ifstream file(path, std::ios::binary);
    if (!file) return std::nullopt;
    std::string content((std::istreambuf_iterator<char>(file)), std::istreambuf_iterator<char>());
    if (file.bad() || content.empty() || content.back() != '\n') return std::nullopt;
    auto separator = content.rfind('\n', content.size() - 2);
    if (separator == std::string::npos) return std::nullopt;
    auto payload = content.substr(0, separator + 1);
    std::uint64_t stored_checksum = 0;
    std::istringstream checksum_input(content.substr(separator + 1));
    if (!(checksum_input >> std::hex >> stored_checksum) ||
        (checksum_input >> std::ws).peek() != std::char_traits<char>::eof() ||
        stored_checksum != checksum(payload)) return std::nullopt;

    Snapshot s;
    std::istringstream in(payload);
    std::string version;
    if (!std::getline(in, version) || version != "HCCKPT1" ||
        !(in >> std::quoted(s.target_hash) >> std::quoted(s.hash_type) >>
          std::quoted(s.charset) >> std::quoted(s.salt) >>
          std::quoted(s.salt_position) >> s.max_length >> s.threads >> s.elapsed_seconds >>
          s.candidates_tested) || s.threads == 0 || s.threads > 4096 ||
        !std::isfinite(s.elapsed_seconds) || s.elapsed_seconds < 0) return std::nullopt;
    s.next_indices.resize(s.threads);
    for (auto &index : s.next_indices) {
        if (!(in >> index)) return std::nullopt;
    }
    if ((in >> std::ws).peek() != std::char_traits<char>::eof()) return std::nullopt;
    return s;
}

inline bool matches(const Snapshot &s, const CrackConfig &cfg, unsigned threads) {
    return s.target_hash == cfg.target_hash && s.hash_type == cfg.hash_type &&
           s.charset == cfg.charset && s.salt == cfg.salt &&
           s.salt_position == cfg.salt_position && s.max_length == cfg.max_length &&
           s.threads == threads;
}

} // namespace checkpoint
