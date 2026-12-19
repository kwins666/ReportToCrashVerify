// SYNTHETIC, harmless implementation for the v0.2 offline pilot.
// No real vulnerability is present or implied. The functions below only
// manipulate fixed-size, caller-owned standard library values with bounds
// checks. The offline CLI never builds or executes this file.
#include "example.hpp"

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <limits>
#include <sstream>

namespace rtc_synthetic {

std::string normalize_label(std::string_view raw) {
    std::string result;
    result.reserve(raw.size());
    for (unsigned char ch : raw) {
        if (std::isalnum(ch) != 0 || ch == '_' || ch == '-') {
            result.push_back(static_cast<char>(std::tolower(ch)));
        }
    }
    if (result.empty()) {
        return "unnamed";
    }
    return result;
}

int add(int left, int right) {
    const auto wide = static_cast<std::int64_t>(left)
        + static_cast<std::int64_t>(right);
    if (wide > std::numeric_limits<int>::max()
            || wide < std::numeric_limits<int>::min()) {
        return 0;
    }
    return static_cast<int>(wide);
}

std::string checksum(std::string_view bytes) {
    std::uint32_t value = 2166136261u;
    for (unsigned char ch : bytes) {
        value ^= ch;
        value *= 16777619u;
    }
    std::ostringstream out;
    out << std::hex << value;
    return out.str();
}

SandboxLabel format_codec(std::string_view raw) {
    SandboxLabel result;
    result.name = normalize_label(raw);
    result.length = result.name.size();
    return result;
}

std::string trim_label(std::string_view raw) {
    std::size_t begin = 0;
    std::size_t end = raw.size();
    while (begin < end && std::isspace(static_cast<unsigned char>(raw[begin]))) {
        ++begin;
    }
    while (end > begin
            && std::isspace(static_cast<unsigned char>(raw[end - 1]))) {
        --end;
    }
    return std::string(raw.substr(begin, end - begin));
}

int retry_policy(int configured_attempts) {
    if (configured_attempts < 1) {
        return 1;
    }
    return std::min(configured_attempts, 5);
}

std::vector<int> merge_flags(const std::vector<int>& left,
                             const std::vector<int>& right) {
    std::vector<int> merged = left;
    merged.insert(merged.end(), right.begin(), right.end());
    std::sort(merged.begin(), merged.end());
    merged.erase(std::unique(merged.begin(), merged.end()), merged.end());
    return merged;
}

std::string parse_label(std::string_view raw) {
    if (raw.empty()) {
        return "empty";
    }
    return normalize_label(raw);
}

}  // namespace rtc_synthetic
