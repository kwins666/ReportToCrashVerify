// SYNTHETIC, harmless example for the Report-to-Crash-Verify v0.2 pilot.
// It intentionally contains no real vulnerability and is not based on any
// real product. All strings, labels, and numbers are fabricated test data.
#pragma once

#include <cstddef>
#include <string>
#include <string_view>
#include <vector>

namespace rtc_synthetic {

struct SandboxLabel {
    std::string name;
    std::size_t length = 0;
};

// Deterministic helper functions with explicit bounds checks. The synthetic
// report claims below describe them only as inert review exercises.
std::string normalize_label(std::string_view raw);
int add(int left, int right);
std::string checksum(std::string_view bytes);
SandboxLabel format_codec(std::string_view raw);
std::string trim_label(std::string_view raw);
int retry_policy(int configured_attempts);
std::vector<int> merge_flags(const std::vector<int>& left,
                             const std::vector<int>& right);
std::string parse_label(std::string_view raw);

}  // namespace rtc_synthetic
