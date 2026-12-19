// SYNTHETIC, harmless public-API checks for the v0.2 offline pilot.
// These checks are recorded source data only; the offline test suite does not
// compile or run this program.
#include "example.hpp"

#include <algorithm>
#include <iostream>
#include <vector>

int main() {
    using namespace rtc_synthetic;
    if (normalize_label("  Hello World ") != "helloworld") {
        return 1;
    }
    if (add(2, 3) != 5 || add(2147483647, 1) != 0) {
        return 2;
    }
    if (checksum("pilot") != checksum("pilot") || checksum("") == "") {
        return 3;
    }
    const SandboxLabel label = format_codec("Pilot_01");
    if (label.name != "pilot_01" || label.length != label.name.size()) {
        return 4;
    }
    if (trim_label("  padded  ") != "padded") {
        return 5;
    }
    if (retry_policy(-4) != 1 || retry_policy(9) != 5) {
        return 6;
    }
    const std::vector<int> merged = merge_flags({3, 1, 3}, {2, 1});
    if (merged != std::vector<int>({1, 2, 3})) {
        return 7;
    }
    if (parse_label("") != "empty" || parse_label("A B") != "ab") {
        return 8;
    }
    std::cout << "synthetic example checks passed\n";
    return 0;
}
