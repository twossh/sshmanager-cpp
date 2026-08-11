#include "system_info.hpp"

#include <cassert>

int main() {
    using namespace sshmanager;
    assert(formatBytes(0) == "0 B");
    assert(formatBytes(1024) == "1.0 KiB");
    assert(formatBytes(1024ULL * 1024ULL) == "1.0 MiB");
    assert(formatUptime(-1) == "0m");
    assert(formatUptime(60) == "1m");
    assert(formatUptime(3660) == "1h 1m");
    assert(formatUptime(90060) == "1d 1h 1m");
    return 0;
}
