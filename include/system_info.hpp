#pragma once
#include <string>

namespace sshmanager {
struct SystemInfo {
    std::string hostname;
    std::string os;
    std::string kernel;
    std::string architecture;
    std::string cpu_model;
    int cpu_cores{0};
    double load1{0};
    double load5{0};
    double load15{0};
    unsigned long long memory_total{0};
    unsigned long long memory_used{0};
    unsigned long long disk_total{0};
    unsigned long long disk_used{0};
    long long uptime_seconds{0};
};
SystemInfo collectSystemInfo();
std::string formatBytes(unsigned long long bytes);
std::string formatUptime(long long seconds);
}
