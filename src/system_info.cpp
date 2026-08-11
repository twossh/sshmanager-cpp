#include "system_info.hpp"

#include <fstream>
#include <sstream>
#include <string>
#include <sys/statvfs.h>
#include <sys/sysinfo.h>
#include <sys/utsname.h>
#include <unistd.h>

namespace sshmanager {
namespace {

std::string trimQuotes(std::string value) {
    const auto first = value.find_first_not_of(" \t\r\n\"");
    if (first == std::string::npos) return {};
    const auto last = value.find_last_not_of(" \t\r\n\"");
    return value.substr(first, last - first + 1);
}

std::string osPrettyName() {
    std::ifstream in("/etc/os-release");
    std::string line;
    while (std::getline(in, line)) {
        if (line.rfind("PRETTY_NAME=", 0) == 0) return trimQuotes(line.substr(12));
    }
    return "Linux";
}

std::string cpuModel() {
    std::ifstream in("/proc/cpuinfo");
    std::string line;
    while (std::getline(in, line)) {
        const auto pos = line.find(':');
        if (pos != std::string::npos &&
            (line.rfind("model name", 0) == 0 || line.rfind("Hardware", 0) == 0)) {
            return trimQuotes(line.substr(pos + 1));
        }
    }
    return "desconhecida";
}

bool memoryFromProc(unsigned long long& total, unsigned long long& used) {
    std::ifstream in("/proc/meminfo");
    if (!in) return false;

    unsigned long long total_kib = 0;
    unsigned long long available_kib = 0;
    std::string key;
    unsigned long long value = 0;
    std::string unit;
    while (in >> key >> value >> unit) {
        if (key == "MemTotal:") total_kib = value;
        else if (key == "MemAvailable:") available_kib = value;
        if (total_kib != 0 && available_kib != 0) break;
    }

    if (total_kib == 0 || available_kib > total_kib) return false;
    total = total_kib * 1024ULL;
    used = (total_kib - available_kib) * 1024ULL;
    return true;
}

} // namespace

SystemInfo collectSystemInfo() {
    SystemInfo info;

    char host[256]{};
    if (::gethostname(host, sizeof(host) - 1) == 0) info.hostname = host;
    info.os = osPrettyName();

    struct utsname un{};
    if (::uname(&un) == 0) {
        info.kernel = un.release;
        info.architecture = un.machine;
    }

    info.cpu_model = cpuModel();
    const long cores = ::sysconf(_SC_NPROCESSORS_ONLN);
    info.cpu_cores = cores > 0 ? static_cast<int>(cores) : 0;

    double loads[3]{};
    if (::getloadavg(loads, 3) == 3) {
        info.load1 = loads[0];
        info.load5 = loads[1];
        info.load15 = loads[2];
    }

    struct sysinfo si{};
    if (::sysinfo(&si) == 0) {
        info.uptime_seconds = si.uptime;
        if (!memoryFromProc(info.memory_total, info.memory_used)) {
            const auto unit = static_cast<unsigned long long>(si.mem_unit);
            info.memory_total = static_cast<unsigned long long>(si.totalram) * unit;
            const auto free_mem = static_cast<unsigned long long>(si.freeram + si.bufferram) * unit;
            info.memory_used = info.memory_total > free_mem ? info.memory_total - free_mem : 0;
        }
    }

    struct statvfs fs{};
    if (::statvfs("/", &fs) == 0) {
        info.disk_total = static_cast<unsigned long long>(fs.f_blocks) * fs.f_frsize;
        const auto free_space = static_cast<unsigned long long>(fs.f_bfree) * fs.f_frsize;
        info.disk_used = info.disk_total > free_space ? info.disk_total - free_space : 0;
    }

    return info;
}

std::string formatBytes(unsigned long long bytes) {
    static const char* units[] = {"B", "KiB", "MiB", "GiB", "TiB"};
    double value = static_cast<double>(bytes);
    int unit = 0;
    while (value >= 1024.0 && unit < 4) {
        value /= 1024.0;
        ++unit;
    }
    std::ostringstream out;
    out.setf(std::ios::fixed);
    out.precision(unit == 0 ? 0 : 1);
    out << value << ' ' << units[unit];
    return out.str();
}

std::string formatUptime(long long seconds) {
    if (seconds < 0) seconds = 0;
    const auto days = seconds / 86400;
    seconds %= 86400;
    const auto hours = seconds / 3600;
    seconds %= 3600;
    const auto minutes = seconds / 60;

    std::ostringstream out;
    if (days) out << days << "d ";
    if (days || hours) out << hours << "h ";
    out << minutes << "m";
    return out.str();
}

} // namespace sshmanager
