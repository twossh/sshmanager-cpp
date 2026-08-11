#include "common.hpp"

#include <algorithm>
#include <cctype>
#include <chrono>
#include <ctime>
#include <fstream>
#include <iomanip>
#include <sstream>
#include <system_error>

#include <sys/stat.h>
#include <unistd.h>

namespace sshmanager::util {

std::string trim(std::string value) {
    const auto first = value.find_first_not_of(" \t\r\n");
    if (first == std::string::npos) return {};
    const auto last = value.find_last_not_of(" \t\r\n");
    return value.substr(first, last - first + 1);
}

std::string lower(std::string value) {
    std::transform(value.begin(), value.end(), value.begin(), [](unsigned char c) {
        return static_cast<char>(std::tolower(c));
    });
    return value;
}

std::string timestamp() {
    const auto now = std::chrono::system_clock::now();
    const auto t = std::chrono::system_clock::to_time_t(now);
    const auto micros = std::chrono::duration_cast<std::chrono::microseconds>(now.time_since_epoch()).count() % 1000000;
    std::tm tm{};
    localtime_r(&t, &tm);
    std::ostringstream out;
    out << std::put_time(&tm, "%Y%m%d-%H%M%S") << '-' << std::setw(6) << std::setfill('0') << micros;
    return out.str();
}

bool ensureDirectory(const std::filesystem::path& path, mode_t mode) {
    std::error_code ec;
    std::filesystem::create_directories(path, ec);
    if (ec) return false;
    return ::chmod(path.c_str(), mode) == 0;
}

std::string readFile(const std::filesystem::path& path) {
    std::ifstream in(path, std::ios::binary);
    if (!in) return {};
    std::ostringstream out;
    out << in.rdbuf();
    return out.str();
}

bool writeFileAtomic(const std::filesystem::path& path,
                     const std::string& content,
                     mode_t mode) {
    std::error_code ec;
    if (!path.parent_path().empty()) {
        std::filesystem::create_directories(path.parent_path(), ec);
        if (ec) return false;
    }

    const auto temp = path.string() + ".tmp." + std::to_string(::getpid());
    {
        std::ofstream out(temp, std::ios::binary | std::ios::trunc);
        if (!out) return false;
        out << content;
        out.flush();
        if (!out) {
            std::filesystem::remove(temp, ec);
            return false;
        }
    }

    if (::chmod(temp.c_str(), mode) != 0) {
        std::filesystem::remove(temp, ec);
        return false;
    }

    std::filesystem::rename(temp, path, ec);
    if (ec) {
        std::filesystem::remove(temp, ec);
        return false;
    }
    return true;
}

bool restoreFile(const std::filesystem::path& target,
                 const std::filesystem::path& backup,
                 bool existed_before) {
    std::error_code ec;
    if (existed_before) {
        std::filesystem::copy_file(backup, target,
                                   std::filesystem::copy_options::overwrite_existing,
                                   ec);
        return !ec;
    }
    std::filesystem::remove(target, ec);
    return !ec;
}

bool backupFile(const std::filesystem::path& source,
                const std::filesystem::path& backup) {
    std::error_code ec;
    if (!std::filesystem::exists(source, ec)) return !ec;
    if (ec) return false;
    if (!backup.parent_path().empty() && !ensureDirectory(backup.parent_path(), 0700)) return false;
    std::filesystem::copy_file(source, backup,
                               std::filesystem::copy_options::overwrite_existing,
                               ec);
    return !ec;
}

} // namespace sshmanager::util
