#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace sshmanager {

struct BackupInfo {
    std::string path;
    std::uintmax_t size{0};
    bool checksum_present{false};
};

class BackupManager {
public:
    static const char* backupDirectory();
    static bool validateLabel(const std::string& label);
    static bool isSafeArchiveEntry(const std::string& entry);
    static std::vector<BackupInfo> list();

    static int create(const std::string& label,
                      std::string& archive_path,
                      std::string& message);
    static int verify(const std::string& archive_path,
                      std::string& message);
    static int restore(const std::string& archive_path,
                       std::string& message);
};

} // namespace sshmanager
