#pragma once

#include <filesystem>
#include <string>
#include <sys/types.h>

namespace sshmanager::util {

[[nodiscard]] std::string trim(std::string value);
[[nodiscard]] std::string lower(std::string value);
[[nodiscard]] std::string timestamp();
[[nodiscard]] bool ensureDirectory(const std::filesystem::path& path, mode_t mode);
[[nodiscard]] std::string readFile(const std::filesystem::path& path);
[[nodiscard]] bool writeFileAtomic(const std::filesystem::path& path,
                                   const std::string& content,
                                   mode_t mode);
[[nodiscard]] bool restoreFile(const std::filesystem::path& target,
                               const std::filesystem::path& backup,
                               bool existed_before);
[[nodiscard]] bool backupFile(const std::filesystem::path& source,
                              const std::filesystem::path& backup);

} // namespace sshmanager::util
