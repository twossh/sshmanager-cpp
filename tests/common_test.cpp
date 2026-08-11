#include "common.hpp"

#include <cassert>
#include <filesystem>
#include <string>
#include <unistd.h>

int main() {
    using namespace sshmanager;

    assert(util::trim("  teste \n") == "teste");
    assert(util::lower("AbC-123") == "abc-123");
    assert(!util::timestamp().empty());

    const auto base = std::filesystem::temp_directory_path() /
        ("sshmanager-common-test-" + std::to_string(::getpid()));
    const auto file = base / "config.txt";
    const auto backup = base / "backup.txt";

    assert(util::writeFileAtomic(file, "primeiro\n", 0600));
    assert(util::readFile(file) == "primeiro\n");
    assert(util::backupFile(file, backup));
    assert(util::writeFileAtomic(file, "segundo\n", 0600));
    assert(util::restoreFile(file, backup, true));
    assert(util::readFile(file) == "primeiro\n");

    assert(util::restoreFile(file, backup, false));
    assert(!std::filesystem::exists(file));

    std::error_code ec;
    std::filesystem::remove_all(base, ec);
    return 0;
}
