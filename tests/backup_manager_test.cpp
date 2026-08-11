#include "backup_manager.hpp"

#include <cassert>
#include <string>

int main() {
    using sshmanager::BackupManager;

    assert(BackupManager::validateLabel(""));
    assert(BackupManager::validateLabel("antes-upgrade_01.2"));
    assert(!BackupManager::validateLabel("com espaco"));
    assert(!BackupManager::validateLabel("../escape"));
    assert(!BackupManager::validateLabel(std::string(33, 'a')));

    assert(BackupManager::isSafeArchiveEntry("manifest.txt"));
    assert(BackupManager::isSafeArchiveEntry("metadata/"));
    assert(BackupManager::isSafeArchiveEntry("payload/etc/sshmanager/"));
    assert(BackupManager::isSafeArchiveEntry("payload/etc/sshmanager/openvpn/manager.conf"));
    assert(BackupManager::isSafeArchiveEntry("./metadata/users.tsv"));
    assert(!BackupManager::isSafeArchiveEntry("/etc/shadow"));
    assert(!BackupManager::isSafeArchiveEntry("payload/../../etc/shadow"));
    assert(!BackupManager::isSafeArchiveEntry("payload\\..\\etc\\shadow"));

    return 0;
}
