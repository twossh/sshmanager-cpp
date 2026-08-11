#include "sshd_manager.hpp"

#include <cassert>

int main() {
    using sshmanager::SSHDManager;
    using sshmanager::SSHDSettings;

    SSHDSettings settings;
    assert(SSHDManager::validateSettings(settings));

    settings.port = 0;
    assert(!SSHDManager::validateSettings(settings));
    settings.port = 22;

    settings.max_sessions = 0;
    assert(!SSHDManager::validateSettings(settings));
    settings.max_sessions = 10;

    settings.max_startups = "10:30:100";
    assert(SSHDManager::validateSettings(settings));
    settings.max_startups = "10:101:100";
    assert(!SSHDManager::validateSettings(settings));
    settings.max_startups = "100:30:10";
    assert(!SSHDManager::validateSettings(settings));
    settings.max_startups = "abc";
    assert(!SSHDManager::validateSettings(settings));

    settings.max_startups = "50";
    assert(SSHDManager::validateSettings(settings));

    settings.permit_root_login = "maybe";
    assert(!SSHDManager::validateSettings(settings));

    return 0;
}
