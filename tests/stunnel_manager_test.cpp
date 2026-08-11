#include "stunnel_manager.hpp"

#include <cassert>
#include <string>

int main() {
    using sshmanager::StunnelConfig;
    using sshmanager::StunnelManager;

    StunnelConfig good;
    std::string error;
    assert(StunnelManager::validateConfig(good, error));

    StunnelConfig badPort = good;
    badPort.listen_port = 70000;
    assert(!StunnelManager::validateConfig(badPort, error));

    StunnelConfig samePort = good;
    samePort.listen_port = 22;
    samePort.ssh_port = 22;
    assert(!StunnelManager::validateConfig(samePort, error));

    const auto config = StunnelManager::renderStunnelConfig(good);
    assert(config.find("accept = 0.0.0.0:443") != std::string::npos);
    assert(config.find("connect = 127.0.0.1:22") != std::string::npos);
    assert(config.find("sslVersionMin = TLSv1.2") != std::string::npos);
    assert(config.find("connect = 0.0.0.0") == std::string::npos);

    const auto unit = StunnelManager::renderSystemdUnit();
    assert(unit.find("User=sshmanager-stunnel") != std::string::npos);
    assert(unit.find("AmbientCapabilities=CAP_NET_BIND_SERVICE") != std::string::npos);
    assert(unit.find("NoNewPrivileges=true") != std::string::npos);
    assert(unit.find("ProtectSystem=strict") != std::string::npos);

    return 0;
}
