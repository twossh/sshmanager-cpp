#include "badvpn_manager.hpp"

#include <cassert>
#include <string>

int main() {
    using sshmanager::BadVPNConfig;
    using sshmanager::BadVPNManager;

    BadVPNConfig good;
    std::string error;
    assert(BadVPNManager::validateConfig(good, error));

    auto badPort = good;
    badPort.port = 443;
    assert(!BadVPNManager::validateConfig(badPort, error));

    auto badClients = good;
    badClients.max_clients = 5000;
    assert(!BadVPNManager::validateConfig(badClients, error));

    auto badLog = good;
    badLog.loglevel = "warning\n--listen-addr 0.0.0.0:1";
    assert(!BadVPNManager::validateConfig(badLog, error));

    const auto unit = BadVPNManager::renderSystemdUnit(good);
    assert(unit.find("127.0.0.1:7300") != std::string::npos);
    assert(unit.find("--max-clients 512") != std::string::npos);
    assert(unit.find("--max-connections-for-client 256") != std::string::npos);
    assert(unit.find("DynamicUser=yes") != std::string::npos);
    assert(unit.find("User=sshmanager-badvpn") != std::string::npos);
    assert(unit.find("CapabilityBoundingSet=\n") != std::string::npos);
    assert(unit.find("0.0.0.0") == std::string::npos);

    const auto config = BadVPNManager::renderManagerConfig(good);
    assert(config.find("source_commit=d0f9183af394648e482789765e8b9d96dfa76501") != std::string::npos);

    return 0;
}
