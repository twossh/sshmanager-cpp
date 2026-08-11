#include "dnstt_manager.hpp"

#include <iostream>
#include <string>

int main() {
    using sshmanager::DNSTTConfig;
    using sshmanager::DNSTTManager;

    std::string error;
    DNSTTConfig good{"t.example.com", 5300, 22, 1232};
    if (!DNSTTManager::validateConfig(good, error)) {
        std::cerr << "good config rejected: " << error << '\n';
        return 1;
    }

    DNSTTConfig badDomain{"bad domain", 5300, 22, 1232};
    if (DNSTTManager::validateConfig(badDomain, error)) return 2;

    DNSTTConfig badPort{"t.example.com", 70000, 22, 1232};
    if (DNSTTManager::validateConfig(badPort, error)) return 3;

    DNSTTConfig badMtu{"t.example.com", 5300, 22, 400};
    if (DNSTTManager::validateConfig(badMtu, error)) return 4;

    const auto unit = DNSTTManager::renderUnit(good);
    if (unit.find("ExecStart=/usr/local/bin/dnstt-server -udp :5300 -mtu 1232") == std::string::npos) return 5;
    if (unit.find("t.example.com 127.0.0.1:22") == std::string::npos) return 6;
    if (unit.find("User=sshmanager-dnstt") == std::string::npos) return 7;
    if (unit.find("CAP_NET_BIND_SERVICE") == std::string::npos) return 8;
    if (unit.find("bash -c") != std::string::npos || unit.find("sh -c") != std::string::npos) return 9;

    return 0;
}
