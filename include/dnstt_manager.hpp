#pragma once

#include <optional>
#include <string>

namespace sshmanager {

struct DNSTTConfig {
    std::string domain;
    int udp_port{5300};
    int ssh_port{22};
    int mtu{1232};
};

struct DNSTTStatus {
    bool installed{false};
    bool keys_ready{false};
    bool configured{false};
    bool unit_installed{false};
    bool active{false};
    bool enabled{false};
    std::optional<DNSTTConfig> config;
    std::string public_key;
};

class DNSTTManager {
public:
    static const char* configPath();
    static const char* unitPath();
    static const char* privateKeyPath();
    static const char* publicKeyPath();

    static bool validateConfig(const DNSTTConfig& config, std::string& error);
    static std::optional<DNSTTConfig> loadConfig();
    static DNSTTStatus status();

    static int installComponent();
    static int configure(const DNSTTConfig& config, std::string& message);
    static int regenerateKeys(std::string& message);
    static int control(const std::string& action);
    static std::string logs(int lines = 40);
    static std::string publicKey();

    // Exposto para teste unitario e auditoria do unit file gerado.
    static std::string renderUnit(const DNSTTConfig& config);
};

} // namespace sshmanager
