#pragma once

#include <optional>
#include <string>

namespace sshmanager {

struct BadVPNConfig {
    int port{7300};
    int max_clients{512};
    int max_connections_per_client{256};
    std::string loglevel{"warning"};
};

struct BadVPNStatus {
    bool installed{false};
    bool configured{false};
    bool active{false};
    bool enabled{false};
    std::optional<BadVPNConfig> config;
};

class BadVPNManager {
public:
    static const char* binaryPath();
    static const char* managerConfigPath();
    static const char* unitPath();
    static const char* serviceName();
    static const char* sourceCommit();

    static bool validateConfig(const BadVPNConfig& config, std::string& error);
    static std::optional<BadVPNConfig> loadConfig();
    static BadVPNStatus status();

    static int installOrUpdate(std::string& message);
    static int configure(const BadVPNConfig& config, std::string& message);
    static int control(const std::string& action);
    static std::string logs(int lines = 40);

    // Funcoes puras para testes/auditoria.
    static std::string renderManagerConfig(const BadVPNConfig& config);
    static std::string renderSystemdUnit(const BadVPNConfig& config);
};

} // namespace sshmanager
