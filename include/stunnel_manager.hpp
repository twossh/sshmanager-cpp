#pragma once

#include <optional>
#include <string>

namespace sshmanager {

struct StunnelConfig {
    int listen_port{443};
    int ssh_port{22};
};

struct StunnelStatus {
    bool packages_installed{false};
    bool certificate_ready{false};
    bool configured{false};
    bool active{false};
    bool enabled{false};
    std::optional<StunnelConfig> config;
    std::string certificate_subject;
    std::string certificate_not_after;
    std::string certificate_fingerprint;
};

class StunnelManager {
public:
    static const char* managerConfigPath();
    static const char* stunnelConfigPath();
    static const char* certificatePath();
    static const char* privateKeyPath();
    static const char* serviceName();

    static bool validateConfig(const StunnelConfig& config, std::string& error);
    static std::optional<StunnelConfig> loadConfig();
    static StunnelStatus status();

    static int installPackages();
    static int generateSelfSigned(const std::string& identity, int days, std::string& message);
    static int installCertificate(const std::string& certificate_file,
                                  const std::string& private_key_file,
                                  std::string& message);
    static int configure(const StunnelConfig& config, std::string& message);

    static int control(const std::string& action);
    static std::string logs(int lines = 40);
    static std::string certificateInfo();

    // Funcoes puras expostas para testes e auditoria.
    static std::string renderStunnelConfig(const StunnelConfig& config);
    static std::string renderSystemdUnit();
};

} // namespace sshmanager
