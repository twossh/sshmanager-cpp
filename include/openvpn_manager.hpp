#pragma once

#include <optional>
#include <string>
#include <vector>

namespace sshmanager {

struct OpenVPNConfig {
    std::string endpoint;
    int port{1194};
    std::string protocol{"udp"};
    std::string network{"10.8.0.0"};
    std::string netmask{"255.255.255.0"};
};

struct OpenVPNClientInfo {
    std::string name;
    std::string profile_path;
};

struct OpenVPNStatus {
    bool packages_installed{false};
    bool pki_ready{false};
    bool configured{false};
    bool active{false};
    bool enabled{false};
    std::optional<OpenVPNConfig> config;
    std::size_t clients{0};
};

class OpenVPNManager {
public:
    static const char* managerConfigPath();
    static const char* serverConfigPath();
    static const char* pkiPath();
    static const char* clientsPath();
    static const char* serviceName();

    static bool validateConfig(const OpenVPNConfig& config, std::string& error);
    static bool validateClientName(const std::string& name, std::string& error);
    static std::optional<OpenVPNConfig> loadConfig();
    static OpenVPNStatus status();

    static int installPackages();
    static int initialize(const OpenVPNConfig& config, std::string& message);
    static int createClient(const std::string& name, std::string& message);
    static int revokeClient(const std::string& name, std::string& message);
    static std::vector<OpenVPNClientInfo> listClients();
    static std::string profilePath(const std::string& name);

    static int control(const std::string& action);
    static std::string logs(int lines = 40);

    // Funcoes puras expostas para testes e auditoria.
    static std::string renderServerConfig(const OpenVPNConfig& config);
    static std::string renderEasyRSAVars();
    static std::string renderClientProfile(const OpenVPNConfig& config,
                                           const std::string& client_name,
                                           const std::string& ca,
                                           const std::string& cert,
                                           const std::string& key,
                                           const std::string& tls_crypt);
};

} // namespace sshmanager
