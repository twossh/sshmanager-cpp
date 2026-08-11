#pragma once
#include <string>

namespace sshmanager {
struct SSHDSettings {
    int port{22};
    std::string password_authentication{"yes"};
    std::string permit_root_login{"prohibit-password"};
    int max_sessions{10};
    std::string max_startups{"10:30:100"};
};
class SSHDManager {
public:
    static bool serviceActive();
    static SSHDSettings effectiveSettings();
    static bool validateSettings(const SSHDSettings& settings);
    static int validate();
    static int restart();
    static int reload();
    static int apply(const SSHDSettings& settings, std::string& message);
    static const char* dropInPath();
};
}
