#pragma once
#include <string>
#include <vector>

namespace sshmanager {
struct LocalUser {
    std::string username;
    unsigned int uid{0};
    std::string home;
    std::string shell;
    bool locked{false};
    std::string expires;
    int online_sessions{0};
};

class UserManager {
public:
    static std::vector<LocalUser> listUsers();
    static bool validateUsername(const std::string& username);
    static bool validateDate(const std::string& date);
    static bool validatePasswordInput(const std::string& password);
    static int createUser(const std::string& username, const std::string& password, const std::string& expiry);
    static int removeUser(const std::string& username);
    static int changePassword(const std::string& username, const std::string& password);
    static int setExpiry(const std::string& username, const std::string& expiry);
    static int lockUser(const std::string& username);
    static int unlockUser(const std::string& username);
    static bool exists(const std::string& username);
};
}
