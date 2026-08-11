#include "user_manager.hpp"
#include "process.hpp"
#include <chrono>
#include <iomanip>
#include <pwd.h>
#include <regex>
#include <shadow.h>
#include <sstream>
#include <sys/types.h>
#include <utmpx.h>
#include <unistd.h>
#include <unordered_map>

namespace sshmanager {
namespace {
std::unordered_map<std::string, int> onlineCounts() {
    std::unordered_map<std::string, int> counts;
    ::setutxent();
    while (const auto* u = ::getutxent()) {
        if (u->ut_type != USER_PROCESS) continue;
        const std::string username = u->ut_user;
        if (!username.empty()) ++counts[username];
    }
    ::endutxent();
    return counts;
}
std::string expiryText(long days) {
    if (days <= 0) return "sem limite";
    using namespace std::chrono;
    const sys_days d = sys_days{1970y/January/1} + std::chrono::days{days};
    const year_month_day ymd{d};
    std::ostringstream out;
    out << std::setfill('0') << std::setw(4) << int(ymd.year()) << '-' << std::setw(2) << unsigned(ymd.month()) << '-' << std::setw(2) << unsigned(ymd.day());
    return out.str();
}
bool privileged() { return ::geteuid() == 0; }
}

std::vector<LocalUser> UserManager::listUsers() {
    std::vector<LocalUser> users;
    const auto sessions = onlineCounts();
    ::setpwent();
    while (const passwd* pw = ::getpwent()) {
        if (!(pw->pw_uid == 0 || (pw->pw_uid >= 1000 && pw->pw_uid < 60000))) continue;
        LocalUser u;
        u.username = pw->pw_name ? pw->pw_name : "";
        u.uid = pw->pw_uid;
        u.home = pw->pw_dir ? pw->pw_dir : "";
        u.shell = pw->pw_shell ? pw->pw_shell : "";
        if (privileged()) {
            if (const spwd* sp = ::getspnam(u.username.c_str())) {
                const std::string hash = sp->sp_pwdp ? sp->sp_pwdp : "";
                u.locked = !hash.empty() && (hash.front() == '!' || hash.front() == '*');
                u.expires = expiryText(sp->sp_expire);
            }
        }
        if (u.expires.empty()) u.expires = "desconhecida";
        if (const auto it = sessions.find(u.username); it != sessions.end()) u.online_sessions = it->second;
        users.push_back(std::move(u));
    }
    ::endpwent();
    return users;
}

bool UserManager::validateUsername(const std::string& username) {
    static const std::regex re(R"(^[a-z_][a-z0-9_-]{0,31}$)");
    return std::regex_match(username, re);
}

bool UserManager::validateDate(const std::string& date) {
    if (date.empty()) return true;
    static const std::regex re(R"(^([0-9]{4})-([0-9]{2})-([0-9]{2})$)");
    std::smatch m;
    if (!std::regex_match(date, m, re)) return false;
    const int y = std::stoi(m[1]), mo = std::stoi(m[2]), d = std::stoi(m[3]);
    const std::chrono::year_month_day ymd{std::chrono::year{y}, std::chrono::month{static_cast<unsigned>(mo)}, std::chrono::day{static_cast<unsigned>(d)}};
    return ymd.ok();
}

bool UserManager::validatePasswordInput(const std::string& password) {
    if (password.empty() || password.size() > 1024) return false;
    return password.find(':') == std::string::npos &&
           password.find('\n') == std::string::npos &&
           password.find('\r') == std::string::npos &&
           password.find('\0') == std::string::npos;
}

bool UserManager::exists(const std::string& username) { return ::getpwnam(username.c_str()) != nullptr; }

int UserManager::createUser(const std::string& username, const std::string& password, const std::string& expiry) {
    if (!privileged() || !validateUsername(username) || !validatePasswordInput(password) || !validateDate(expiry) || exists(username)) return 2;
    std::vector<std::string> args{"useradd", "-m", "-s", "/bin/bash"};
    if (!expiry.empty()) { args.push_back("-e"); args.push_back(expiry); }
    args.push_back(username);
    int rc = process::run(args);
    if (rc != 0) return rc;
    rc = process::runWithInput({"chpasswd"}, username + ":" + password + "\n");
    if (rc != 0) { process::run({"userdel", "-r", username}); return rc; }
    return 0;
}

int UserManager::removeUser(const std::string& username) {
    if (!privileged() || username == "root" || !validateUsername(username)) return 2;
    return process::run({"userdel", "-r", username});
}
int UserManager::changePassword(const std::string& username, const std::string& password) {
    if (!privileged() || !validateUsername(username) || !validatePasswordInput(password) || !exists(username)) return 2;
    return process::runWithInput({"chpasswd"}, username + ":" + password + "\n");
}
int UserManager::setExpiry(const std::string& username, const std::string& expiry) {
    if (!privileged() || !validateUsername(username) || !validateDate(expiry) || !exists(username)) return 2;
    return process::run({"chage", "-E", expiry.empty() ? "-1" : expiry, username});
}
int UserManager::lockUser(const std::string& username) {
    if (!privileged() || username == "root" || !validateUsername(username) || !exists(username)) return 2;
    return process::run({"usermod", "-L", username});
}
int UserManager::unlockUser(const std::string& username) {
    if (!privileged() || !validateUsername(username) || !exists(username)) return 2;
    return process::run({"usermod", "-U", username});
}
}
