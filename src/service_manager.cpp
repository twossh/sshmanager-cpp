#include "service_manager.hpp"
#include "process.hpp"
#include <algorithm>
#include <filesystem>
#include <unistd.h>

namespace sshmanager {
namespace {
struct Def { const char* id; const char* label; const char* unit; const char* binary; };
constexpr Def defs[] = {
    {"ssh", "OpenSSH", "ssh", "/usr/sbin/sshd"},
    {"openvpn", "OpenVPN", "openvpn-server@server", "/usr/sbin/openvpn"},
    {"stunnel", "SSL/TLS (stunnel)", "sshmanager-stunnel", "/usr/bin/stunnel4"},
    {"dnstt", "SlowDNS (dnstt)", "sshmanager-dnstt", "/usr/local/bin/dnstt-server"},
    {"badvpn", "BadVPN UDPGW", "sshmanager-badvpn", "/usr/local/bin/badvpn-udpgw"}
};
const Def* findDef(const std::string& id) {
    for (const auto& d : defs) if (id == d.id) return &d;
    return nullptr;
}
}

std::vector<ServiceInfo> ServiceManager::all() {
    std::vector<ServiceInfo> out;
    for (const auto& d : defs) {
        ServiceInfo s{d.id, d.label, d.unit};
        s.installed = std::filesystem::exists(d.binary) || process::runCapture({"systemctl", "cat", d.unit}).exit_code == 0;
        s.active = process::runCapture({"systemctl", "is-active", "--quiet", d.unit}).exit_code == 0;
        s.enabled = process::runCapture({"systemctl", "is-enabled", "--quiet", d.unit}).exit_code == 0;
        out.push_back(std::move(s));
    }
    return out;
}

int ServiceManager::control(const std::string& id, const std::string& action) {
    const auto* d = findDef(id);
    if (::geteuid() != 0 || !d ||
        (action != "start" && action != "stop" && action != "restart" && action != "enable" && action != "disable")) return 2;
    return process::run({"systemctl", action, d->unit});
}

int ServiceManager::installComponent(const std::string& id) {
    if (::geteuid() != 0) return 2;
    const auto runInstaller = [](const std::string& installed, const std::string& local) {
        if (std::filesystem::exists(installed)) return process::run({"bash", installed});
        if (std::filesystem::exists(local)) return process::run({"bash", local});
        return 127;
    };
    if (id == "badvpn") return runInstaller("/usr/local/lib/sshmanager/install-badvpn.sh", "extras/install-badvpn.sh");
    if (id == "dnstt") return runInstaller("/usr/local/lib/sshmanager/install-dnstt.sh", "extras/install-dnstt.sh");
    if (id == "openvpn") {
        if (process::run({"apt-get", "update"}) != 0) return 3;
        if (process::run({"apt-get", "install", "-y", "openvpn", "openssl", "ca-certificates", "curl", "tar"}) != 0) return 4;
        return runInstaller("/usr/local/lib/sshmanager/install-easyrsa.sh", "extras/install-easyrsa.sh");
    }
    if (id == "stunnel") return process::run({"apt-get", "install", "-y", "stunnel4", "openssl"});
    return 2;
}

std::string ServiceManager::logs(const std::string& id, int lines) {
    const auto* d = findDef(id);
    if (!d) return "Servico desconhecido.\n";
    lines = std::clamp(lines, 1, 200);
    return process::runCapture({"journalctl", "-u", d->unit, "-n", std::to_string(lines), "--no-pager"}).output;
}
}
