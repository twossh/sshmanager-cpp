#include "badvpn_manager.hpp"
#include "common.hpp"
#include "process.hpp"

#include <algorithm>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <sstream>
#include <system_error>
#include <sys/stat.h>
#include <unistd.h>

namespace sshmanager {
namespace {

constexpr const char* kBinary = "/usr/local/bin/badvpn-udpgw";
constexpr const char* kDir = "/etc/sshmanager/badvpn";
constexpr const char* kManagerConfig = "/etc/sshmanager/badvpn/manager.conf";
constexpr const char* kUnit = "/etc/systemd/system/sshmanager-badvpn.service";
constexpr const char* kService = "sshmanager-badvpn.service";
constexpr const char* kInstaller = "/usr/local/lib/sshmanager/install-badvpn.sh";
constexpr const char* kSourceCommit = "d0f9183af394648e482789765e8b9d96dfa76501";
constexpr const char* kBackupDir = "/var/backups/sshmanager";





bool validLoglevel(const std::string& value) {
    return value == "none" || value == "error" || value == "warning" ||
           value == "notice" || value == "info" || value == "debug";
}

} // namespace

const char* BadVPNManager::binaryPath() { return kBinary; }
const char* BadVPNManager::managerConfigPath() { return kManagerConfig; }
const char* BadVPNManager::unitPath() { return kUnit; }
const char* BadVPNManager::serviceName() { return kService; }
const char* BadVPNManager::sourceCommit() { return kSourceCommit; }

bool BadVPNManager::validateConfig(const BadVPNConfig& config, std::string& error) {
    if (config.port < 1024 || config.port > 65535) {
        error = "Porta UDPGW deve estar entre 1024 e 65535.";
        return false;
    }
    if (config.max_clients < 1 || config.max_clients > 4096) {
        error = "Maximo de clientes deve estar entre 1 e 4096.";
        return false;
    }
    if (config.max_connections_per_client < 1 || config.max_connections_per_client > 4096) {
        error = "Conexoes por cliente devem estar entre 1 e 4096.";
        return false;
    }
    if (!validLoglevel(config.loglevel)) {
        error = "Loglevel invalido: use none, error, warning, notice, info ou debug.";
        return false;
    }
    error.clear();
    return true;
}

std::string BadVPNManager::renderManagerConfig(const BadVPNConfig& config) {
    std::ostringstream out;
    out << "# Gerenciado por SSH Manager\n";
    out << "listen=127.0.0.1\n";
    out << "port=" << config.port << '\n';
    out << "max_clients=" << config.max_clients << '\n';
    out << "max_connections_per_client=" << config.max_connections_per_client << '\n';
    out << "loglevel=" << config.loglevel << '\n';
    out << "source_commit=" << kSourceCommit << '\n';
    return out.str();
}

std::string BadVPNManager::renderSystemdUnit(const BadVPNConfig& config) {
    std::ostringstream out;
    out << "[Unit]\n";
    out << "Description=SSH Manager - BadVPN UDPGW\n";
    out << "After=network-online.target\n";
    out << "Wants=network-online.target\n\n";
    out << "[Service]\n";
    out << "Type=simple\n";
    out << "DynamicUser=yes\n";
    out << "User=sshmanager-badvpn\n";
    out << "Group=sshmanager-badvpn\n";
    out << "ExecStart=" << kBinary
        << " --listen-addr 127.0.0.1:" << config.port
        << " --max-clients " << config.max_clients
        << " --max-connections-for-client " << config.max_connections_per_client
        << " --loglevel " << config.loglevel << "\n";
    out << "Restart=on-failure\n";
    out << "RestartSec=2s\n";
    out << "NoNewPrivileges=true\n";
    out << "PrivateTmp=true\n";
    out << "PrivateDevices=true\n";
    out << "ProtectSystem=strict\n";
    out << "ProtectHome=true\n";
    out << "ProtectKernelTunables=true\n";
    out << "ProtectKernelModules=true\n";
    out << "ProtectControlGroups=true\n";
    out << "RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX\n";
    out << "LockPersonality=true\n";
    out << "RestrictSUIDSGID=true\n";
    out << "CapabilityBoundingSet=\n";
    out << "AmbientCapabilities=\n";
    out << "UMask=0077\n\n";
    out << "[Install]\n";
    out << "WantedBy=multi-user.target\n";
    return out.str();
}

std::optional<BadVPNConfig> BadVPNManager::loadConfig() {
    std::ifstream in(kManagerConfig);
    if (!in) return std::nullopt;
    BadVPNConfig config;
    std::string line;
    try {
        while (std::getline(in, line)) {
            line = util::trim(std::move(line));
            if (line.empty() || line[0] == '#') continue;
            const auto pos = line.find('=');
            if (pos == std::string::npos) continue;
            const auto key = util::trim(line.substr(0, pos));
            const auto value = util::trim(line.substr(pos + 1));
            if (key == "port") config.port = std::stoi(value);
            else if (key == "max_clients") config.max_clients = std::stoi(value);
            else if (key == "max_connections_per_client") config.max_connections_per_client = std::stoi(value);
            else if (key == "loglevel") config.loglevel = value;
        }
    } catch (...) {
        return std::nullopt;
    }
    std::string error;
    if (!validateConfig(config, error)) return std::nullopt;
    return config;
}

BadVPNStatus BadVPNManager::status() {
    BadVPNStatus status;
    status.installed = std::filesystem::exists(kBinary);
    status.config = loadConfig();
    status.configured = status.config.has_value() && std::filesystem::exists(kUnit);
    status.active = process::runCapture({"systemctl", "is-active", "--quiet", kService}).exit_code == 0;
    status.enabled = process::runCapture({"systemctl", "is-enabled", "--quiet", kService}).exit_code == 0;
    return status;
}

int BadVPNManager::installOrUpdate(std::string& message) {
    if (::geteuid() != 0) { message = "Execute como root."; return 2; }
    std::string installer = kInstaller;
    if (!std::filesystem::exists(installer) && std::filesystem::exists("extras/install-badvpn.sh")) {
        installer = "extras/install-badvpn.sh";
    }
    if (!std::filesystem::exists(installer)) {
        message = "Instalador BadVPN nao encontrado.";
        return 3;
    }
    const int rc = process::run({"bash", installer});
    if (rc != 0 || !std::filesystem::exists(kBinary)) {
        message = "Falha ao compilar/instalar BadVPN UDPGW.";
        return rc == 0 ? 4 : rc;
    }
    const auto version = process::runCapture({kBinary, "--version"});
    if (version.exit_code != 0) {
        message = "Binario BadVPN instalado, mas falhou no teste --version.";
        return 5;
    }
    message = "BadVPN UDPGW instalado/atualizado a partir do commit " + std::string(kSourceCommit) + '.';
    return 0;
}

int BadVPNManager::configure(const BadVPNConfig& config, std::string& message) {
    if (::geteuid() != 0) { message = "Execute como root."; return 2; }
    if (!std::filesystem::exists(kBinary)) { message = "BadVPN UDPGW nao instalado."; return 3; }
    std::string error;
    if (!validateConfig(config, error)) { message = error; return 4; }

    std::error_code ec;
    std::filesystem::create_directories(kDir, ec);
    if (ec) { message = "Falha ao criar diretorio BadVPN: " + ec.message(); return 5; }
    if (!util::ensureDirectory(kBackupDir, 0700)) { message = "Falha ao preparar diretorio privado de backup."; return 5; }
    ::chmod(kDir, 0700);

    const bool hadConfig = std::filesystem::exists(kManagerConfig);
    const bool hadUnit = std::filesystem::exists(kUnit);
    const bool wasActive = process::runCapture({"systemctl", "is-active", "--quiet", kService}).exit_code == 0;
    const auto suffix = util::timestamp();
    const std::filesystem::path configBackup = std::string(kBackupDir) + "/badvpn-manager-" + suffix + ".conf";
    const std::filesystem::path unitBackup = std::string(kBackupDir) + "/badvpn-unit-" + suffix + ".service";
    if ((hadConfig && !util::backupFile(kManagerConfig, configBackup)) ||
        (hadUnit && !util::backupFile(kUnit, unitBackup))) {
        message = "Falha ao criar backup da configuracao BadVPN atual.";
        return 5;
    }

    if (!util::writeFileAtomic(kManagerConfig, renderManagerConfig(config), 0600)) {
        message = "Falha ao gravar configuracao BadVPN.";
        return 6;
    }
    if (!util::writeFileAtomic(kUnit, renderSystemdUnit(config), 0644)) {
        (void)util::restoreFile(kManagerConfig, configBackup, hadConfig);
        message = "Falha ao gravar unit systemd; rollback executado.";
        return 7;
    }

    const auto verify = process::runCapture({"systemd-analyze", "verify", kUnit});
    if (verify.exit_code != 0) {
        (void)util::restoreFile(kManagerConfig, configBackup, hadConfig);
        (void)util::restoreFile(kUnit, unitBackup, hadUnit);
        message = "systemd recusou a configuracao BadVPN; rollback executado. " + util::trim(verify.output);
        return 8;
    }
    if (process::run({"systemctl", "daemon-reload"}) != 0) {
        (void)util::restoreFile(kManagerConfig, configBackup, hadConfig);
        (void)util::restoreFile(kUnit, unitBackup, hadUnit);
        process::run({"systemctl", "daemon-reload"});
        message = "Falha em daemon-reload; rollback executado.";
        return 9;
    }

    if (wasActive && process::run({"systemctl", "restart", kService}) != 0) {
        (void)util::restoreFile(kManagerConfig, configBackup, hadConfig);
        (void)util::restoreFile(kUnit, unitBackup, hadUnit);
        process::run({"systemctl", "daemon-reload"});
        if (hadUnit) process::run({"systemctl", "restart", kService});
        message = "Nova configuracao nao iniciou; rollback executado.";
        return 10;
    }

    message = "BadVPN configurado em 127.0.0.1:" + std::to_string(config.port) +
              " com max_clients=" + std::to_string(config.max_clients) +
              ". Nenhuma porta publica ou regra de firewall foi criada.";
    return 0;
}

int BadVPNManager::control(const std::string& action) {
    if (::geteuid() != 0) return 2;
    if (action != "start" && action != "stop" && action != "restart" &&
        action != "enable" && action != "disable") return 3;
    if ((action == "start" || action == "restart" || action == "enable") &&
        (!std::filesystem::exists(kBinary) || !loadConfig() || !std::filesystem::exists(kUnit))) return 4;
    return process::run({"systemctl", action, kService});
}

std::string BadVPNManager::logs(int lines) {
    lines = std::clamp(lines, 1, 200);
    return process::runCapture({"journalctl", "-u", kService, "-n", std::to_string(lines), "--no-pager"}).output;
}

} // namespace sshmanager
