#include "dnstt_manager.hpp"
#include "common.hpp"
#include "process.hpp"

#include <algorithm>
#include <cctype>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <regex>
#include <sstream>
#include <system_error>

#include <sys/stat.h>
#include <unistd.h>

namespace sshmanager {
namespace {

constexpr const char* kBinary = "/usr/local/bin/dnstt-server";
constexpr const char* kDir = "/etc/sshmanager/dnstt";
constexpr const char* kConfig = "/etc/sshmanager/dnstt/server.conf";
constexpr const char* kPrivateKey = "/etc/sshmanager/dnstt/server.key";
constexpr const char* kPublicKey = "/etc/sshmanager/dnstt/server.pub";
constexpr const char* kUnit = "/etc/systemd/system/sshmanager-dnstt.service";
constexpr const char* kService = "sshmanager-dnstt.service";
constexpr const char* kInstaller = "/usr/local/lib/sshmanager/install-dnstt.sh";
constexpr const char* kBackupDir = "/var/backups/sshmanager";


std::string normalizedDomain(std::string domain) {
    domain = util::trim(std::move(domain));
    while (!domain.empty() && domain.back() == '.') domain.pop_back();
    std::transform(domain.begin(), domain.end(), domain.begin(), [](unsigned char c) {
        return static_cast<char>(std::tolower(c));
    });
    return domain;
}

bool validDomain(const std::string& input) {
    const std::string domain = normalizedDomain(input);
    if (domain.size() < 3 || domain.size() > 253 || domain.find('.') == std::string::npos) return false;

    std::size_t start = 0;
    while (start < domain.size()) {
        const auto end = domain.find('.', start);
        const auto len = (end == std::string::npos ? domain.size() : end) - start;
        if (len < 1 || len > 63) return false;
        if (!std::isalnum(static_cast<unsigned char>(domain[start]))) return false;
        if (!std::isalnum(static_cast<unsigned char>(domain[start + len - 1]))) return false;
        for (std::size_t i = start; i < start + len; ++i) {
            const unsigned char ch = static_cast<unsigned char>(domain[i]);
            if (!(std::isalnum(ch) || ch == '-')) return false;
        }
        if (end == std::string::npos) break;
        start = end + 1;
    }
    return true;
}



std::string renderConfigFile(const DNSTTConfig& c) {
    std::ostringstream out;
    out << "# Gerenciado por sshmanager. Nao edite enquanto o servico estiver ativo.\n";
    out << "domain=" << normalizedDomain(c.domain) << '\n';
    out << "udp_port=" << c.udp_port << '\n';
    out << "ssh_port=" << c.ssh_port << '\n';
    out << "mtu=" << c.mtu << '\n';
    return out.str();
}


} // namespace

const char* DNSTTManager::configPath() { return kConfig; }
const char* DNSTTManager::unitPath() { return kUnit; }
const char* DNSTTManager::privateKeyPath() { return kPrivateKey; }
const char* DNSTTManager::publicKeyPath() { return kPublicKey; }

bool DNSTTManager::validateConfig(const DNSTTConfig& config, std::string& error) {
    if (!validDomain(config.domain)) {
        error = "Dominio invalido. Use um FQDN dedicado, por exemplo t.exemplo.com.";
        return false;
    }
    if (config.udp_port < 1 || config.udp_port > 65535) {
        error = "Porta UDP deve estar entre 1 e 65535.";
        return false;
    }
    if (config.ssh_port < 1 || config.ssh_port > 65535) {
        error = "Porta SSH de destino deve estar entre 1 e 65535.";
        return false;
    }
    if (config.mtu < 512 || config.mtu > 1232) {
        error = "MTU deve estar entre 512 e 1232 bytes.";
        return false;
    }
    error.clear();
    return true;
}

std::optional<DNSTTConfig> DNSTTManager::loadConfig() {
    std::ifstream in(kConfig);
    if (!in) return std::nullopt;

    DNSTTConfig c;
    bool haveDomain = false;
    std::string line;
    try {
        while (std::getline(in, line)) {
            line = util::trim(std::move(line));
            if (line.empty() || line[0] == '#') continue;
            const auto pos = line.find('=');
            if (pos == std::string::npos) continue;
            const auto key = util::trim(line.substr(0, pos));
            const auto value = util::trim(line.substr(pos + 1));
            if (key == "domain") { c.domain = normalizedDomain(value); haveDomain = true; }
            else if (key == "udp_port") c.udp_port = std::stoi(value);
            else if (key == "ssh_port") c.ssh_port = std::stoi(value);
            else if (key == "mtu") c.mtu = std::stoi(value);
        }
    } catch (...) {
        return std::nullopt;
    }

    std::string error;
    if (!haveDomain || !validateConfig(c, error)) return std::nullopt;
    return c;
}

std::string DNSTTManager::publicKey() {
    std::ifstream in(kPublicKey);
    if (!in) return {};
    std::string key;
    std::getline(in, key);
    key = util::trim(std::move(key));
    static const std::regex keyRe(R"(^[0-9a-fA-F]{64}$)");
    return std::regex_match(key, keyRe) ? key : std::string{};
}

DNSTTStatus DNSTTManager::status() {
    DNSTTStatus s;
    s.installed = std::filesystem::exists(kBinary);
    s.public_key = publicKey();
    s.keys_ready = std::filesystem::exists(kPrivateKey) && !s.public_key.empty();
    s.config = loadConfig();
    s.configured = s.config.has_value();
    s.unit_installed = std::filesystem::exists(kUnit);
    s.active = process::runCapture({"systemctl", "is-active", "--quiet", kService}).exit_code == 0;
    s.enabled = process::runCapture({"systemctl", "is-enabled", "--quiet", kService}).exit_code == 0;
    return s;
}

int DNSTTManager::installComponent() {
    if (::geteuid() != 0) return 2;
    std::string installer = kInstaller;
    if (!std::filesystem::exists(installer) && std::filesystem::exists("extras/install-dnstt.sh")) {
        installer = "extras/install-dnstt.sh";
    }
    if (!std::filesystem::exists(installer)) return 127;
    return process::run({"bash", installer});
}

std::string DNSTTManager::renderUnit(const DNSTTConfig& c) {
    const std::string domain = normalizedDomain(c.domain);
    std::ostringstream out;
    out << "[Unit]\n";
    out << "Description=SSH Manager SlowDNS (dnstt)\n";
    out << "Documentation=https://www.bamsoftware.com/software/dnstt/\n";
    out << "After=network-online.target ssh.service\n";
    out << "Wants=network-online.target\n\n";
    out << "[Service]\n";
    out << "Type=simple\n";
    out << "User=sshmanager-dnstt\n";
    out << "Group=sshmanager-dnstt\n";
    out << "WorkingDirectory=/etc/sshmanager/dnstt\n";
    out << "ExecStart=/usr/local/bin/dnstt-server -udp :" << c.udp_port
        << " -mtu " << c.mtu
        << " -privkey-file /etc/sshmanager/dnstt/server.key "
        << domain << " 127.0.0.1:" << c.ssh_port << "\n";
    out << "Restart=on-failure\n";
    out << "RestartSec=2s\n";
    out << "UMask=0027\n";
    out << "NoNewPrivileges=true\n";
    out << "PrivateTmp=true\n";
    out << "PrivateDevices=true\n";
    out << "ProtectSystem=strict\n";
    out << "ProtectHome=true\n";
    out << "ProtectKernelTunables=true\n";
    out << "ProtectKernelModules=true\n";
    out << "ProtectControlGroups=true\n";
    out << "LockPersonality=true\n";
    out << "RestrictSUIDSGID=true\n";
    out << "RestrictNamespaces=true\n";
    out << "RestrictRealtime=true\n";
    out << "CapabilityBoundingSet=CAP_NET_BIND_SERVICE\n";
    out << "AmbientCapabilities=CAP_NET_BIND_SERVICE\n";
    out << "RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX\n\n";
    out << "[Install]\n";
    out << "WantedBy=multi-user.target\n";
    return out.str();
}

int DNSTTManager::configure(const DNSTTConfig& input, std::string& message) {
    if (::geteuid() != 0) { message = "Execute como root."; return 2; }
    if (!std::filesystem::exists(kBinary)) { message = "dnstt-server nao instalado. Instale o componente primeiro."; return 3; }
    if (!std::filesystem::exists(kPrivateKey) || publicKey().empty()) { message = "Par de chaves dnstt nao encontrado ou invalido."; return 4; }

    DNSTTConfig c = input;
    c.domain = normalizedDomain(c.domain);
    std::string error;
    if (!validateConfig(c, error)) { message = error; return 5; }

    std::error_code ec;
    if (!util::ensureDirectory(kBackupDir, 0700)) { message = "Falha ao preparar diretorio privado de backup."; return 6; }
    std::filesystem::create_directories(kDir, ec);
    if (ec) { message = "Falha ao criar diretorio do dnstt: " + ec.message(); return 6; }

    const bool hadConfig = std::filesystem::exists(kConfig);
    const bool hadUnit = std::filesystem::exists(kUnit);
    const bool wasActive = process::runCapture({"systemctl", "is-active", "--quiet", kService}).exit_code == 0;
    const std::string suffix = util::timestamp();
    const std::filesystem::path configBackup = std::string(kBackupDir) + "/dnstt-config-" + suffix + ".conf";
    const std::filesystem::path unitBackup = std::string(kBackupDir) + "/dnstt-unit-" + suffix + ".service";
    if ((hadConfig && !util::backupFile(kConfig, configBackup)) ||
        (hadUnit && !util::backupFile(kUnit, unitBackup))) {
        message = "Falha ao criar backup da configuracao dnstt atual.";
        return 6;
    }

    if (!util::writeFileAtomic(kConfig, renderConfigFile(c), 0640)) {
        message = "Falha ao gravar configuracao dnstt.";
        return 7;
    }
    if (!util::writeFileAtomic(kUnit, renderUnit(c), 0644)) {
        (void)util::restoreFile(kConfig, configBackup, hadConfig);
        message = "Falha ao gravar unit systemd; configuracao anterior restaurada.";
        return 8;
    }

    const auto verify = process::runCapture({"systemd-analyze", "verify", kUnit});
    if (verify.exit_code != 0) {
        (void)util::restoreFile(kConfig, configBackup, hadConfig);
        (void)util::restoreFile(kUnit, unitBackup, hadUnit);
        process::run({"systemctl", "daemon-reload"});
        message = "systemd recusou o unit file; rollback executado. " + util::trim(verify.output);
        return 9;
    }

    if (process::run({"systemctl", "daemon-reload"}) != 0) {
        (void)util::restoreFile(kConfig, configBackup, hadConfig);
        (void)util::restoreFile(kUnit, unitBackup, hadUnit);
        process::run({"systemctl", "daemon-reload"});
        message = "Falha no daemon-reload; rollback executado.";
        return 10;
    }

    if (wasActive && process::run({"systemctl", "restart", kService}) != 0) {
        (void)util::restoreFile(kConfig, configBackup, hadConfig);
        (void)util::restoreFile(kUnit, unitBackup, hadUnit);
        process::run({"systemctl", "daemon-reload"});
        if (hadUnit) process::run({"systemctl", "restart", kService});
        message = "Nova configuracao nao iniciou; rollback executado.";
        return 11;
    }

    message = "SlowDNS configurado para " + c.domain + ", UDP " + std::to_string(c.udp_port) +
              " -> SSH local 127.0.0.1:" + std::to_string(c.ssh_port) + ".";
    if (c.udp_port != 53) {
        message += " O DNS publico consulta UDP/53; encaminhe UDP/53 para esta porta sem usar regras globais destrutivas.";
    }
    return 0;
}

int DNSTTManager::regenerateKeys(std::string& message) {
    if (::geteuid() != 0) { message = "Execute como root."; return 2; }
    if (!std::filesystem::exists(kBinary)) { message = "dnstt-server nao instalado."; return 3; }
    if (process::runCapture({"systemctl", "is-active", "--quiet", kService}).exit_code == 0) {
        message = "Pare o SlowDNS antes de regenerar as chaves.";
        return 4;
    }

    if (!util::ensureDirectory(kBackupDir, 0700)) {
        message = "Falha ao preparar diretorio privado de backup.";
        return 5;
    }
    const std::string suffix = util::timestamp();
    if (std::filesystem::exists(kPrivateKey) &&
        !util::backupFile(kPrivateKey, std::string(kBackupDir) + "/dnstt-key-" + suffix + ".key")) {
        message = "Falha ao salvar backup da chave privada atual.";
        return 5;
    }
    if (std::filesystem::exists(kPublicKey) &&
        !util::backupFile(kPublicKey, std::string(kBackupDir) + "/dnstt-key-" + suffix + ".pub")) {
        message = "Falha ao salvar backup da chave publica atual.";
        return 5;
    }

    const std::string privateTmp = std::string(kPrivateKey) + ".new";
    const std::string publicTmp = std::string(kPublicKey) + ".new";
    std::filesystem::remove(privateTmp);
    std::filesystem::remove(publicTmp);
    const int rc = process::run({kBinary, "-gen-key", "-privkey-file", privateTmp, "-pubkey-file", publicTmp});
    if (rc != 0) {
        std::filesystem::remove(privateTmp);
        std::filesystem::remove(publicTmp);
        message = "Falha ao gerar novo par de chaves.";
        return rc;
    }

    ::chmod(privateTmp.c_str(), 0640);
    ::chmod(publicTmp.c_str(), 0644);
    std::filesystem::rename(privateTmp, kPrivateKey);
    std::filesystem::rename(publicTmp, kPublicKey);
    if (process::run({"chown", "root:sshmanager-dnstt", kPrivateKey, kPublicKey}) != 0) {
        message = "Chaves geradas, mas falhou o ajuste de proprietario/grupo. Corrija antes de iniciar o servico.";
        return 5;
    }
    message = "Novo par de chaves gerado. Atualize a chave publica em todos os clientes dnstt.";
    return 0;
}

int DNSTTManager::control(const std::string& action) {
    if (action != "start" && action != "stop" && action != "restart" &&
        action != "enable" && action != "disable") return 2;
    return process::run({"systemctl", action, kService});
}

std::string DNSTTManager::logs(int lines) {
    lines = std::clamp(lines, 1, 200);
    return process::runCapture({"journalctl", "-u", kService, "-n", std::to_string(lines), "--no-pager"}).output;
}

} // namespace sshmanager
