#include "stunnel_manager.hpp"
#include "common.hpp"
#include "process.hpp"

#include <algorithm>
#include <arpa/inet.h>
#include <chrono>
#include <cctype>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <sstream>
#include <string_view>
#include <system_error>
#include <vector>

#include <sys/stat.h>
#include <unistd.h>

namespace sshmanager {
namespace {

constexpr const char* kDir = "/etc/sshmanager/stunnel";
constexpr const char* kManagerConfig = "/etc/sshmanager/stunnel/manager.conf";
constexpr const char* kStunnelConfig = "/etc/sshmanager/stunnel/stunnel.conf";
constexpr const char* kCertificate = "/etc/sshmanager/stunnel/server.crt";
constexpr const char* kPrivateKey = "/etc/sshmanager/stunnel/server.key";
constexpr const char* kUnit = "/etc/systemd/system/sshmanager-stunnel.service";
constexpr const char* kService = "sshmanager-stunnel.service";
constexpr const char* kBinary = "/usr/bin/stunnel4";
constexpr const char* kOpenSSL = "/usr/bin/openssl";
constexpr const char* kBackupDir = "/var/backups/sshmanager";
constexpr const char* kServiceUser = "sshmanager-stunnel";
constexpr const char* kServiceGroup = "sshmanager-stunnel";





bool validDnsName(const std::string& value) {
    if (value.empty() || value.size() > 253) return false;
    std::size_t start = 0;
    while (start < value.size()) {
        const auto end = value.find('.', start);
        const auto length = (end == std::string::npos ? value.size() : end) - start;
        if (length == 0 || length > 63) return false;
        const auto first = static_cast<unsigned char>(value[start]);
        const auto last = static_cast<unsigned char>(value[start + length - 1]);
        if (!std::isalnum(first) || !std::isalnum(last)) return false;
        for (std::size_t i = start; i < start + length; ++i) {
            const auto c = static_cast<unsigned char>(value[i]);
            if (!(std::isalnum(c) || c == '-')) return false;
        }
        if (end == std::string::npos) break;
        start = end + 1;
    }
    return true;
}

bool validIdentity(const std::string& value, std::string& san) {
    in_addr ipv4{};
    in6_addr ipv6{};
    if (::inet_pton(AF_INET, value.c_str(), &ipv4) == 1 ||
        ::inet_pton(AF_INET6, value.c_str(), &ipv6) == 1) {
        san = "IP:" + value;
        return true;
    }
    if (!validDnsName(value)) return false;
    san = "DNS:" + value;
    return true;
}

bool ensureServiceAccount() {
    if (process::runCapture({"getent", "group", kServiceGroup}).exit_code != 0) {
        if (process::run({"groupadd", "--system", kServiceGroup}) != 0) return false;
    }
    if (process::runCapture({"getent", "passwd", kServiceUser}).exit_code != 0) {
        if (process::run({"useradd", "--system", "--gid", kServiceGroup,
                          "--home-dir", "/nonexistent", "--shell", "/usr/sbin/nologin",
                          kServiceUser}) != 0) return false;
    }
    return true;
}

bool secureManagedFiles() {
    if (process::run({"chown", std::string("root:") + kServiceGroup, kDir}) != 0) return false;
    ::chmod(kDir, 0750);
    for (const auto* path : {kManagerConfig, kStunnelConfig}) {
        if (std::filesystem::exists(path)) {
            if (process::run({"chown", std::string("root:") + kServiceGroup, path}) != 0) return false;
            ::chmod(path, 0640);
        }
    }
    if (std::filesystem::exists(kCertificate)) {
        if (process::run({"chown", std::string("root:") + kServiceGroup, kCertificate}) != 0) return false;
        ::chmod(kCertificate, 0644);
    }
    if (std::filesystem::exists(kPrivateKey)) {
        if (process::run({"chown", std::string("root:") + kServiceGroup, kPrivateKey}) != 0) return false;
        ::chmod(kPrivateKey, 0640);
    }
    return true;
}

bool certificateAndKeyValid(const std::string& cert, const std::string& key, std::string& error) {
    const auto certCheck = process::runCapture({kOpenSSL, "x509", "-in", cert, "-noout", "-checkend", "0"});
    if (certCheck.exit_code != 0) {
        error = "Certificado invalido ou expirado: " + util::trim(certCheck.output);
        return false;
    }
    const auto certPub = process::runCapture({kOpenSSL, "x509", "-in", cert, "-pubkey", "-noout"});
    if (certPub.exit_code != 0) {
        error = "Nao foi possivel ler a chave publica do certificado.";
        return false;
    }
    const auto keyPub = process::runCapture({kOpenSSL, "pkey", "-in", key, "-pubout", "-passin", "pass:"});
    if (keyPub.exit_code != 0) {
        error = "Chave privada invalida ou criptografada. O servico precisa de uma chave PEM sem senha.";
        return false;
    }
    if (util::trim(certPub.output) != util::trim(keyPub.output)) {
        error = "Certificado e chave privada nao pertencem ao mesmo par.";
        return false;
    }
    error.clear();
    return true;
}

std::string renderManagerConfig(const StunnelConfig& config) {
    std::ostringstream out;
    out << "# Gerenciado por sshmanager\n";
    out << "listen_port=" << config.listen_port << '\n';
    out << "ssh_port=" << config.ssh_port << '\n';
    return out.str();
}


std::string firstValue(const std::string& text, std::string_view prefix) {
    std::istringstream in(text);
    std::string line;
    while (std::getline(in, line)) {
        if (line.rfind(prefix, 0) == 0) return util::trim(line.substr(prefix.size()));
    }
    return {};
}


} // namespace

const char* StunnelManager::managerConfigPath() { return kManagerConfig; }
const char* StunnelManager::stunnelConfigPath() { return kStunnelConfig; }
const char* StunnelManager::certificatePath() { return kCertificate; }
const char* StunnelManager::privateKeyPath() { return kPrivateKey; }
const char* StunnelManager::serviceName() { return kService; }

bool StunnelManager::validateConfig(const StunnelConfig& config, std::string& error) {
    if (config.listen_port < 1 || config.listen_port > 65535) {
        error = "Porta TLS deve estar entre 1 e 65535.";
        return false;
    }
    if (config.ssh_port < 1 || config.ssh_port > 65535) {
        error = "Porta SSH local deve estar entre 1 e 65535.";
        return false;
    }
    if (config.listen_port == config.ssh_port) {
        error = "A porta TLS nao pode ser igual a porta do OpenSSH local.";
        return false;
    }
    error.clear();
    return true;
}

std::optional<StunnelConfig> StunnelManager::loadConfig() {
    std::ifstream in(kManagerConfig);
    if (!in) return std::nullopt;
    StunnelConfig config;
    bool sawListen = false;
    bool sawSSH = false;
    std::string line;
    try {
        while (std::getline(in, line)) {
            line = util::trim(line);
            if (line.empty() || line.front() == '#') continue;
            const auto pos = line.find('=');
            if (pos == std::string::npos) continue;
            const auto key = util::trim(line.substr(0, pos));
            const auto value = util::trim(line.substr(pos + 1));
            if (key == "listen_port") { config.listen_port = std::stoi(value); sawListen = true; }
            else if (key == "ssh_port") { config.ssh_port = std::stoi(value); sawSSH = true; }
        }
    } catch (...) {
        return std::nullopt;
    }
    std::string error;
    if (!sawListen || !sawSSH || !validateConfig(config, error)) return std::nullopt;
    return config;
}

StunnelStatus StunnelManager::status() {
    StunnelStatus st;
    st.packages_installed = std::filesystem::exists(kBinary) && std::filesystem::exists(kOpenSSL);
    std::string certError;
    st.certificate_ready = std::filesystem::exists(kCertificate) && std::filesystem::exists(kPrivateKey) &&
                           certificateAndKeyValid(kCertificate, kPrivateKey, certError);
    st.config = loadConfig();
    st.configured = st.config.has_value() && std::filesystem::exists(kStunnelConfig) && std::filesystem::exists(kUnit);
    st.active = process::runCapture({"systemctl", "is-active", "--quiet", kService}).exit_code == 0;
    st.enabled = process::runCapture({"systemctl", "is-enabled", "--quiet", kService}).exit_code == 0;
    if (std::filesystem::exists(kCertificate)) {
        const auto info = process::runCapture({kOpenSSL, "x509", "-in", kCertificate, "-noout",
                                               "-subject", "-enddate", "-fingerprint", "-sha256"});
        if (info.exit_code == 0) {
            st.certificate_subject = firstValue(info.output, "subject=");
            st.certificate_not_after = firstValue(info.output, "notAfter=");
            st.certificate_fingerprint = firstValue(info.output, "sha256 Fingerprint=");
            if (st.certificate_fingerprint.empty()) {
                st.certificate_fingerprint = firstValue(info.output, "SHA256 Fingerprint=");
            }
        }
    }
    return st;
}

int StunnelManager::installPackages() {
    if (::geteuid() != 0) return 2;
    return process::run({"apt-get", "install", "-y", "stunnel4", "openssl"});
}

int StunnelManager::generateSelfSigned(const std::string& identity, int days, std::string& message) {
    if (::geteuid() != 0) { message = "Execute como root."; return 2; }
    if (!std::filesystem::exists(kOpenSSL)) { message = "OpenSSL nao instalado."; return 3; }
    if (days < 1 || days > 3650) { message = "Validade deve estar entre 1 e 3650 dias."; return 4; }
    std::string san;
    if (!validIdentity(identity, san)) { message = "Identidade invalida. Use hostname, FQDN, IPv4 ou IPv6."; return 5; }
    if (!ensureServiceAccount()) { message = "Falha ao criar conta de servico sshmanager-stunnel."; return 6; }

    if (!util::ensureDirectory(kDir, 0750) || !util::ensureDirectory(kBackupDir, 0700)) {
        message = "Falha ao preparar diretorios protegidos do stunnel.";
        return 7;
    }
    const std::string suffix = util::timestamp();
    const bool hadCert = std::filesystem::exists(kCertificate);
    const bool hadKey = std::filesystem::exists(kPrivateKey);
    const std::filesystem::path certBackup = std::string(kBackupDir) + "/stunnel-cert-" + suffix + ".crt";
    const std::filesystem::path keyBackup = std::string(kBackupDir) + "/stunnel-key-" + suffix + ".key";
    if (!util::backupFile(kCertificate, certBackup) || !util::backupFile(kPrivateKey, keyBackup)) {
        message = "Falha ao criar backup do certificado atual.";
        return 7;
    }

    const std::string certTmp = std::string(kCertificate) + ".new";
    const std::string keyTmp = std::string(kPrivateKey) + ".new";
    std::filesystem::remove(certTmp);
    std::filesystem::remove(keyTmp);

    const int rc = process::run({kOpenSSL, "req", "-x509", "-newkey", "rsa:3072", "-sha256",
                                 "-days", std::to_string(days), "-noenc",
                                 "-keyout", keyTmp, "-out", certTmp,
                                 "-subj", "/CN=" + identity,
                                 "-addext", "basicConstraints=critical,CA:FALSE",
                                 "-addext", "keyUsage=critical,digitalSignature,keyEncipherment",
                                 "-addext", "extendedKeyUsage=serverAuth",
                                 "-addext", "subjectAltName=" + san});
    if (rc != 0) {
        std::filesystem::remove(certTmp);
        std::filesystem::remove(keyTmp);
        message = "Falha ao gerar certificado autoassinado.";
        return rc;
    }

    std::string error;
    if (!certificateAndKeyValid(certTmp, keyTmp, error)) {
        std::filesystem::remove(certTmp);
        std::filesystem::remove(keyTmp);
        message = error;
        return 8;
    }

    std::error_code ec;
    std::filesystem::rename(certTmp, kCertificate, ec);
    if (ec) { message = "Falha ao instalar certificado."; return 9; }
    ec.clear();
    std::filesystem::rename(keyTmp, kPrivateKey, ec);
    if (ec) {
        (void)util::restoreFile(kCertificate, certBackup, hadCert);
        message = "Falha ao instalar chave privada; certificado anterior restaurado.";
        return 10;
    }
    if (!secureManagedFiles()) {
        (void)util::restoreFile(kCertificate, certBackup, hadCert);
        (void)util::restoreFile(kPrivateKey, keyBackup, hadKey);
        message = "Falha ao proteger certificado/chave; rollback executado.";
        return 11;
    }

    const bool wasActive = process::runCapture({"systemctl", "is-active", "--quiet", kService}).exit_code == 0;
    if (wasActive && process::run({"systemctl", "restart", kService}) != 0) {
        (void)util::restoreFile(kCertificate, certBackup, hadCert);
        (void)util::restoreFile(kPrivateKey, keyBackup, hadKey);
        secureManagedFiles();
        process::run({"systemctl", "restart", kService});
        message = "Novo certificado nao permitiu reiniciar o servico; rollback executado.";
        return 12;
    }

    const auto fp = process::runCapture({kOpenSSL, "x509", "-in", kCertificate, "-noout", "-fingerprint", "-sha256"});
    message = "Certificado autoassinado criado para " + identity + ".";
    if (fp.exit_code == 0) message += " " + util::trim(fp.output);
    return 0;
}

int StunnelManager::installCertificate(const std::string& certificate_file,
                                       const std::string& private_key_file,
                                       std::string& message) {
    if (::geteuid() != 0) { message = "Execute como root."; return 2; }
    if (!std::filesystem::exists(kOpenSSL)) { message = "OpenSSL nao instalado."; return 3; }
    if (!std::filesystem::is_regular_file(certificate_file) || !std::filesystem::is_regular_file(private_key_file)) {
        message = "Arquivo de certificado ou chave privada nao encontrado.";
        return 4;
    }
    std::string error;
    if (!certificateAndKeyValid(certificate_file, private_key_file, error)) { message = error; return 5; }
    if (!ensureServiceAccount()) { message = "Falha ao criar conta de servico sshmanager-stunnel."; return 6; }

    const std::string certData = util::readFile(certificate_file);
    const std::string keyData = util::readFile(private_key_file);
    if (certData.empty() || keyData.empty()) { message = "Falha ao ler certificado/chave."; return 7; }

    if (!util::ensureDirectory(kDir, 0750) || !util::ensureDirectory(kBackupDir, 0700)) {
        message = "Falha ao preparar diretorios protegidos do stunnel.";
        return 8;
    }
    const std::string suffix = util::timestamp();
    const bool hadCert = std::filesystem::exists(kCertificate);
    const bool hadKey = std::filesystem::exists(kPrivateKey);
    const std::filesystem::path certBackup = std::string(kBackupDir) + "/stunnel-cert-" + suffix + ".crt";
    const std::filesystem::path keyBackup = std::string(kBackupDir) + "/stunnel-key-" + suffix + ".key";
    if (!util::backupFile(kCertificate, certBackup) || !util::backupFile(kPrivateKey, keyBackup)) {
        message = "Falha ao criar backup do certificado atual.";
        return 8;
    }

    if (!util::writeFileAtomic(kCertificate, certData, 0644) || !util::writeFileAtomic(kPrivateKey, keyData, 0640) || !secureManagedFiles()) {
        (void)util::restoreFile(kCertificate, certBackup, hadCert);
        (void)util::restoreFile(kPrivateKey, keyBackup, hadKey);
        message = "Falha ao instalar certificado; rollback executado.";
        return 9;
    }

    const bool wasActive = process::runCapture({"systemctl", "is-active", "--quiet", kService}).exit_code == 0;
    if (wasActive && process::run({"systemctl", "restart", kService}) != 0) {
        (void)util::restoreFile(kCertificate, certBackup, hadCert);
        (void)util::restoreFile(kPrivateKey, keyBackup, hadKey);
        secureManagedFiles();
        process::run({"systemctl", "restart", kService});
        message = "Novo certificado nao permitiu reiniciar o servico; rollback executado.";
        return 10;
    }
    message = "Certificado e chave privada instalados com sucesso.";
    return 0;
}

std::string StunnelManager::renderStunnelConfig(const StunnelConfig& config) {
    std::ostringstream out;
    out << "; Gerenciado por sshmanager. Nao edite manualmente.\n";
    out << "foreground = yes\n";
    out << "syslog = yes\n";
    out << "debug = notice\n";
    out << "client = no\n\n";
    out << "[ssh-tls]\n";
    out << "accept = 0.0.0.0:" << config.listen_port << '\n';
    out << "connect = 127.0.0.1:" << config.ssh_port << '\n';
    out << "cert = " << kCertificate << '\n';
    out << "key = " << kPrivateKey << '\n';
    out << "sslVersionMin = TLSv1.2\n";
    return out.str();
}

std::string StunnelManager::renderSystemdUnit() {
    return R"UNIT([Unit]
Description=SSH Manager TLS tunnel for local OpenSSH
After=network-online.target ssh.service
Wants=network-online.target

[Service]
Type=simple
User=sshmanager-stunnel
Group=sshmanager-stunnel
ExecStart=/usr/bin/stunnel4 /etc/sshmanager/stunnel/stunnel.conf
Restart=on-failure
RestartSec=2s
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=true
PrivateTmp=true
PrivateDevices=true
ProtectSystem=strict
ProtectHome=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
UMask=0077

[Install]
WantedBy=multi-user.target
)UNIT";
}

int StunnelManager::configure(const StunnelConfig& config, std::string& message) {
    if (::geteuid() != 0) { message = "Execute como root."; return 2; }
    std::string error;
    if (!validateConfig(config, error)) { message = error; return 3; }
    if (!std::filesystem::exists(kBinary)) { message = "stunnel4 nao instalado."; return 4; }
    if (!certificateAndKeyValid(kCertificate, kPrivateKey, error)) {
        message = "Certificado TLS ainda nao esta pronto. " + error;
        return 5;
    }
    if (!ensureServiceAccount()) { message = "Falha ao criar conta de servico sshmanager-stunnel."; return 6; }

    if (!util::ensureDirectory(kDir, 0750) || !util::ensureDirectory(kBackupDir, 0700)) {
        message = "Falha ao preparar diretorios protegidos do stunnel.";
        return 7;
    }
    const std::string suffix = util::timestamp();
    const bool hadManager = std::filesystem::exists(kManagerConfig);
    const bool hadConfig = std::filesystem::exists(kStunnelConfig);
    const bool hadUnit = std::filesystem::exists(kUnit);
    const bool wasActive = process::runCapture({"systemctl", "is-active", "--quiet", kService}).exit_code == 0;
    const std::filesystem::path managerBackup = std::string(kBackupDir) + "/stunnel-manager-" + suffix + ".conf";
    const std::filesystem::path configBackup = std::string(kBackupDir) + "/stunnel-config-" + suffix + ".conf";
    const std::filesystem::path unitBackup = std::string(kBackupDir) + "/stunnel-unit-" + suffix + ".service";
    if (!util::backupFile(kManagerConfig, managerBackup) || !util::backupFile(kStunnelConfig, configBackup) || !util::backupFile(kUnit, unitBackup)) {
        message = "Falha ao criar backup da configuracao atual.";
        return 7;
    }

    if (!util::writeFileAtomic(kManagerConfig, renderManagerConfig(config), 0640) ||
        !util::writeFileAtomic(kStunnelConfig, renderStunnelConfig(config), 0640) ||
        !util::writeFileAtomic(kUnit, renderSystemdUnit(), 0644) || !secureManagedFiles()) {
        (void)util::restoreFile(kManagerConfig, managerBackup, hadManager);
        (void)util::restoreFile(kStunnelConfig, configBackup, hadConfig);
        (void)util::restoreFile(kUnit, unitBackup, hadUnit);
        message = "Falha ao gravar configuracao TLS; rollback executado.";
        return 8;
    }

    const auto verify = process::runCapture({"systemd-analyze", "verify", kUnit});
    if (verify.exit_code != 0) {
        (void)util::restoreFile(kManagerConfig, managerBackup, hadManager);
        (void)util::restoreFile(kStunnelConfig, configBackup, hadConfig);
        (void)util::restoreFile(kUnit, unitBackup, hadUnit);
        process::run({"systemctl", "daemon-reload"});
        message = "systemd recusou o unit file; rollback executado. " + util::trim(verify.output);
        return 9;
    }

    if (process::run({"systemctl", "daemon-reload"}) != 0) {
        (void)util::restoreFile(kManagerConfig, managerBackup, hadManager);
        (void)util::restoreFile(kStunnelConfig, configBackup, hadConfig);
        (void)util::restoreFile(kUnit, unitBackup, hadUnit);
        process::run({"systemctl", "daemon-reload"});
        message = "Falha no daemon-reload; rollback executado.";
        return 10;
    }

    if (wasActive) {
        if (process::run({"systemctl", "restart", kService}) != 0 ||
            process::runCapture({"systemctl", "is-active", "--quiet", kService}).exit_code != 0) {
            (void)util::restoreFile(kManagerConfig, managerBackup, hadManager);
            (void)util::restoreFile(kStunnelConfig, configBackup, hadConfig);
            (void)util::restoreFile(kUnit, unitBackup, hadUnit);
            secureManagedFiles();
            process::run({"systemctl", "daemon-reload"});
            if (hadUnit) process::run({"systemctl", "restart", kService});
            message = "Nova configuracao TLS nao iniciou; rollback executado.";
            return 11;
        }
    } else {
        const auto probe = process::runCapture({"timeout", "2s", kBinary, kStunnelConfig});
        if (probe.exit_code != 124 && probe.exit_code != 0) {
            (void)util::restoreFile(kManagerConfig, managerBackup, hadManager);
            (void)util::restoreFile(kStunnelConfig, configBackup, hadConfig);
            (void)util::restoreFile(kUnit, unitBackup, hadUnit);
            secureManagedFiles();
            process::run({"systemctl", "daemon-reload"});
            message = "stunnel recusou a configuracao ou a porta esta ocupada; rollback executado. " + util::trim(probe.output);
            return 12;
        }
    }

    message = "stunnel configurado: TLS TCP/" + std::to_string(config.listen_port) +
              " -> OpenSSH local 127.0.0.1:" + std::to_string(config.ssh_port) + ".";
    return 0;
}

int StunnelManager::control(const std::string& action) {
    if (action != "start" && action != "stop" && action != "restart" &&
        action != "enable" && action != "disable") return 2;
    return process::run({"systemctl", action, kService});
}

std::string StunnelManager::logs(int lines) {
    lines = std::clamp(lines, 1, 200);
    return process::runCapture({"journalctl", "-u", kService, "-n", std::to_string(lines), "--no-pager"}).output;
}

std::string StunnelManager::certificateInfo() {
    if (!std::filesystem::exists(kCertificate)) return "Certificado nao encontrado.\n";
    const auto result = process::runCapture({kOpenSSL, "x509", "-in", kCertificate, "-noout", "-subject", "-issuer",
                                             "-dates", "-fingerprint", "-sha256", "-ext", "subjectAltName"});
    return result.exit_code == 0 ? result.output : "Falha ao ler certificado.\n" + result.output;
}

} // namespace sshmanager
