#include "openvpn_manager.hpp"
#include "common.hpp"
#include "process.hpp"

#include <algorithm>
#include <arpa/inet.h>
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

constexpr const char* kDir = "/etc/sshmanager/openvpn";
constexpr const char* kPKI = "/etc/sshmanager/openvpn/pki";
constexpr const char* kClients = "/etc/sshmanager/openvpn/clients";
constexpr const char* kManagerConfig = "/etc/sshmanager/openvpn/manager.conf";
constexpr const char* kServerConfig = "/etc/openvpn/server/server.conf";
constexpr const char* kTLSCrypt = "/etc/sshmanager/openvpn/tls-crypt.key";
constexpr const char* kServerCRL = "/etc/openvpn/server/crl.pem";
constexpr const char* kService = "openvpn-server@server.service";
constexpr const char* kBackupDir = "/var/backups/sshmanager";
constexpr const char* kOpenVPN = "/usr/sbin/openvpn";
constexpr const char* kEasyRSA = "/usr/local/lib/sshmanager/easy-rsa/easyrsa";
constexpr const char* kEasyRSAVars = "/etc/sshmanager/openvpn/pki/vars";
constexpr const char* kEasyRSAInstaller = "/usr/local/lib/sshmanager/install-easyrsa.sh";
constexpr const char* kCRLDays = "180";






std::string pemCertificate(const std::string& text) {
    constexpr const char* begin = "-----BEGIN CERTIFICATE-----";
    constexpr const char* end = "-----END CERTIFICATE-----";
    const auto b = text.find(begin);
    if (b == std::string::npos) return {};
    const auto e = text.find(end, b);
    if (e == std::string::npos) return {};
    return text.substr(b, e + std::string(end).size() - b) + "\n";
}

std::string pemPrivateKey(const std::string& text) {
    const std::vector<std::pair<std::string, std::string>> markers{
        {"-----BEGIN PRIVATE KEY-----", "-----END PRIVATE KEY-----"},
        {"-----BEGIN RSA PRIVATE KEY-----", "-----END RSA PRIVATE KEY-----"},
        {"-----BEGIN EC PRIVATE KEY-----", "-----END EC PRIVATE KEY-----"}
    };
    for (const auto& [begin, end] : markers) {
        const auto b = text.find(begin);
        if (b == std::string::npos) continue;
        const auto e = text.find(end, b);
        if (e == std::string::npos) continue;
        return text.substr(b, e + end.size() - b) + "\n";
    }
    return {};
}

bool validEndpoint(const std::string& endpoint) {
    if (endpoint.empty() || endpoint.size() > 253) return false;
    for (const unsigned char c : endpoint) {
        if (!(std::isalnum(c) || c == '.' || c == '-' || c == ':')) return false;
    }
    return true;
}

bool validPrivate24(const std::string& network) {
    in_addr addr{};
    if (::inet_pton(AF_INET, network.c_str(), &addr) != 1) return false;
    const auto host = ntohl(addr.s_addr);
    const unsigned a = (host >> 24U) & 0xffU;
    const unsigned b = (host >> 16U) & 0xffU;
    const unsigned d = host & 0xffU;
    if (d != 0U) return false;
    return a == 10U || (a == 172U && b >= 16U && b <= 31U) || (a == 192U && b == 168U);
}

std::string renderManagerConfig(const OpenVPNConfig& config) {
    std::ostringstream out;
    out << "# Gerenciado por sshmanager\n";
    out << "endpoint=" << config.endpoint << '\n';
    out << "port=" << config.port << '\n';
    out << "protocol=" << util::lower(config.protocol) << '\n';
    out << "network=" << config.network << '\n';
    out << "netmask=" << config.netmask << '\n';
    return out.str();
}

std::vector<std::string> easyRSAArgs(const std::vector<std::string>& tail) {
    std::vector<std::string> args{kEasyRSA, "--batch", std::string("--pki-dir=") + kPKI, std::string("--vars=") + kEasyRSAVars};
    args.insert(args.end(), tail.begin(), tail.end());
    return args;
}

bool pkiIdentityComplete() {
    return std::filesystem::exists(std::string(kPKI) + "/ca.crt") &&
           std::filesystem::exists(std::string(kPKI) + "/private/ca.key") &&
           std::filesystem::exists(std::string(kPKI) + "/issued/server.crt") &&
           std::filesystem::exists(std::string(kPKI) + "/private/server.key");
}

bool pkiComplete() {
    return pkiIdentityComplete() &&
           std::filesystem::exists(std::string(kPKI) + "/crl.pem") &&
           std::filesystem::exists(kTLSCrypt);
}

bool generateAndValidateCRL(std::string& detail) {
    const auto result = process::runCapture(easyRSAArgs({std::string("--days=") + kCRLDays, "gen-crl"}));
    if (result.exit_code != 0) {
        detail = util::trim(result.output);
        return false;
    }
    const auto crl = std::string(kPKI) + "/crl.pem";
    const auto verify = process::runCapture({"openssl", "crl", "-in", crl, "-noout", "-nextupdate"});
    if (verify.exit_code != 0) {
        detail = "CRL gerada, mas o OpenSSL nao conseguiu valida-la: " + util::trim(verify.output);
        return false;
    }
    detail = util::trim(verify.output);
    return true;
}

bool pkiHasAnything() {
    std::error_code ec;
    if (!std::filesystem::exists(kPKI)) return std::filesystem::exists(kTLSCrypt);
    return !std::filesystem::is_empty(kPKI, ec) || std::filesystem::exists(kTLSCrypt);
}

bool nonEmptyRegularFile(const std::filesystem::path& path) {
    std::error_code ec;
    if (!std::filesystem::is_regular_file(path, ec) || ec) return false;
    const auto size = std::filesystem::file_size(path, ec);
    return !ec && size > 0;
}

bool validateRuntimeAssets(std::string& detail) {
    const std::string ca = std::string(kPKI) + "/ca.crt";
    const std::string cert = std::string(kPKI) + "/issued/server.crt";
    const std::string key = std::string(kPKI) + "/private/server.key";
    const std::string crl = std::string(kPKI) + "/crl.pem";

    const std::vector<std::string> required{ca, cert, key, crl, kServerCRL, kTLSCrypt};
    for (const auto& path : required) {
        if (!nonEmptyRegularFile(path)) {
            detail = "Arquivo OpenVPN ausente ou vazio: " + path;
            return false;
        }
    }

    const std::vector<std::vector<std::string>> checks{
        {"openssl", "x509", "-in", ca, "-noout", "-checkend", "0"},
        {"openssl", "x509", "-in", cert, "-noout", "-checkend", "0"},
        {"openssl", "pkey", "-in", key, "-noout", "-check"},
        {"openssl", "verify", "-CAfile", ca, cert},
        {"openssl", "crl", "-in", crl, "-noout", "-nextupdate"}
    };
    for (const auto& args : checks) {
        const auto result = process::runCapture(args);
        if (result.exit_code != 0) {
            detail = "Falha ao validar material criptografico OpenVPN: " + util::trim(result.output);
            return false;
        }
    }

    const auto tls = util::readFile(kTLSCrypt);
    if (tls.find("-----BEGIN OpenVPN Static key V1-----") == std::string::npos ||
        tls.find("-----END OpenVPN Static key V1-----") == std::string::npos) {
        detail = "Chave tls-crypt nao esta no formato OpenVPN Static key V1.";
        return false;
    }

    detail = "CA, certificado, chave privada, CRL e tls-crypt validados.";
    return true;
}

void securePKI() {
    ::chmod(kDir, 0700);
    ::chmod(kPKI, 0700);
    ::chmod(kClients, 0700);
    ::chmod((std::string(kPKI) + "/private").c_str(), 0700);
    ::chmod((std::string(kPKI) + "/private/ca.key").c_str(), 0600);
    ::chmod((std::string(kPKI) + "/private/server.key").c_str(), 0600);
    ::chmod(kEasyRSAVars, 0600);
    ::chmod(kTLSCrypt, 0600);
    ::chmod((std::string(kPKI) + "/crl.pem").c_str(), 0644);
}


} // namespace

const char* OpenVPNManager::managerConfigPath() { return kManagerConfig; }
const char* OpenVPNManager::serverConfigPath() { return kServerConfig; }
const char* OpenVPNManager::pkiPath() { return kPKI; }
const char* OpenVPNManager::clientsPath() { return kClients; }
const char* OpenVPNManager::serviceName() { return kService; }

bool OpenVPNManager::validateConfig(const OpenVPNConfig& input, std::string& error) {
    const std::string protocol = util::lower(input.protocol);
    if (!validEndpoint(input.endpoint)) {
        error = "Endpoint invalido. Informe IPv4, IPv6 ou hostname sem espacos.";
        return false;
    }
    if (input.port < 1 || input.port > 65535) {
        error = "Porta OpenVPN deve estar entre 1 e 65535.";
        return false;
    }
    if (protocol != "udp" && protocol != "tcp") {
        error = "Protocolo deve ser udp ou tcp.";
        return false;
    }
    if (!validPrivate24(input.network)) {
        error = "Rede VPN deve ser uma rede privada RFC1918 /24 terminada em .0.";
        return false;
    }
    if (input.netmask != "255.255.255.0") {
        error = "Nesta versao a mascara suportada e 255.255.255.0 (/24).";
        return false;
    }
    error.clear();
    return true;
}

bool OpenVPNManager::validateClientName(const std::string& name, std::string& error) {
    static const std::regex re(R"(^[A-Za-z0-9_-]{1,48}$)");
    if (!std::regex_match(name, re) || name == "server") {
        error = "Nome invalido. Use 1-48 letras, numeros, _ ou -, exceto 'server'.";
        return false;
    }
    error.clear();
    return true;
}

std::optional<OpenVPNConfig> OpenVPNManager::loadConfig() {
    std::ifstream in(kManagerConfig);
    if (!in) return std::nullopt;
    OpenVPNConfig c;
    bool haveEndpoint = false;
    std::string line;
    try {
        while (std::getline(in, line)) {
            line = util::trim(std::move(line));
            if (line.empty() || line[0] == '#') continue;
            const auto pos = line.find('=');
            if (pos == std::string::npos) continue;
            const auto key = util::trim(line.substr(0, pos));
            const auto value = util::trim(line.substr(pos + 1));
            if (key == "endpoint") { c.endpoint = value; haveEndpoint = true; }
            else if (key == "port") c.port = std::stoi(value);
            else if (key == "protocol") c.protocol = util::lower(value);
            else if (key == "network") c.network = value;
            else if (key == "netmask") c.netmask = value;
        }
    } catch (...) {
        return std::nullopt;
    }
    std::string error;
    if (!haveEndpoint || !validateConfig(c, error)) return std::nullopt;
    return c;
}

std::vector<OpenVPNClientInfo> OpenVPNManager::listClients() {
    std::vector<OpenVPNClientInfo> out;
    std::error_code ec;
    if (!std::filesystem::exists(kClients)) return out;
    for (const auto& entry : std::filesystem::directory_iterator(kClients, ec)) {
        if (ec) break;
        if (!entry.is_regular_file() || entry.path().extension() != ".ovpn") continue;
        const auto name = entry.path().stem().string();
        std::string error;
        if (!validateClientName(name, error)) continue;
        out.push_back({name, entry.path().string()});
    }
    std::sort(out.begin(), out.end(), [](const auto& a, const auto& b) { return a.name < b.name; });
    return out;
}

OpenVPNStatus OpenVPNManager::status() {
    OpenVPNStatus s;
    s.packages_installed = std::filesystem::exists(kOpenVPN) && std::filesystem::exists(kEasyRSA);
    s.pki_ready = pkiComplete();
    s.config = loadConfig();
    s.configured = s.config.has_value() && std::filesystem::exists(kServerConfig);
    s.active = process::runCapture({"systemctl", "is-active", "--quiet", kService}).exit_code == 0;
    s.enabled = process::runCapture({"systemctl", "is-enabled", "--quiet", kService}).exit_code == 0;
    s.clients = listClients().size();
    return s;
}

int OpenVPNManager::installPackages() {
    if (::geteuid() != 0) return 2;
    if (process::run({"apt-get", "update"}) != 0) return 3;
    if (process::run({"apt-get", "install", "-y", "openvpn", "openssl", "ca-certificates", "curl", "tar"}) != 0) return 4;
    std::string installer = kEasyRSAInstaller;
    if (!std::filesystem::exists(installer) && std::filesystem::exists("extras/install-easyrsa.sh")) installer = "extras/install-easyrsa.sh";
    if (!std::filesystem::exists(installer)) return 5;
    return process::run({"bash", installer});
}

std::string OpenVPNManager::renderEasyRSAVars() {
    std::ostringstream out;
    out << "# Gerenciado por SSH Manager - Easy-RSA 3.2.6\n";
    out << "set_var EASYRSA_CA_EXPIRE 3650\n";
    out << "set_var EASYRSA_CERT_EXPIRE 3650\n";
    out << "set_var EASYRSA_CRL_DAYS " << kCRLDays << "\n";
    out << "set_var EASYRSA_DIGEST sha256\n";
    return out.str();
}

std::string OpenVPNManager::renderServerConfig(const OpenVPNConfig& input) {
    const std::string protocol = util::lower(input.protocol);
    std::ostringstream out;
    out << "# Gerenciado por SSH Manager. OpenVPN 2.6+\n";
    out << "port " << input.port << '\n';
    out << "proto " << (protocol == "tcp" ? "tcp-server" : "udp") << '\n';
    out << "dev tun\n";
    out << "topology subnet\n";
    out << "server " << input.network << ' ' << input.netmask << '\n';
    out << "ca " << kPKI << "/ca.crt\n";
    out << "cert " << kPKI << "/issued/server.crt\n";
    out << "key " << kPKI << "/private/server.key\n";
    out << "crl-verify " << kServerCRL << "\n";
    out << "dh none\n";
    out << "tls-crypt " << kTLSCrypt << '\n';
    out << "tls-version-min 1.2\n";
    out << "data-ciphers AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305\n";
    out << "keepalive 10 120\n";
    out << "persist-key\n";
    out << "persist-tun\n";
    out << "user nobody\n";
    out << "group nogroup\n";
    out << "verb 3\n";
    if (protocol == "udp") out << "explicit-exit-notify 1\n";
    return out.str();
}

std::string OpenVPNManager::renderClientProfile(const OpenVPNConfig& input,
                                                const std::string& client_name,
                                                const std::string& ca,
                                                const std::string& cert,
                                                const std::string& key,
                                                const std::string& tls_crypt) {
    const std::string protocol = util::lower(input.protocol);
    std::ostringstream out;
    out << "# Cliente " << client_name << " - gerado por SSH Manager\n";
    out << "client\n";
    out << "dev tun\n";
    out << "proto " << (protocol == "tcp" ? "tcp-client" : "udp") << '\n';
    out << "remote " << input.endpoint << ' ' << input.port << '\n';
    out << "resolv-retry infinite\n";
    out << "nobind\n";
    out << "persist-key\n";
    out << "persist-tun\n";
    out << "remote-cert-tls server\n";
    out << "verify-x509-name server name\n";
    out << "tls-version-min 1.2\n";
    out << "data-ciphers AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305\n";
    out << "auth-nocache\n";
    out << "verb 3\n";
    if (protocol == "udp") out << "explicit-exit-notify 1\n";
    out << "<ca>\n" << ca << "</ca>\n";
    out << "<cert>\n" << cert << "</cert>\n";
    out << "<key>\n" << key << "</key>\n";
    out << "<tls-crypt>\n" << tls_crypt;
    if (!tls_crypt.empty() && tls_crypt.back() != '\n') out << '\n';
    out << "</tls-crypt>\n";
    return out.str();
}

int OpenVPNManager::initialize(const OpenVPNConfig& input, std::string& message) {
    if (::geteuid() != 0) { message = "Execute como root."; return 2; }
    if (!std::filesystem::exists(kOpenVPN) || !std::filesystem::exists(kEasyRSA)) {
        message = "OpenVPN/Easy-RSA nao instalados. Use a opcao de instalar dependencias.";
        return 3;
    }

    OpenVPNConfig config = input;
    config.protocol = util::lower(config.protocol);
    std::string error;
    if (!validateConfig(config, error)) { message = error; return 4; }

    std::error_code ec;
    std::filesystem::create_directories(kDir, ec);
    if (ec) { message = "Falha ao criar diretorio OpenVPN: " + ec.message(); return 5; }
    std::filesystem::create_directories(kClients, ec);
    if (ec) { message = "Falha ao criar diretorio de clientes: " + ec.message(); return 5; }
    std::filesystem::create_directories("/etc/openvpn/server", ec);
    if (ec) { message = "Falha ao criar /etc/openvpn/server: " + ec.message(); return 5; }
    if (!util::ensureDirectory(kBackupDir, 0700)) { message = "Falha ao preparar diretorio privado de backup."; return 5; }
    ::chmod(kDir, 0700);
    ::chmod(kClients, 0700);

    if (!pkiComplete()) {
        const bool identityReady = pkiIdentityComplete();
        if (pkiHasAnything() && !identityReady) {
            message = "PKI OpenVPN parcial/inconsistente encontrada. CA ou identidade do servidor estao incompletas; o manager nao as sobrescreveu.";
            return 6;
        }
        if (!identityReady) {
            if (process::run({kEasyRSA, "--batch", std::string("--pki-dir=") + kPKI, "init-pki"}) != 0) { message = "Falha ao inicializar PKI Easy-RSA."; return 7; }
        }
        if (!util::writeFileAtomic(kEasyRSAVars, renderEasyRSAVars(), 0600)) {
            message = "Falha ao gravar vars da PKI Easy-RSA.";
            return 7;
        }
        if (!identityReady) {
            auto caArgs = easyRSAArgs({"--days=3650", "--req-cn=SSHManager-CA", "build-ca", "nopass"});
            if (process::run(caArgs) != 0) { message = "Falha ao criar CA OpenVPN."; return 8; }
            if (process::run(easyRSAArgs({"--days=3650", "build-server-full", "server", "nopass"})) != 0) { message = "Falha ao criar certificado do servidor."; return 9; }
        }
        std::string crlDetail;
        if (!std::filesystem::exists(std::string(kPKI) + "/crl.pem") && !generateAndValidateCRL(crlDetail)) {
            message = "Falha ao gerar CRL com Easy-RSA: " + crlDetail;
            return 10;
        }
        if (std::filesystem::exists(std::string(kPKI) + "/crl.pem")) {
            const auto crlVerify = process::runCapture({"openssl", "crl", "-in", std::string(kPKI) + "/crl.pem", "-noout", "-nextupdate"});
            if (crlVerify.exit_code != 0) { message = "CRL OpenVPN invalida: " + util::trim(crlVerify.output); return 10; }
        }
        if (!std::filesystem::exists(kTLSCrypt) && process::run({kOpenVPN, "--genkey", "tls-crypt", kTLSCrypt}) != 0) { message = "Falha ao gerar chave tls-crypt."; return 11; }
        securePKI();
        std::filesystem::copy_file(std::string(kPKI) + "/crl.pem", kServerCRL, std::filesystem::copy_options::overwrite_existing, ec);
        if (ec || ::chmod(kServerCRL, 0644) != 0) { message = "Falha ao publicar CRL para o daemon OpenVPN."; return 11; }
    } else if (!std::filesystem::exists(kServerCRL)) {
        std::filesystem::copy_file(std::string(kPKI) + "/crl.pem", kServerCRL, std::filesystem::copy_options::overwrite_existing, ec);
        if (ec || ::chmod(kServerCRL, 0644) != 0) { message = "Falha ao publicar CRL para o daemon OpenVPN."; return 11; }
    }

    const bool hadManager = std::filesystem::exists(kManagerConfig);
    const bool hadServer = std::filesystem::exists(kServerConfig);
    const bool wasActive = process::runCapture({"systemctl", "is-active", "--quiet", kService}).exit_code == 0;
    const auto suffix = util::timestamp();
    const std::filesystem::path managerBackup = std::string(kBackupDir) + "/openvpn-manager-" + suffix + ".conf";
    const std::filesystem::path serverBackup = std::string(kBackupDir) + "/openvpn-server-" + suffix + ".conf";
    if ((hadManager && !util::backupFile(kManagerConfig, managerBackup)) ||
        (hadServer && !util::backupFile(kServerConfig, serverBackup))) {
        message = "Falha ao criar backup da configuracao OpenVPN atual.";
        return 12;
    }

    if (!util::writeFileAtomic(kManagerConfig, renderManagerConfig(config), 0600)) {
        message = "Falha ao gravar configuracao do manager.";
        return 12;
    }
    if (!util::writeFileAtomic(kServerConfig, renderServerConfig(config), 0600)) {
        (void)util::restoreFile(kManagerConfig, managerBackup, hadManager);
        message = "Falha ao gravar server.conf; rollback executado.";
        return 13;
    }

    std::string assetDetail;
    if (!validateRuntimeAssets(assetDetail)) {
        (void)util::restoreFile(kManagerConfig, managerBackup, hadManager);
        (void)util::restoreFile(kServerConfig, serverBackup, hadServer);
        message = "Material OpenVPN invalido; rollback executado. " + assetDetail;
        return 14;
    }

    if (wasActive && process::run({"systemctl", "restart", kService}) != 0) {
        (void)util::restoreFile(kManagerConfig, managerBackup, hadManager);
        (void)util::restoreFile(kServerConfig, serverBackup, hadServer);
        if (hadServer) process::run({"systemctl", "restart", kService});
        message = "Nova configuracao nao iniciou; rollback executado.";
        return 15;
    }

    securePKI();
    message = "OpenVPN configurado em " + config.endpoint + ':' + std::to_string(config.port) +
              "/" + config.protocol + " usando rede " + config.network + "/24. Nenhuma regra de NAT/firewall foi criada.";
    return 0;
}

int OpenVPNManager::createClient(const std::string& name, std::string& message) {
    if (::geteuid() != 0) { message = "Execute como root."; return 2; }
    std::string error;
    if (!validateClientName(name, error)) { message = error; return 3; }
    const auto config = loadConfig();
    if (!config || !pkiComplete()) { message = "Inicialize o servidor OpenVPN primeiro."; return 4; }
    const auto profile = std::filesystem::path(kClients) / (name + ".ovpn");
    if (std::filesystem::exists(profile) || std::filesystem::exists(std::string(kPKI) + "/issued/" + name + ".crt")) {
        message = "Cliente ja existe: " + name;
        return 5;
    }

    if (process::run(easyRSAArgs({"--days=3650", "build-client-full", name, "nopass"})) != 0) {
        message = "Falha ao criar certificado do cliente.";
        return 6;
    }

    const auto ca = pemCertificate(util::readFile(std::string(kPKI) + "/ca.crt"));
    const auto cert = pemCertificate(util::readFile(std::string(kPKI) + "/issued/" + name + ".crt"));
    const auto key = pemPrivateKey(util::readFile(std::string(kPKI) + "/private/" + name + ".key"));
    const auto tls = util::readFile(kTLSCrypt);
    if (ca.empty() || cert.empty() || key.empty() || tls.empty()) {
        message = "Certificados foram criados, mas nao foi possivel montar o perfil .ovpn.";
        return 7;
    }

    std::error_code ec;
    std::filesystem::create_directories(kClients, ec);
    ::chmod(kClients, 0700);
    if (!util::writeFileAtomic(profile, renderClientProfile(*config, name, ca, cert, key, tls), 0600)) {
        message = "Falha ao gravar perfil .ovpn.";
        return 8;
    }
    message = "Cliente criado. Perfil: " + profile.string();
    return 0;
}

int OpenVPNManager::revokeClient(const std::string& name, std::string& message) {
    if (::geteuid() != 0) { message = "Execute como root."; return 2; }
    std::string error;
    if (!validateClientName(name, error)) { message = error; return 3; }
    const auto issued = std::filesystem::path(kPKI) / "issued" / (name + ".crt");
    if (!std::filesystem::exists(issued)) { message = "Certificado ativo nao encontrado para " + name + '.'; return 4; }

    const int rc = process::run(easyRSAArgs({"revoke-issued", name, "cessationOfOperation"}));
    if (rc != 0) { message = "Falha ao revogar certificado."; return 5; }
    std::string crlDetail;
    if (!generateAndValidateCRL(crlDetail)) { message = "Certificado revogado, mas falhou ao atualizar CRL: " + crlDetail; return 6; }
    ::chmod((std::string(kPKI) + "/crl.pem").c_str(), 0644);
    std::error_code ec;
    std::filesystem::copy_file(std::string(kPKI) + "/crl.pem", kServerCRL, std::filesystem::copy_options::overwrite_existing, ec);
    if (ec || ::chmod(kServerCRL, 0644) != 0) { message = "Certificado revogado, mas falhou ao publicar a nova CRL."; return 7; }


    std::filesystem::remove(std::filesystem::path(kClients) / (name + ".ovpn"), ec);
    if (process::runCapture({"systemctl", "is-active", "--quiet", kService}).exit_code == 0) {
        process::run({"systemctl", "reload-or-restart", kService});
    }
    message = "Cliente revogado e CRL atualizada: " + name;
    return 0;
}

std::string OpenVPNManager::profilePath(const std::string& name) {
    std::string error;
    if (!validateClientName(name, error)) return {};
    const auto path = std::filesystem::path(kClients) / (name + ".ovpn");
    return std::filesystem::exists(path) ? path.string() : std::string{};
}

int OpenVPNManager::control(const std::string& action) {
    if (::geteuid() != 0) return 2;
    if (action != "start" && action != "stop" && action != "restart" && action != "enable" && action != "disable") return 3;
    if ((action == "start" || action == "restart" || action == "enable") && (!pkiComplete() || !loadConfig())) return 4;
    return process::run({"systemctl", action, kService});
}

std::string OpenVPNManager::logs(int lines) {
    lines = std::clamp(lines, 1, 200);
    return process::runCapture({"journalctl", "-u", kService, "-n", std::to_string(lines), "--no-pager"}).output;
}

} // namespace sshmanager
