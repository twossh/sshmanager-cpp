#include "backup_manager.hpp"
#include "badvpn_manager.hpp"
#include "dnstt_manager.hpp"
#include "openvpn_manager.hpp"
#include "service_manager.hpp"
#include "stunnel_manager.hpp"
#include "sshd_manager.hpp"
#include "system_info.hpp"
#include "tui.hpp"
#include "user_manager.hpp"
#include "version.hpp"

#include <algorithm>
#include <iostream>
#include <string>
#include <unistd.h>

namespace {

void help(const char* p) {
    std::cout << "SSH Manager " << sshmanager::kVersion << " - gerenciamento local da VPS\n\n"
              << "Uso:\n  " << p << "                         Abre o TUI\n"
              << "  " << p << " dashboard               Resumo local\n"
              << "  " << p << " users                   Lista contas SSH locais\n"
              << "  " << p << " services                Lista servicos gerenciados\n"
              << "  " << p << " ssh-validate            Executa sshd -t\n"
              << "  " << p << " dnstt status            Status do SlowDNS\n"
              << "  " << p << " dnstt install           Instala/atualiza dnstt-server\n"
              << "  " << p << " dnstt configure DOMINIO [UDP] [SSH] [MTU]\n"
              << "  " << p << " dnstt pubkey            Exibe somente a chave publica\n"
              << "  " << p << " dnstt start|stop|restart|enable|disable\n"
              << "  " << p << " dnstt logs [LINHAS]     Logs do systemd\n"
              << "  " << p << " openvpn status          Status do OpenVPN\n"
              << "  " << p << " openvpn install         Instala OpenVPN/Easy-RSA\n"
              << "  " << p << " openvpn init ENDPOINT [PORTA] [udp|tcp] [REDE]\n"
              << "  " << p << " openvpn clients         Lista clientes OpenVPN\n"
              << "  " << p << " openvpn add-client NOME Cria cliente e perfil .ovpn\n"
              << "  " << p << " openvpn revoke-client NOME\n"
              << "  " << p << " openvpn profile NOME    Mostra caminho do .ovpn\n"
              << "  " << p << " openvpn start|stop|restart|enable|disable\n"
              << "  " << p << " openvpn logs [LINHAS]   Logs do OpenVPN\n"
              << "  " << p << " tls status              Status do SSL/TLS stunnel\n"
              << "  " << p << " tls install             Instala stunnel4/OpenSSL\n"
              << "  " << p << " tls self-signed ID [DIAS]  Gera certificado autoassinado\n"
              << "  " << p << " tls use-cert CERT KEY   Importa certificado/chave PEM\n"
              << "  " << p << " tls configure [TLS] [SSH]  Configura TLS -> OpenSSH local\n"
              << "  " << p << " tls cert-info           Exibe certificado e fingerprint\n"
              << "  " << p << " tls start|stop|restart|enable|disable\n"
              << "  " << p << " tls logs [LINHAS]       Logs do stunnel\n"
              << "  " << p << " badvpn status            Status do BadVPN UDPGW\n"
              << "  " << p << " badvpn install           Compila/atualiza UDPGW pinado\n"
              << "  " << p << " badvpn configure [PORTA] [CLIENTES] [CONEXOES] [LOGLEVEL]\n"
              << "  " << p << " badvpn start|stop|restart|enable|disable\n"
              << "  " << p << " badvpn logs [LINHAS]     Logs do BadVPN UDPGW\n"
              << "  " << p << " backup list             Lista backups locais\n"
              << "  " << p << " backup create [ROTULO]  Cria backup protegido\n"
              << "  " << p << " backup verify ARQUIVO   Verifica SHA-256/estrutura\n"
              << "  " << p << " backup restore ARQUIVO  Restaura configuracao gerenciada\n"
              << "  " << p << " --version               Mostra a versao\n";
}

int parseInt(const char* text, int fallback) {
    try {
        std::size_t pos = 0;
        const int value = std::stoi(text, &pos);
        return pos == std::string(text).size() ? value : fallback;
    } catch (...) {
        return fallback;
    }
}

void printDNSTTStatus() {
    const auto st = sshmanager::DNSTTManager::status();
    std::cout << "installed=" << (st.installed ? "yes" : "no") << '\n'
              << "keys=" << (st.keys_ready ? "ready" : "missing") << '\n'
              << "configured=" << (st.configured ? "yes" : "no") << '\n'
              << "active=" << (st.active ? "yes" : "no") << '\n'
              << "enabled=" << (st.enabled ? "yes" : "no") << '\n';
    if (st.config) {
        std::cout << "domain=" << st.config->domain << '\n'
                  << "udp_port=" << st.config->udp_port << '\n'
                  << "target=127.0.0.1:" << st.config->ssh_port << '\n'
                  << "mtu=" << st.config->mtu << '\n';
    }
    if (!st.public_key.empty()) std::cout << "public_key=" << st.public_key << '\n';
}

int handleDNSTT(int argc, char* argv[]) {
    if (argc < 3) {
        printDNSTTStatus();
        return 0;
    }
    const std::string action = argv[2];
    if (action == "status") { printDNSTTStatus(); return 0; }
    if (action == "install") return sshmanager::DNSTTManager::installComponent();
    if (action == "pubkey") {
        const auto key = sshmanager::DNSTTManager::publicKey();
        if (key.empty()) { std::cerr << "Chave publica indisponivel.\n"; return 3; }
        std::cout << key << '\n';
        return 0;
    }
    if (action == "configure") {
        if (argc < 4) {
            std::cerr << "Uso: sshmanager dnstt configure DOMINIO [UDP] [SSH] [MTU]\n";
            return 2;
        }
        sshmanager::DNSTTConfig c;
        c.domain = argv[3];
        if (argc >= 5) c.udp_port = parseInt(argv[4], -1);
        if (argc >= 6) c.ssh_port = parseInt(argv[5], -1);
        else c.ssh_port = sshmanager::SSHDManager::effectiveSettings().port;
        if (argc >= 7) c.mtu = parseInt(argv[6], -1);
        std::string message;
        const int rc = sshmanager::DNSTTManager::configure(c, message);
        std::cout << message << '\n';
        return rc;
    }
    if (action == "logs") {
        const int lines = argc >= 4 ? std::clamp(parseInt(argv[3], 40), 1, 200) : 40;
        std::cout << sshmanager::DNSTTManager::logs(lines);
        return 0;
    }
    if (action == "start" || action == "stop" || action == "restart" || action == "enable" || action == "disable") {
        return sshmanager::DNSTTManager::control(action);
    }
    std::cerr << "Acao dnstt desconhecida: " << action << '\n';
    return 2;
}

void printOpenVPNStatus() {
    const auto st = sshmanager::OpenVPNManager::status();
    std::cout << "packages=" << (st.packages_installed ? "installed" : "missing") << '\n'
              << "pki=" << (st.pki_ready ? "ready" : "missing") << '\n'
              << "configured=" << (st.configured ? "yes" : "no") << '\n'
              << "active=" << (st.active ? "yes" : "no") << '\n'
              << "enabled=" << (st.enabled ? "yes" : "no") << '\n'
              << "clients=" << st.clients << '\n';
    if (st.config) {
        std::cout << "endpoint=" << st.config->endpoint << '\n'
                  << "port=" << st.config->port << '\n'
                  << "protocol=" << st.config->protocol << '\n'
                  << "network=" << st.config->network << "/24\n";
    }
}

int handleOpenVPN(int argc, char* argv[]) {
    if (argc < 3) { printOpenVPNStatus(); return 0; }
    const std::string action = argv[2];
    if (action == "status") { printOpenVPNStatus(); return 0; }
    if (action == "install") return sshmanager::OpenVPNManager::installPackages();
    if (action == "init") {
        if (argc < 4) {
            std::cerr << "Uso: sshmanager openvpn init ENDPOINT [PORTA] [udp|tcp] [REDE_PRIVADA_/24]\n";
            return 2;
        }
        sshmanager::OpenVPNConfig c;
        c.endpoint = argv[3];
        if (argc >= 5) c.port = parseInt(argv[4], -1);
        if (argc >= 6) c.protocol = argv[5];
        if (argc >= 7) c.network = argv[6];
        std::string message;
        const int rc = sshmanager::OpenVPNManager::initialize(c, message);
        std::cout << message << '\n';
        return rc;
    }
    if (action == "clients") {
        for (const auto& client : sshmanager::OpenVPNManager::listClients()) {
            std::cout << client.name << '\t' << client.profile_path << '\n';
        }
        return 0;
    }
    if (action == "add-client" || action == "revoke-client" || action == "profile") {
        if (argc < 4) { std::cerr << "Informe o nome do cliente.\n"; return 2; }
        const std::string name = argv[3];
        if (action == "profile") {
            const auto path = sshmanager::OpenVPNManager::profilePath(name);
            if (path.empty()) { std::cerr << "Perfil nao encontrado.\n"; return 3; }
            std::cout << path << '\n';
            return 0;
        }
        std::string message;
        const int rc = action == "add-client"
            ? sshmanager::OpenVPNManager::createClient(name, message)
            : sshmanager::OpenVPNManager::revokeClient(name, message);
        std::cout << message << '\n';
        return rc;
    }
    if (action == "logs") {
        const int lines = argc >= 4 ? std::clamp(parseInt(argv[3], 40), 1, 200) : 40;
        std::cout << sshmanager::OpenVPNManager::logs(lines);
        return 0;
    }
    if (action == "start" || action == "stop" || action == "restart" || action == "enable" || action == "disable") {
        return sshmanager::OpenVPNManager::control(action);
    }
    std::cerr << "Acao OpenVPN desconhecida: " << action << '\n';
    return 2;
}

void printTLSStatus() {
    const auto st = sshmanager::StunnelManager::status();
    std::cout << "packages=" << (st.packages_installed ? "installed" : "missing") << '\n'
              << "certificate=" << (st.certificate_ready ? "ready" : "missing") << '\n'
              << "configured=" << (st.configured ? "yes" : "no") << '\n'
              << "active=" << (st.active ? "yes" : "no") << '\n'
              << "enabled=" << (st.enabled ? "yes" : "no") << '\n';
    if (st.config) {
        std::cout << "listen=0.0.0.0:" << st.config->listen_port << '\n'
                  << "target=127.0.0.1:" << st.config->ssh_port << '\n';
    }
    if (!st.certificate_subject.empty()) std::cout << "subject=" << st.certificate_subject << '\n';
    if (!st.certificate_not_after.empty()) std::cout << "not_after=" << st.certificate_not_after << '\n';
    if (!st.certificate_fingerprint.empty()) std::cout << "fingerprint=" << st.certificate_fingerprint << '\n';
}

int handleTLS(int argc, char* argv[]) {
    if (argc < 3) { printTLSStatus(); return 0; }
    const std::string action = argv[2];
    if (action == "status") { printTLSStatus(); return 0; }
    if (action == "install") return sshmanager::StunnelManager::installPackages();
    if (action == "self-signed") {
        if (argc < 4) {
            std::cerr << "Uso: sshmanager tls self-signed HOSTNAME_OU_IP [DIAS]\n";
            return 2;
        }
        const int days = argc >= 5 ? parseInt(argv[4], -1) : 365;
        std::string message;
        const int rc = sshmanager::StunnelManager::generateSelfSigned(argv[3], days, message);
        std::cout << message << '\n';
        return rc;
    }
    if (action == "use-cert") {
        if (argc < 5) {
            std::cerr << "Uso: sshmanager tls use-cert CERTIFICADO_PEM CHAVE_PRIVADA_PEM\n";
            return 2;
        }
        std::string message;
        const int rc = sshmanager::StunnelManager::installCertificate(argv[3], argv[4], message);
        std::cout << message << '\n';
        return rc;
    }
    if (action == "configure") {
        sshmanager::StunnelConfig c;
        if (const auto current = sshmanager::StunnelManager::loadConfig()) c = *current;
        else c.ssh_port = sshmanager::SSHDManager::effectiveSettings().port;
        if (argc >= 4) c.listen_port = parseInt(argv[3], -1);
        if (argc >= 5) c.ssh_port = parseInt(argv[4], -1);
        std::string message;
        const int rc = sshmanager::StunnelManager::configure(c, message);
        std::cout << message << '\n';
        return rc;
    }
    if (action == "cert-info") {
        std::cout << sshmanager::StunnelManager::certificateInfo();
        return 0;
    }
    if (action == "logs") {
        const int lines = argc >= 4 ? std::clamp(parseInt(argv[3], 40), 1, 200) : 40;
        std::cout << sshmanager::StunnelManager::logs(lines);
        return 0;
    }
    if (action == "start" || action == "stop" || action == "restart" || action == "enable" || action == "disable") {
        return sshmanager::StunnelManager::control(action);
    }
    std::cerr << "Acao TLS desconhecida: " << action << '\n';
    return 2;
}



int handleBackup(int argc, char* argv[]) {
    const std::string action = argc >= 3 ? argv[2] : "list";
    if (action == "list") {
        if (::geteuid() != 0) { std::cerr << "Listagem de backups exige root.\n"; return 2; }
        const auto backups = sshmanager::BackupManager::list();
        if (backups.empty()) std::cout << "Nenhum backup local.\n";
        for (const auto& backup : backups) {
            std::cout << backup.path << '\t' << backup.size << '\t'
                      << (backup.checksum_present ? "sha256=yes" : "sha256=no") << '\n';
        }
        return 0;
    }
    if (action == "create") {
        const std::string label = argc >= 4 ? argv[3] : "";
        std::string path, message;
        const int rc = sshmanager::BackupManager::create(label, path, message);
        std::cout << message << '\n';
        if (!path.empty()) std::cout << "archive=" << path << '\n';
        return rc;
    }
    if (action == "verify" || action == "restore") {
        if (argc < 4) {
            std::cerr << "Uso: sshmanager backup " << action << " ARQUIVO.tar.gz\n";
            return 2;
        }
        std::string message;
        const int rc = action == "verify"
            ? sshmanager::BackupManager::verify(argv[3], message)
            : sshmanager::BackupManager::restore(argv[3], message);
        std::cout << message << '\n';
        return rc;
    }
    std::cerr << "Acao backup desconhecida: " << action << '\n';
    return 2;
}

void printBadVPNStatus() {
    const auto st = sshmanager::BadVPNManager::status();
    std::cout << "installed=" << (st.installed ? "yes" : "no") << '\n'
              << "configured=" << (st.configured ? "yes" : "no") << '\n'
              << "active=" << (st.active ? "yes" : "no") << '\n'
              << "enabled=" << (st.enabled ? "yes" : "no") << '\n'
              << "source_commit=" << sshmanager::BadVPNManager::sourceCommit() << '\n';
    if (st.config) {
        std::cout << "listen=127.0.0.1:" << st.config->port << '\n'
                  << "max_clients=" << st.config->max_clients << '\n'
                  << "max_connections_per_client=" << st.config->max_connections_per_client << '\n'
                  << "loglevel=" << st.config->loglevel << '\n';
    }
}

int handleBadVPN(int argc, char* argv[]) {
    if (argc < 3) { printBadVPNStatus(); return 0; }
    const std::string action = argv[2];
    if (action == "status") { printBadVPNStatus(); return 0; }
    if (action == "install") {
        std::string message;
        const int rc = sshmanager::BadVPNManager::installOrUpdate(message);
        std::cout << message << '\n';
        return rc;
    }
    if (action == "configure") {
        sshmanager::BadVPNConfig config;
        if (const auto current = sshmanager::BadVPNManager::loadConfig()) config = *current;
        if (argc >= 4) config.port = parseInt(argv[3], -1);
        if (argc >= 5) config.max_clients = parseInt(argv[4], -1);
        if (argc >= 6) config.max_connections_per_client = parseInt(argv[5], -1);
        if (argc >= 7) config.loglevel = argv[6];
        std::string message;
        const int rc = sshmanager::BadVPNManager::configure(config, message);
        std::cout << message << '\n';
        return rc;
    }
    if (action == "logs") {
        const int lines = argc >= 4 ? std::clamp(parseInt(argv[3], 40), 1, 200) : 40;
        std::cout << sshmanager::BadVPNManager::logs(lines);
        return 0;
    }
    if (action == "start" || action == "stop" || action == "restart" || action == "enable" || action == "disable") {
        return sshmanager::BadVPNManager::control(action);
    }
    std::cerr << "Acao BadVPN desconhecida: " << action << '\n';
    return 2;
}

} // namespace

int main(int argc, char* argv[]) {
    if (argc > 1) {
        const std::string cmd = argv[1];
        if (cmd == "--version" || cmd == "-V") { std::cout << "sshmanager " << sshmanager::kVersion << '\n'; return 0; }
        if (cmd == "--help" || cmd == "-h" || cmd == "help") { help(argv[0]); return 0; }
        if (cmd == "dashboard") {
            const auto i = sshmanager::collectSystemInfo();
            std::cout << i.hostname << '\t' << i.os << '\t' << sshmanager::formatBytes(i.memory_used) << '/' << sshmanager::formatBytes(i.memory_total) << '\t' << sshmanager::formatBytes(i.disk_used) << '/' << sshmanager::formatBytes(i.disk_total) << '\n';
            return 0;
        }
        if (cmd == "users") {
            for (const auto& u : sshmanager::UserManager::listUsers()) std::cout << u.username << '\t' << u.uid << '\t' << (u.locked ? "locked" : "active") << '\t' << u.online_sessions << '\t' << u.expires << '\n';
            return 0;
        }
        if (cmd == "services") {
            for (const auto& s : sshmanager::ServiceManager::all()) std::cout << s.id << '\t' << (s.installed ? "installed" : "missing") << '\t' << (s.active ? "active" : "inactive") << '\n';
            return 0;
        }
        if (cmd == "ssh-validate") return sshmanager::SSHDManager::validate();
        if (cmd == "dnstt") return handleDNSTT(argc, argv);
        if (cmd == "openvpn") return handleOpenVPN(argc, argv);
        if (cmd == "tls" || cmd == "stunnel") return handleTLS(argc, argv);
        if (cmd == "badvpn") return handleBadVPN(argc, argv);
        if (cmd == "backup") return handleBackup(argc, argv);
        help(argv[0]);
        return 2;
    }
    if (::geteuid() != 0) std::cerr << "Aviso: operacoes de alteracao exigem root.\n";
    sshmanager::TUI{}.run();
    return 0;
}
