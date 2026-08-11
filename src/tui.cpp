#include "tui.hpp"
#include "backup_manager.hpp"
#include "badvpn_manager.hpp"
#include "service_manager.hpp"
#include "dnstt_manager.hpp"
#include "openvpn_manager.hpp"
#include "stunnel_manager.hpp"
#include "sshd_manager.hpp"
#include "system_info.hpp"
#include "user_manager.hpp"
#include "version.hpp"
#include <iomanip>
#include <iostream>
#include <limits>
#include <termios.h>
#include <unistd.h>

namespace sshmanager {
namespace {
std::string ask(const std::string& label) { std::cout << label; std::string v; std::getline(std::cin, v); return v; }
std::string secret(const std::string& label) {
    std::cout << label << std::flush;
    termios oldt{}, newt{};
    const bool tty = ::isatty(STDIN_FILENO) && ::tcgetattr(STDIN_FILENO, &oldt) == 0;
    if (tty) { newt = oldt; newt.c_lflag &= static_cast<tcflag_t>(~ECHO); ::tcsetattr(STDIN_FILENO, TCSANOW, &newt); }
    std::string v; std::getline(std::cin, v);
    if (tty) ::tcsetattr(STDIN_FILENO, TCSANOW, &oldt);
    std::cout << '\n'; return v;
}
int askInt(const std::string& label, int def) {
    const auto s = ask(label); if (s.empty()) return def;
    try { return std::stoi(s); } catch (...) { return def; }
}
void pause() { std::cout << "\nEnter para continuar..."; std::string s; std::getline(std::cin, s); }
void title(const std::string& s) { std::cout << "\033[2J\033[H\033[1;36m=== " << s << " ===\033[0m\n\n"; }
}

void TUI::dashboard() {
    title(std::string("SSH Manager ") + kVersion + " - Servidor local");
    const auto i = collectSystemInfo();
    const auto services = ServiceManager::all();
    std::cout << "Host:     " << i.hostname << "\nSistema:  " << i.os << "\nKernel:   " << i.kernel << " (" << i.architecture << ")\n";
    std::cout << "CPU:      " << i.cpu_model << " | " << i.cpu_cores << " core(s) | load " << std::fixed << std::setprecision(2) << i.load1 << '/' << i.load5 << '/' << i.load15 << "\n";
    std::cout << "RAM:      " << formatBytes(i.memory_used) << " / " << formatBytes(i.memory_total) << "\n";
    std::cout << "Disco /:  " << formatBytes(i.disk_used) << " / " << formatBytes(i.disk_total) << "\n";
    std::cout << "Uptime:   " << formatUptime(i.uptime_seconds) << "\n\nServicos:\n";
    for (const auto& s : services) std::cout << "  " << std::left << std::setw(22) << s.label << (s.installed ? (s.active ? "ATIVO" : "PARADO") : "NAO INSTALADO") << "\n";
}

void TUI::usersMenu() {
    while (true) {
        title("Contas SSH locais");
        std::cout << "1) Listar usuarios\n2) Criar usuario\n3) Alterar senha\n4) Alterar validade\n5) Bloquear usuario\n6) Desbloquear usuario\n7) Remover usuario\n0) Voltar\n\n";
        const auto op = ask("Opcao: ");
        if (op == "0") return;
        if (op == "1") {
            const auto users = UserManager::listUsers();
            std::cout << "\n" << std::left << std::setw(18) << "USUARIO" << std::setw(8) << "UID" << std::setw(12) << "ESTADO" << std::setw(14) << "SESSOES" << "VALIDADE\n";
            for (const auto& u : users) std::cout << std::setw(18) << u.username << std::setw(8) << u.uid << std::setw(12) << (u.locked ? "bloqueado" : "ativo") << std::setw(14) << u.online_sessions << u.expires << '\n';
            pause();
        } else if (op == "2") {
            const auto user = ask("Usuario: ");
            const auto pass = secret("Senha: ");
            const auto confirm = secret("Confirme a senha: ");
            const auto exp = ask("Validade YYYY-MM-DD (vazio = sem limite): ");
            if (pass != confirm) std::cout << "As senhas nao conferem. Nenhuma alteracao foi feita.\n";
            else if (!UserManager::validatePasswordInput(pass)) std::cout << "Senha invalida: nao use ':', quebra de linha e limite a 1024 caracteres.\n";
            else std::cout << (UserManager::createUser(user, pass, exp) == 0 ? "Usuario criado.\n" : "Falha ao criar usuario.\n");
            pause();
        } else if (op == "3") {
            const auto user = ask("Usuario: ");
            const auto pass = secret("Nova senha: ");
            const auto confirm = secret("Confirme a nova senha: ");
            if (pass != confirm) std::cout << "As senhas nao conferem. Nenhuma alteracao foi feita.\n";
            else if (!UserManager::validatePasswordInput(pass)) std::cout << "Senha invalida: nao use ':', quebra de linha e limite a 1024 caracteres.\n";
            else std::cout << (UserManager::changePassword(user, pass) == 0 ? "Senha alterada.\n" : "Falha.\n");
            pause();
        } else if (op == "4") {
            const auto user = ask("Usuario: "); const auto exp = ask("Validade YYYY-MM-DD (vazio = remover limite): ");
            std::cout << (UserManager::setExpiry(user, exp) == 0 ? "Validade alterada.\n" : "Falha.\n"); pause();
        } else if (op == "5" || op == "6") {
            const auto user = ask("Usuario: "); const int rc = op == "5" ? UserManager::lockUser(user) : UserManager::unlockUser(user);
            std::cout << (rc == 0 ? "Operacao concluida.\n" : "Falha.\n"); pause();
        } else if (op == "7") {
            const auto user = ask("Usuario a remover: "); const auto confirm = ask("Digite REMOVER para confirmar: ");
            if (confirm == "REMOVER") std::cout << (UserManager::removeUser(user) == 0 ? "Usuario removido.\n" : "Falha.\n");
            pause();
        }
    }
}

void TUI::sshMenu() {
    while (true) {
        title("Servidor OpenSSH");
        const auto s = SSHDManager::effectiveSettings();
        std::cout << "Servico: " << (SSHDManager::serviceActive() ? "ATIVO" : "PARADO") << "\nPorta: " << s.port << "\nPasswordAuthentication: " << s.password_authentication << "\nPermitRootLogin: " << s.permit_root_login << "\nMaxSessions: " << s.max_sessions << "\nMaxStartups: " << s.max_startups << "\n\n";
        std::cout << "1) Validar sshd -t\n2) Alterar configuracao gerenciada\n3) Recarregar SSH\n4) Reiniciar SSH\n0) Voltar\n\n";
        const auto op = ask("Opcao: "); if (op == "0") return;
        if (op == "1") { std::cout << (SSHDManager::validate() == 0 ? "Configuracao valida.\n" : "Configuracao invalida.\n"); pause(); }
        else if (op == "2") {
            SSHDSettings n = s;
            n.port = askInt("Porta SSH [atual]: ", s.port);
            const auto p = ask("PasswordAuthentication yes/no [atual]: "); if (!p.empty()) n.password_authentication = p;
            const auto r = ask("PermitRootLogin yes/no/prohibit-password [atual]: "); if (!r.empty()) n.permit_root_login = r;
            n.max_sessions = askInt("MaxSessions [atual]: ", s.max_sessions);
            const auto ms = ask("MaxStartups N ou N:P:N [atual]: "); if (!ms.empty()) n.max_startups = ms;
            std::cout << "\nATENCAO: mudar a porta pode bloquear seu acesso se firewall/provedor nao permitirem a nova porta.\n";
            if (ask("Digite APLICAR para continuar: ") == "APLICAR") { std::string msg; const int rc = SSHDManager::apply(n, msg); std::cout << msg << " (rc=" << rc << ")\n"; }
            pause();
        } else if (op == "3") { std::cout << "rc=" << SSHDManager::reload() << '\n'; pause(); }
        else if (op == "4") { if (ask("Digite REINICIAR: ") == "REINICIAR") std::cout << "rc=" << SSHDManager::restart() << '\n'; pause(); }
    }
}


void TUI::dnsttMenu() {
    while (true) {
        title("SlowDNS / dnstt");
        const auto st = DNSTTManager::status();
        std::cout << "Binario:      " << (st.installed ? "INSTALADO" : "NAO INSTALADO") << '\n';
        std::cout << "Chaves:       " << (st.keys_ready ? "OK" : "AUSENTES") << '\n';
        std::cout << "Configuracao: " << (st.configured ? "OK" : "PENDENTE") << '\n';
        std::cout << "Servico:      " << (st.active ? "ATIVO" : "PARADO")
                  << " | boot: " << (st.enabled ? "HABILITADO" : "DESABILITADO") << '\n';
        if (st.config) {
            std::cout << "Dominio:      " << st.config->domain << '\n';
            std::cout << "Escuta UDP:   " << st.config->udp_port << '\n';
            std::cout << "Destino:      127.0.0.1:" << st.config->ssh_port << " (OpenSSH local)\n";
            std::cout << "MTU:          " << st.config->mtu << '\n';
        }
        if (!st.public_key.empty()) std::cout << "Chave publica: " << st.public_key << '\n';

        std::cout << "\n1) Instalar/atualizar dnstt-server\n"
                  << "2) Configurar servidor SlowDNS\n"
                  << "3) Exibir chave publica\n"
                  << "4) Instrucoes DNS (A/AAAA/NS)\n"
                  << "5) Iniciar\n"
                  << "6) Parar\n"
                  << "7) Reiniciar\n"
                  << "8) Habilitar no boot\n"
                  << "9) Desabilitar no boot\n"
                  << "10) Ver logs\n"
                  << "11) Regenerar chaves\n"
                  << "0) Voltar\n\n";

        const auto op = ask("Opcao: ");
        if (op == "0") return;
        if (op == "1") {
            if (ask("Digite INSTALAR para confirmar: ") == "INSTALAR") {
                std::cout << "rc=" << DNSTTManager::installComponent() << '\n';
            }
            pause();
        } else if (op == "2") {
            DNSTTConfig c;
            if (st.config) c = *st.config;
            else c.ssh_port = SSHDManager::effectiveSettings().port;

            const auto domain = ask(std::string("Dominio do tunel") + (c.domain.empty() ? " (ex.: t.exemplo.com): " : " [" + c.domain + "]: "));
            if (!domain.empty()) c.domain = domain;
            c.udp_port = askInt("Porta UDP de escuta [5300/recomendado]: ", c.udp_port);
            c.ssh_port = askInt("Porta do OpenSSH local [atual]: ", c.ssh_port);
            c.mtu = askInt("MTU [1232]: ", c.mtu);

            std::cout << "\nO dnstt encaminhara exclusivamente para 127.0.0.1:" << c.ssh_port << ".\n";
            if (c.udp_port != 53) {
                std::cout << "Recursivos DNS consultam UDP/53. Voce precisara encaminhar UDP/53 para UDP/"
                          << c.udp_port << " no firewall/provedor. O SSH Manager nao cria regras de firewall automaticamente.\n";
            }
            if (ask("Digite APLICAR para salvar e gerar o systemd: ") == "APLICAR") {
                std::string msg;
                const int rc = DNSTTManager::configure(c, msg);
                std::cout << msg << " (rc=" << rc << ")\n";
            }
            pause();
        } else if (op == "3") {
            const auto key = DNSTTManager::publicKey();
            std::cout << (key.empty() ? "Chave publica indisponivel.\n" : key + "\n");
            pause();
        } else if (op == "4") {
            if (!st.config) {
                std::cout << "Configure o dominio primeiro.\n";
                pause();
                continue;
            }
            const auto ns = ask("Hostname do nameserver (ex.: tns.exemplo.com): ");
            const auto ipv4 = ask("IPv4 publico da VPS (opcional): ");
            const auto ipv6 = ask("IPv6 publico da VPS (opcional): ");
            std::cout << "\nNo provedor DNS crie:\n";
            if (!ipv4.empty()) std::cout << "  A     " << ns << " -> " << ipv4 << '\n';
            else std::cout << "  A     " << ns << " -> <IPV4_PUBLICO_DA_VPS>\n";
            if (!ipv6.empty()) std::cout << "  AAAA  " << ns << " -> " << ipv6 << '\n';
            std::cout << "  NS    " << st.config->domain << " -> " << ns << '\n';
            std::cout << "\nO hostname NS deve ficar fora da zona reservada ao tunel.\n";
            if (st.config->udp_port != 53) {
                std::cout << "Garanta tambem que UDP/53 externo chegue a UDP/" << st.config->udp_port << " desta VPS.\n";
            }
            pause();
        } else if (op == "5" || op == "6" || op == "7" || op == "8" || op == "9") {
            const std::string action = op == "5" ? "start" : op == "6" ? "stop" : op == "7" ? "restart" : op == "8" ? "enable" : "disable";
            std::cout << "rc=" << DNSTTManager::control(action) << '\n';
            pause();
        } else if (op == "10") {
            std::cout << '\n' << DNSTTManager::logs(60);
            pause();
        } else if (op == "11") {
            std::cout << "ATENCAO: clientes existentes deixarao de autenticar ate receberem a nova chave publica.\n";
            if (ask("Digite NOVAS-CHAVES para confirmar: ") == "NOVAS-CHAVES") {
                std::string msg;
                const int rc = DNSTTManager::regenerateKeys(msg);
                std::cout << msg << " (rc=" << rc << ")\n";
            }
            pause();
        }
    }
}


void TUI::openvpnMenu() {
    while (true) {
        title("OpenVPN");
        const auto st = OpenVPNManager::status();
        std::cout << "Pacotes:      " << (st.packages_installed ? "INSTALADOS" : "AUSENTES") << '\n';
        std::cout << "PKI:          " << (st.pki_ready ? "OK" : "PENDENTE") << '\n';
        std::cout << "Configuracao: " << (st.configured ? "OK" : "PENDENTE") << '\n';
        std::cout << "Servico:      " << (st.active ? "ATIVO" : "PARADO")
                  << " | boot: " << (st.enabled ? "HABILITADO" : "DESABILITADO") << '\n';
        std::cout << "Clientes:     " << st.clients << '\n';
        if (st.config) {
            std::cout << "Endpoint:     " << st.config->endpoint << ':' << st.config->port << '/' << st.config->protocol << '\n';
            std::cout << "Rede VPN:     " << st.config->network << "/24\n";
        }

        std::cout << "\n1) Instalar OpenVPN/Easy-RSA\n"
                  << "2) Inicializar/configurar servidor\n"
                  << "3) Criar cliente .ovpn\n"
                  << "4) Listar clientes\n"
                  << "5) Revogar cliente\n"
                  << "6) Mostrar caminho do perfil\n"
                  << "7) Iniciar\n"
                  << "8) Parar\n"
                  << "9) Reiniciar\n"
                  << "10) Habilitar no boot\n"
                  << "11) Desabilitar no boot\n"
                  << "12) Ver logs\n"
                  << "0) Voltar\n\n";

        const auto op = ask("Opcao: ");
        if (op == "0") return;
        if (op == "1") {
            if (ask("Digite INSTALAR para confirmar: ") == "INSTALAR") {
                std::cout << "rc=" << OpenVPNManager::installPackages() << '\n';
            }
            pause();
        } else if (op == "2") {
            OpenVPNConfig c;
            if (st.config) c = *st.config;
            const auto endpoint = ask(std::string("IP/hostname publico") + (c.endpoint.empty() ? ": " : " [" + c.endpoint + "]: "));
            if (!endpoint.empty()) c.endpoint = endpoint;
            c.port = askInt("Porta OpenVPN [1194]: ", c.port);
            const auto proto = ask(std::string("Protocolo udp/tcp [") + c.protocol + "]: ");
            if (!proto.empty()) c.protocol = proto;
            const auto network = ask(std::string("Rede privada /24 [") + c.network + "]: ");
            if (!network.empty()) c.network = network;
            std::cout << "\nA PKI sera criada somente se ainda nao existir. A CA fica root-only na VPS.\n";
            std::cout << "Nenhuma regra de NAT/firewall sera criada automaticamente.\n";
            if (ask("Digite APLICAR para continuar: ") == "APLICAR") {
                std::string msg;
                const int rc = OpenVPNManager::initialize(c, msg);
                std::cout << msg << " (rc=" << rc << ")\n";
            }
            pause();
        } else if (op == "3") {
            const auto name = ask("Nome do cliente: ");
            std::string msg;
            const int rc = OpenVPNManager::createClient(name, msg);
            std::cout << msg << " (rc=" << rc << ")\n";
            pause();
        } else if (op == "4") {
            const auto clients = OpenVPNManager::listClients();
            if (clients.empty()) std::cout << "Nenhum cliente ativo.\n";
            for (const auto& client : clients) std::cout << "- " << client.name << " -> " << client.profile_path << '\n';
            pause();
        } else if (op == "5") {
            const auto name = ask("Cliente a revogar: ");
            if (ask("Digite REVOGAR para confirmar: ") == "REVOGAR") {
                std::string msg;
                const int rc = OpenVPNManager::revokeClient(name, msg);
                std::cout << msg << " (rc=" << rc << ")\n";
            }
            pause();
        } else if (op == "6") {
            const auto name = ask("Cliente: ");
            const auto path = OpenVPNManager::profilePath(name);
            std::cout << (path.empty() ? "Perfil nao encontrado.\n" : path + "\n");
            pause();
        } else if (op == "7" || op == "8" || op == "9" || op == "10" || op == "11") {
            const std::string action = op == "7" ? "start" : op == "8" ? "stop" : op == "9" ? "restart" : op == "10" ? "enable" : "disable";
            std::cout << "rc=" << OpenVPNManager::control(action) << '\n';
            pause();
        } else if (op == "12") {
            std::cout << '\n' << OpenVPNManager::logs(60);
            pause();
        }
    }
}

void TUI::stunnelMenu() {
    while (true) {
        title("SSL/TLS - stunnel");
        const auto st = StunnelManager::status();
        std::cout << "Pacotes:      " << (st.packages_installed ? "INSTALADOS" : "AUSENTES") << '\n';
        std::cout << "Certificado:  " << (st.certificate_ready ? "OK" : "PENDENTE") << '\n';
        std::cout << "Configuracao: " << (st.configured ? "OK" : "PENDENTE") << '\n';
        std::cout << "Servico:      " << (st.active ? "ATIVO" : "PARADO")
                  << " | boot: " << (st.enabled ? "HABILITADO" : "DESABILITADO") << '\n';
        if (st.config) {
            std::cout << "Escuta TLS:   0.0.0.0:" << st.config->listen_port << " TCP\n";
            std::cout << "Destino:      127.0.0.1:" << st.config->ssh_port << " (OpenSSH local)\n";
        }
        if (!st.certificate_subject.empty()) std::cout << "Subject:      " << st.certificate_subject << '\n';
        if (!st.certificate_not_after.empty()) std::cout << "Valido ate:   " << st.certificate_not_after << '\n';
        if (!st.certificate_fingerprint.empty()) std::cout << "SHA-256:      " << st.certificate_fingerprint << '\n';

        std::cout << "\n1) Instalar stunnel4/OpenSSL\n"
                  << "2) Gerar certificado autoassinado\n"
                  << "3) Importar certificado/chave PEM\n"
                  << "4) Configurar TLS -> OpenSSH local\n"
                  << "5) Exibir informacoes do certificado\n"
                  << "6) Iniciar\n"
                  << "7) Parar\n"
                  << "8) Reiniciar\n"
                  << "9) Habilitar no boot\n"
                  << "10) Desabilitar no boot\n"
                  << "11) Ver logs\n"
                  << "0) Voltar\n\n";

        const auto op = ask("Opcao: ");
        if (op == "0") return;
        if (op == "1") {
            if (ask("Digite INSTALAR para confirmar: ") == "INSTALAR") {
                std::cout << "rc=" << StunnelManager::installPackages() << '\n';
            }
            pause();
        } else if (op == "2") {
            const auto identity = ask("Hostname/FQDN/IP do certificado: ");
            const int days = askInt("Validade em dias [365]: ", 365);
            std::cout << "\nSera criada uma chave RSA 3072 e certificado X.509 autoassinado com SAN.\n";
            std::cout << "Clientes devem validar/pinar este certificado ou sua fingerprint SHA-256.\n";
            if (ask("Digite GERAR para continuar: ") == "GERAR") {
                std::string msg;
                const int rc = StunnelManager::generateSelfSigned(identity, days, msg);
                std::cout << msg << " (rc=" << rc << ")\n";
            }
            pause();
        } else if (op == "3") {
            const auto cert = ask("Caminho do certificado PEM/fullchain: ");
            const auto key = ask("Caminho da chave privada PEM sem senha: ");
            if (ask("Digite IMPORTAR para confirmar: ") == "IMPORTAR") {
                std::string msg;
                const int rc = StunnelManager::installCertificate(cert, key, msg);
                std::cout << msg << " (rc=" << rc << ")\n";
            }
            pause();
        } else if (op == "4") {
            StunnelConfig c;
            if (st.config) c = *st.config;
            else c.ssh_port = SSHDManager::effectiveSettings().port;
            c.listen_port = askInt("Porta TCP publica TLS [443]: ", c.listen_port);
            c.ssh_port = askInt("Porta do OpenSSH local [atual]: ", c.ssh_port);
            std::cout << "\nO destino e fixo em 127.0.0.1; este modulo nao encaminha para servidores externos.\n";
            std::cout << "Nenhuma regra de firewall sera criada automaticamente.\n";
            if (ask("Digite APLICAR para continuar: ") == "APLICAR") {
                std::string msg;
                const int rc = StunnelManager::configure(c, msg);
                std::cout << msg << " (rc=" << rc << ")\n";
            }
            pause();
        } else if (op == "5") {
            std::cout << '\n' << StunnelManager::certificateInfo();
            pause();
        } else if (op == "6" || op == "7" || op == "8" || op == "9" || op == "10") {
            const std::string action = op == "6" ? "start" : op == "7" ? "stop" : op == "8" ? "restart" : op == "9" ? "enable" : "disable";
            std::cout << "rc=" << StunnelManager::control(action) << '\n';
            pause();
        } else if (op == "11") {
            std::cout << '\n' << StunnelManager::logs(60);
            pause();
        }
    }
}


void TUI::badvpnMenu() {
    while (true) {
        title("BadVPN UDPGW");
        const auto st = BadVPNManager::status();
        std::cout << "Binario:      " << (st.installed ? "INSTALADO" : "AUSENTE") << '\n';
        std::cout << "Configuracao: " << (st.configured ? "OK" : "PENDENTE") << '\n';
        std::cout << "Servico:      " << (st.active ? "ATIVO" : "PARADO")
                  << " | boot: " << (st.enabled ? "HABILITADO" : "DESABILITADO") << '\n';
        std::cout << "Fonte:        shadowsocks/badvpn @ " << BadVPNManager::sourceCommit() << '\n';
        if (st.config) {
            std::cout << "Escuta:       127.0.0.1:" << st.config->port << " TCP (somente local)\n";
            std::cout << "Clientes:     max " << st.config->max_clients
                      << " | conexoes/cliente: " << st.config->max_connections_per_client << '\n';
            std::cout << "Loglevel:     " << st.config->loglevel << '\n';
        }

        std::cout << "\n1) Instalar/atualizar BadVPN UDPGW\n"
                  << "2) Configurar UDPGW local\n"
                  << "3) Iniciar\n"
                  << "4) Parar\n"
                  << "5) Reiniciar\n"
                  << "6) Habilitar no boot\n"
                  << "7) Desabilitar no boot\n"
                  << "8) Ver logs\n"
                  << "0) Voltar\n\n";

        const auto op = ask("Opcao: ");
        if (op == "0") return;
        if (op == "1") {
            if (ask("Digite INSTALAR para compilar o commit pinado: ") == "INSTALAR") {
                std::string msg;
                const int rc = BadVPNManager::installOrUpdate(msg);
                std::cout << msg << " (rc=" << rc << ")\n";
            }
            pause();
        } else if (op == "2") {
            BadVPNConfig c;
            if (st.config) c = *st.config;
            c.port = askInt("Porta UDPGW local [7300]: ", c.port);
            c.max_clients = askInt("Maximo de clientes [512]: ", c.max_clients);
            c.max_connections_per_client = askInt("Conexoes por cliente [256]: ", c.max_connections_per_client);
            const auto loglevel = ask(std::string("Loglevel [") + c.loglevel + "]: ");
            if (!loglevel.empty()) c.loglevel = loglevel;
            std::cout << "\nO UDPGW permanecera fixo em 127.0.0.1 e nao sera exposto diretamente na Internet.\n";
            std::cout << "Nenhuma regra de firewall sera criada automaticamente.\n";
            if (ask("Digite APLICAR para continuar: ") == "APLICAR") {
                std::string msg;
                const int rc = BadVPNManager::configure(c, msg);
                std::cout << msg << " (rc=" << rc << ")\n";
            }
            pause();
        } else if (op == "3" || op == "4" || op == "5" || op == "6" || op == "7") {
            const std::string action = op == "3" ? "start" : op == "4" ? "stop" : op == "5" ? "restart" : op == "6" ? "enable" : "disable";
            std::cout << "rc=" << BadVPNManager::control(action) << '\n';
            pause();
        } else if (op == "8") {
            std::cout << '\n' << BadVPNManager::logs(60);
            pause();
        }
    }
}


void TUI::backupMenu() {
    if (::geteuid() != 0) {
        title("Backup / restauracao");
        std::cout << "Execute o SSH Manager com sudo/root para acessar backups protegidos.\n";
        pause();
        return;
    }
    while (true) {
        title("Backup / restauracao");
        const auto backups = BackupManager::list();
        std::cout << "Diretorio: " << BackupManager::backupDirectory() << "\n";
        std::cout << "Backups:   " << backups.size() << "\n";
        std::cout << "ATENCAO: backups incluem PKI/chaves privadas e ficam protegidos em 0600.\n";
        std::cout << "Contas Linux entram apenas como inventario; /etc/shadow e hashes de senha NAO sao copiados.\n\n";
        std::cout << "1) Criar backup\n"
                  << "2) Listar backups\n"
                  << "3) Verificar integridade\n"
                  << "4) Restaurar backup\n"
                  << "0) Voltar\n\n";

        const auto op = ask("Opcao: ");
        if (op == "0") return;
        if (op == "1") {
            const auto label = ask("Rotulo opcional (sem espacos): ");
            if (!BackupManager::validateLabel(label)) {
                std::cout << "Rotulo invalido.\n";
                pause();
                continue;
            }
            if (ask("Digite BACKUP para confirmar: ") == "BACKUP") {
                std::string path, msg;
                const int rc = BackupManager::create(label, path, msg);
                std::cout << msg << " (rc=" << rc << ")\n";
                if (!path.empty()) std::cout << "Arquivo: " << path << '\n';
            }
            pause();
        } else if (op == "2") {
            if (backups.empty()) std::cout << "Nenhum backup local.\n";
            for (const auto& b : backups) {
                std::cout << "- " << b.path << " | " << formatBytes(b.size)
                          << " | SHA-256: " << (b.checksum_present ? "OK" : "AUSENTE") << '\n';
            }
            pause();
        } else if (op == "3") {
            const auto path = ask("Caminho completo do backup .tar.gz: ");
            std::string msg;
            const int rc = BackupManager::verify(path, msg);
            std::cout << msg << " (rc=" << rc << ")\n";
            pause();
        } else if (op == "4") {
            const auto path = ask("Caminho completo do backup .tar.gz: ");
            std::cout << "\nA restauracao substitui APENAS caminhos gerenciados pelo SSH Manager.\n";
            std::cout << "Ela valida SHA-256, estrutura, sshd e units systemd e nao reinicia servicos automaticamente.\n";
            if (ask("Digite RESTAURAR para confirmar: ") == "RESTAURAR") {
                std::string msg;
                const int rc = BackupManager::restore(path, msg);
                std::cout << msg << " (rc=" << rc << ")\n";
            }
            pause();
        }
    }
}

void TUI::servicesMenu() {
    while (true) {
        title("Aplicativos e servicos");
        const auto list = ServiceManager::all();
        for (std::size_t i = 0; i < list.size(); ++i) std::cout << (i + 1) << ") " << std::setw(22) << std::left << list[i].label << " " << (list[i].installed ? (list[i].active ? "ATIVO" : "PARADO") : "NAO INSTALADO") << '\n';
        std::cout << "0) Voltar\n\n";
        const int idx = askInt("Servico: ", 0); if (idx == 0) return; if (idx < 1 || idx > static_cast<int>(list.size())) continue;
        const auto& s = list[static_cast<std::size_t>(idx - 1)];
        std::cout << "\n1) Iniciar\n2) Parar\n3) Reiniciar\n4) Habilitar no boot\n5) Desabilitar no boot\n6) Ver logs\n7) Instalar componente\n0) Voltar\n";
        const auto op = ask("Acao: ");
        if (op == "6") { std::cout << '\n' << ServiceManager::logs(s.id, 40); pause(); continue; }
        if (op == "7") {
            if (ask("Digite INSTALAR para confirmar: ") == "INSTALAR") std::cout << "rc=" << ServiceManager::installComponent(s.id) << '\n';
            pause();
            continue;
        }
        const std::string action = op == "1" ? "start" : op == "2" ? "stop" : op == "3" ? "restart" : op == "4" ? "enable" : op == "5" ? "disable" : "";
        if (!action.empty()) { std::cout << "rc=" << ServiceManager::control(s.id, action) << '\n'; pause(); }
    }
}

void TUI::run() {
    while (true) {
        dashboard();
        std::cout << "\n1) Contas SSH\n2) Servidor OpenSSH\n3) SlowDNS / dnstt\n4) OpenVPN\n5) SSL/TLS - stunnel\n6) BadVPN UDPGW\n7) Backup / restauracao\n8) Aplicativos/servicos\n9) Atualizar dashboard\n0) Sair\n\n";
        const auto op = ask("Opcao: ");
        if (op == "0") return;
        if (op == "1") usersMenu();
        else if (op == "2") sshMenu();
        else if (op == "3") dnsttMenu();
        else if (op == "4") openvpnMenu();
        else if (op == "5") stunnelMenu();
        else if (op == "6") badvpnMenu();
        else if (op == "7") backupMenu();
        else if (op == "8") servicesMenu();
    }
}
}
