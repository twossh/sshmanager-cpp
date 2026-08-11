#pragma once
namespace sshmanager {
class TUI {
public:
    void run();
private:
    void dashboard();
    void usersMenu();
    void sshMenu();
    void dnsttMenu();
    void openvpnMenu();
    void stunnelMenu();
    void badvpnMenu();
    void backupMenu();
    void servicesMenu();
};
}
