#include "openvpn_manager.hpp"

#include <cassert>
#include <string>

int main() {
    using sshmanager::OpenVPNConfig;
    using sshmanager::OpenVPNManager;

    OpenVPNConfig good;
    good.endpoint = "vpn.exemplo.com";
    std::string error;
    assert(OpenVPNManager::validateConfig(good, error));

    OpenVPNConfig badEndpoint = good;
    badEndpoint.endpoint = "vpn.example.com\nscript-security 2";
    assert(!OpenVPNManager::validateConfig(badEndpoint, error));

    OpenVPNConfig badNetwork = good;
    badNetwork.network = "8.8.8.0";
    assert(!OpenVPNManager::validateConfig(badNetwork, error));

    assert(OpenVPNManager::validateClientName("cliente_01", error));
    assert(!OpenVPNManager::validateClientName("../root", error));
    assert(!OpenVPNManager::validateClientName("server", error));

    const auto vars = OpenVPNManager::renderEasyRSAVars();
    assert(vars.find("EASYRSA_CRL_DAYS 180") != std::string::npos);
    assert(vars.find("EASYRSA_CERT_EXPIRE 3650") != std::string::npos);

    const auto server = OpenVPNManager::renderServerConfig(good);
    assert(server.find("proto udp") != std::string::npos);
    assert(server.find("tls-crypt /etc/sshmanager/openvpn/tls-crypt.key") != std::string::npos);
    assert(server.find("comp-lzo") == std::string::npos);
    assert(server.find("client-cert-not-required") == std::string::npos);
    assert(server.find("duplicate-cn") == std::string::npos);

    const auto profile = OpenVPNManager::renderClientProfile(
        good, "cliente_01",
        "-----BEGIN CERTIFICATE-----\nCA\n-----END CERTIFICATE-----\n",
        "-----BEGIN CERTIFICATE-----\nCLIENT\n-----END CERTIFICATE-----\n",
        "-----BEGIN PRIVATE KEY-----\nKEY\n-----END PRIVATE KEY-----\n",
        "-----BEGIN OpenVPN Static key V1-----\nTLS\n-----END OpenVPN Static key V1-----\n");
    assert(profile.find("remote vpn.exemplo.com 1194") != std::string::npos);
    assert(profile.find("<tls-crypt>") != std::string::npos);
    assert(profile.find("verify-x509-name server name") != std::string::npos);

    return 0;
}
