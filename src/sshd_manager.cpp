#include "sshd_manager.hpp"
#include "common.hpp"
#include "process.hpp"

#include <charconv>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <string_view>
#include <system_error>

#include <unistd.h>

namespace sshmanager {
namespace {

constexpr const char* kDropIn = "/etc/ssh/sshd_config.d/99-sshmanager.conf";
constexpr const char* kBackupDir = "/var/backups/sshmanager";

std::string findSshd() {
    if (std::filesystem::exists("/usr/sbin/sshd")) return "/usr/sbin/sshd";
    return "sshd";
}

bool parseInt(std::string_view value, int& out) {
    if (value.empty()) return false;
    const auto* begin = value.data();
    const auto* end = begin + value.size();
    const auto result = std::from_chars(begin, end, out);
    return result.ec == std::errc{} && result.ptr == end;
}

bool validMaxStartups(const std::string& value) {
    const auto first = value.find(':');
    if (first == std::string::npos) {
        int max = 0;
        return parseInt(value, max) && max >= 1 && max <= 65535;
    }

    const auto second = value.find(':', first + 1);
    if (second == std::string::npos || value.find(':', second + 1) != std::string::npos) return false;

    int start = 0;
    int rate = 0;
    int full = 0;
    if (!parseInt(std::string_view(value).substr(0, first), start) ||
        !parseInt(std::string_view(value).substr(first + 1, second - first - 1), rate) ||
        !parseInt(std::string_view(value).substr(second + 1), full)) return false;

    return start >= 1 && start <= 65535 &&
           rate >= 1 && rate <= 100 &&
           full >= start && full <= 65535;
}

bool mainConfigIncludesDropIns() {
    std::ifstream in("/etc/ssh/sshd_config");
    if (!in) return false;

    std::string line;
    while (std::getline(in, line)) {
        line = util::trim(std::move(line));
        if (line.empty() || line.front() == '#') continue;

        const auto comment = line.find('#');
        if (comment != std::string::npos) line.erase(comment);

        std::istringstream tokens(line);
        std::string directive;
        tokens >> directive;
        if (util::lower(directive) != "include") continue;

        std::string include_path;
        while (tokens >> include_path) {
            if (include_path.find("/etc/ssh/sshd_config.d/") != std::string::npos) return true;
        }
    }
    return false;
}

std::string renderDropIn(const SSHDSettings& s) {
    std::ostringstream out;
    out << "# Gerenciado por sshmanager. Nao edite sem validar com sshd -t.\n";
    out << "Port " << s.port << '\n';
    out << "PasswordAuthentication " << s.password_authentication << '\n';
    out << "PermitRootLogin " << s.permit_root_login << '\n';
    out << "MaxSessions " << s.max_sessions << '\n';
    out << "MaxStartups " << s.max_startups << '\n';
    return out.str();
}

bool rollback(const std::filesystem::path& backup, bool had_old) {
    return util::restoreFile(kDropIn, backup, had_old);
}

} // namespace

const char* SSHDManager::dropInPath() { return kDropIn; }

bool SSHDManager::serviceActive() {
    return process::runCapture({"systemctl", "is-active", "--quiet", "ssh"}).exit_code == 0;
}

bool SSHDManager::validateSettings(const SSHDSettings& s) {
    const bool root_ok = s.permit_root_login == "yes" ||
                         s.permit_root_login == "no" ||
                         s.permit_root_login == "prohibit-password";
    const bool pass_ok = s.password_authentication == "yes" ||
                         s.password_authentication == "no";
    return s.port >= 1 && s.port <= 65535 &&
           s.max_sessions >= 1 && s.max_sessions <= 1024 &&
           root_ok && pass_ok && validMaxStartups(s.max_startups);
}

SSHDSettings SSHDManager::effectiveSettings() {
    SSHDSettings settings;
    const auto result = process::runCapture({findSshd(), "-T"});
    if (result.exit_code != 0) return settings;

    std::istringstream in(result.output);
    std::string key;
    std::string value;
    while (in >> key >> value) {
        int parsed = 0;
        if (key == "port" && parseInt(value, parsed) && parsed >= 1 && parsed <= 65535) settings.port = parsed;
        else if (key == "passwordauthentication" && (value == "yes" || value == "no")) settings.password_authentication = value;
        else if (key == "permitrootlogin" && (value == "yes" || value == "no" || value == "prohibit-password")) settings.permit_root_login = value;
        else if (key == "maxsessions" && parseInt(value, parsed) && parsed >= 1 && parsed <= 1024) settings.max_sessions = parsed;
        else if (key == "maxstartups" && validMaxStartups(value)) settings.max_startups = value;
    }
    return settings;
}

int SSHDManager::validate() { return process::run({findSshd(), "-t"}); }
int SSHDManager::restart() { return process::run({"systemctl", "restart", "ssh"}); }
int SSHDManager::reload() { return process::run({"systemctl", "reload", "ssh"}); }

int SSHDManager::apply(const SSHDSettings& s, std::string& message) {
    if (::geteuid() != 0) {
        message = "Execute como root.";
        return 2;
    }
    if (!validateSettings(s)) {
        message = "Configuracao SSH invalida.";
        return 2;
    }
    if (!mainConfigIncludesDropIns()) {
        message = "O sshd_config principal nao inclui sshd_config.d; nenhuma alteracao foi aplicada.";
        return 3;
    }

    std::error_code ec;
    if (!util::ensureDirectory(kBackupDir, 0700)) {
        message = "Falha ao preparar diretorio privado de backup.";
        return 4;
    }
    std::filesystem::create_directories("/etc/ssh/sshd_config.d", ec);
    if (ec) {
        message = "Falha ao preparar sshd_config.d: " + ec.message();
        return 4;
    }

    const bool had_old = std::filesystem::exists(kDropIn, ec) && !ec;
    const std::filesystem::path backup = std::filesystem::path(kBackupDir) /
        ("99-sshmanager-" + util::timestamp() + ".conf");

    if (had_old && !util::backupFile(kDropIn, backup)) {
        message = "Falha ao criar backup da configuracao SSH atual.";
        return 4;
    }

    if (!util::writeFileAtomic(kDropIn, renderDropIn(s), 0644)) {
        message = "Falha ao gravar configuracao SSH de forma atomica.";
        return 4;
    }

    if (validate() != 0) {
        const bool restored = rollback(backup, had_old);
        message = restored
            ? "sshd -t recusou a nova configuracao; configuracao anterior restaurada."
            : "sshd -t recusou a nova configuracao e o rollback tambem falhou; revise o SSH imediatamente.";
        return 5;
    }

    if (reload() != 0) {
        const bool restored = rollback(backup, had_old);
        if (restored) reload();
        message = restored
            ? "Falha ao recarregar SSH; configuracao anterior restaurada."
            : "Falha ao recarregar SSH e rollback falhou; revise o SSH imediatamente.";
        return 6;
    }

    message = had_old ? "Configuracao aplicada. Backup: " + backup.string()
                      : "Configuracao aplicada e validada.";
    return 0;
}

} // namespace sshmanager
