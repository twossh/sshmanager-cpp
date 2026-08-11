#include "backup_manager.hpp"

#include "common.hpp"
#include "process.hpp"
#include "version.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <filesystem>
#include <pwd.h>
#include <sstream>
#include <system_error>
#include <utility>
#include <vector>

#include <sys/stat.h>
#include <unistd.h>

namespace sshmanager {
namespace {

namespace fs = std::filesystem;

constexpr const char* kBackupDir = "/var/backups/sshmanager/snapshots";
constexpr const char* kFormat = "sshmanager-backup-v1";
constexpr std::uintmax_t kMaxArchiveSize = 512ULL * 1024ULL * 1024ULL;
constexpr std::size_t kMaxArchiveEntries = 20000;

const std::array<const char*, 7> kManagedPaths{
    "/etc/sshmanager",
    "/etc/ssh/sshd_config.d/99-sshmanager.conf",
    "/etc/openvpn/server/server.conf",
    "/etc/openvpn/server/crl.pem",
    "/etc/systemd/system/sshmanager-dnstt.service",
    "/etc/systemd/system/sshmanager-stunnel.service",
    "/etc/systemd/system/sshmanager-badvpn.service"
};

struct RestoreItem {
    fs::path target;
    fs::path payload_source;
    fs::path rollback_source;
    bool existed_before{false};
};

bool privileged() { return ::geteuid() == 0; }

std::string hostname() {
    char buffer[256]{};
    if (::gethostname(buffer, sizeof(buffer) - 1) != 0) return "unknown";
    buffer[sizeof(buffer) - 1] = '\0';
    return buffer;
}

std::string sanitizeHostname(std::string value) {
    for (char& c : value) {
        const unsigned char uc = static_cast<unsigned char>(c);
        if (!(std::isalnum(uc) || c == '.' || c == '-' || c == '_')) c = '_';
    }
    if (value.empty()) return "unknown";
    if (value.size() > 64) value.resize(64);
    return value;
}

std::string relativeFromRoot(const fs::path& absolute) {
    auto text = absolute.lexically_normal().generic_string();
    while (!text.empty() && text.front() == '/') text.erase(text.begin());
    return text;
}

bool copyPreserve(const fs::path& source, const fs::path& destination_parent) {
    std::error_code ec;
    if (!fs::exists(source, ec)) return !ec;
    if (ec) return false;
    fs::create_directories(destination_parent, ec);
    if (ec) return false;
    // Nao chmod() o parent: em restore ele pode ser /etc/systemd/system,
    // /etc/openvpn/server ou outro diretorio do sistema. O staging inteiro
    // ja esta protegido pelo seu diretorio raiz 0700.
    return process::run({"cp", "-a", "--", source.string(), destination_parent.string() + "/"}) == 0;
}

bool removeManagedPath(const fs::path& path) {
    std::error_code ec;
    fs::remove_all(path, ec);
    return !ec;
}

bool writeUsersInventory(const fs::path& path) {
    std::ostringstream out;
    out << "# Inventario informativo. Senhas e hashes NAO sao incluidos.\n";
    out << "username\tuid\tgid\thome\tshell\n";
    ::setpwent();
    while (const passwd* pw = ::getpwent()) {
        if (!(pw->pw_uid == 0 || (pw->pw_uid >= 1000 && pw->pw_uid < 60000))) continue;
        out << (pw->pw_name ? pw->pw_name : "") << '\t'
            << pw->pw_uid << '\t' << pw->pw_gid << '\t'
            << (pw->pw_dir ? pw->pw_dir : "") << '\t'
            << (pw->pw_shell ? pw->pw_shell : "") << '\n';
    }
    ::endpwent();
    return util::writeFileAtomic(path, out.str(), 0600);
}

std::string renderManifest(const std::string& created) {
    std::ostringstream out;
    out << "format=" << kFormat << '\n';
    out << "sshmanager_version=" << kVersion << '\n';
    out << "created=" << created << '\n';
    out << "hostname=" << hostname() << '\n';
    out << "users_inventory=informational-only\n";
    out << "contains_sensitive_material=yes\n";
    out << "services_restarted_on_restore=no\n";
    for (const char* path : kManagedPaths) out << "managed_path=" << path << '\n';
    return out.str();
}

fs::path makeTempDirectory(const char* prefix) {
    if (!util::ensureDirectory("/var/backups/sshmanager", 0700)) return {};
    std::string pattern = std::string("/var/backups/sshmanager/.") + prefix + "-XXXXXX";
    std::vector<char> buffer(pattern.begin(), pattern.end());
    buffer.push_back('\0');
    char* result = ::mkdtemp(buffer.data());
    if (!result) return {};
    ::chmod(result, 0700);
    return fs::path(result);
}

bool isHex64(const std::string& value) {
    return value.size() == 64 && std::all_of(value.begin(), value.end(), [](unsigned char c) {
        return std::isxdigit(c) != 0;
    });
}

std::string sha256(const fs::path& archive) {
    const auto result = process::runCapture({"sha256sum", "--", archive.string()});
    if (result.exit_code != 0) return {};
    std::istringstream in(result.output);
    std::string hash;
    in >> hash;
    return isHex64(hash) ? util::lower(hash) : std::string{};
}

fs::path checksumPath(const fs::path& archive) {
    return fs::path(archive.string() + ".sha256");
}

bool writeChecksum(const fs::path& archive) {
    const auto hash = sha256(archive);
    if (hash.empty()) return false;
    const auto text = hash + "  " + archive.filename().string() + "\n";
    return util::writeFileAtomic(checksumPath(archive), text, 0600);
}

std::string expectedChecksum(const fs::path& archive) {
    const auto text = util::readFile(checksumPath(archive));
    std::istringstream in(text);
    std::string hash;
    in >> hash;
    if (!isHex64(hash)) return {};
    return util::lower(hash);
}

bool validateTarListing(const fs::path& archive, std::string& error) {
    const auto names = process::runCapture({"tar", "-tzf", archive.string()});
    if (names.exit_code != 0) {
        error = "Nao foi possivel listar o arquivo tar: " + util::trim(names.output);
        return false;
    }

    std::istringstream list(names.output);
    std::string entry;
    std::size_t count = 0;
    bool manifest = false;
    while (std::getline(list, entry)) {
        if (++count > kMaxArchiveEntries) {
            error = "Backup possui entradas demais.";
            return false;
        }
        if (!BackupManager::isSafeArchiveEntry(entry)) {
            error = "Entrada insegura no backup: " + entry;
            return false;
        }
        std::string normalized = entry;
        while (normalized.rfind("./", 0) == 0) normalized.erase(0, 2);
        if (normalized == "manifest.txt") manifest = true;
        if (!(normalized == "manifest.txt" || normalized == "metadata" || normalized.rfind("metadata/", 0) == 0 ||
              normalized == "payload" || normalized.rfind("payload/", 0) == 0)) {
            error = "Entrada fora do layout permitido: " + entry;
            return false;
        }
    }
    if (!manifest) {
        error = "manifest.txt ausente no backup.";
        return false;
    }

    const auto verbose = process::runCapture({"tar", "-tvzf", archive.string()});
    if (verbose.exit_code != 0) {
        error = "Nao foi possivel inspecionar os tipos do tar.";
        return false;
    }
    std::istringstream vin(verbose.output);
    std::string line;
    while (std::getline(vin, line)) {
        if (line.empty()) continue;
        const char type = line.front();
        if (type != '-' && type != 'd') {
            error = "Backup contem link/dispositivo/tipo nao permitido.";
            return false;
        }
    }
    return true;
}

bool extractedTreeSafe(const fs::path& root) {
    std::error_code ec;
    for (fs::recursive_directory_iterator it(root, fs::directory_options::skip_permission_denied, ec), end;
         it != end; it.increment(ec)) {
        if (ec) return false;
        const auto status = it->symlink_status(ec);
        if (ec) return false;
        if (!(fs::is_regular_file(status) || fs::is_directory(status))) return false;
    }
    return !ec;
}

bool validateManifest(const fs::path& path, std::string& error) {
    const auto text = util::readFile(path);
    if (text.empty()) {
        error = "Manifesto ausente ou vazio.";
        return false;
    }
    std::istringstream in(text);
    std::string line;
    bool format_ok = false;
    while (std::getline(in, line)) {
        if (line == std::string("format=") + kFormat) format_ok = true;
    }
    if (!format_ok) {
        error = "Formato de backup incompativel.";
        return false;
    }
    return true;
}

bool normalizeRestoredPermissions(std::string& error) {
    auto chmodIfExists = [&](const char* path, mode_t mode) -> bool {
        std::error_code ec;
        if (!fs::exists(path, ec)) return !ec;
        if (ec || ::chmod(path, mode) != 0) {
            error = std::string("Falha ajustando permissoes de ") + path;
            return false;
        }
        return true;
    };
    auto chownIfExists = [&](const char* owner, const char* path) -> bool {
        std::error_code ec;
        if (!fs::exists(path, ec)) return !ec;
        if (ec || process::run({"chown", owner, path}) != 0) {
            error = std::string("Falha ajustando proprietario de ") + path;
            return false;
        }
        return true;
    };

    if (fs::exists("/etc/sshmanager/openvpn")) {
        if (process::run({"chown", "-R", "root:root", "/etc/sshmanager/openvpn"}) != 0) {
            error = "Falha normalizando ownership do OpenVPN.";
            return false;
        }
        if (!chmodIfExists("/etc/sshmanager/openvpn", 0700) ||
            !chmodIfExists("/etc/sshmanager/openvpn/pki", 0700) ||
            !chmodIfExists("/etc/sshmanager/openvpn/pki/private", 0700) ||
            !chmodIfExists("/etc/sshmanager/openvpn/clients", 0700) ||
            !chmodIfExists("/etc/sshmanager/openvpn/pki/private/ca.key", 0600) ||
            !chmodIfExists("/etc/sshmanager/openvpn/pki/private/server.key", 0600) ||
            !chmodIfExists("/etc/sshmanager/openvpn/tls-crypt.key", 0600) ||
            !chmodIfExists("/etc/sshmanager/openvpn/pki/crl.pem", 0644)) return false;

        std::error_code ec;
        const fs::path clients("/etc/sshmanager/openvpn/clients");
        if (fs::exists(clients, ec) && !ec) {
            for (const auto& entry : fs::directory_iterator(clients, ec)) {
                if (ec) { error = "Falha lendo perfis OpenVPN restaurados."; return false; }
                if (entry.is_regular_file(ec) && entry.path().extension() == ".ovpn") {
                    if (ec || ::chmod(entry.path().c_str(), 0600) != 0) {
                        error = "Falha protegendo perfil OpenVPN restaurado.";
                        return false;
                    }
                }
            }
        }
    }

    if (fs::exists("/etc/sshmanager/dnstt")) {
        if (process::runCapture({"getent", "group", "sshmanager-dnstt"}).exit_code != 0) {
            error = "Grupo sshmanager-dnstt ausente; instale o componente dnstt antes de restaurar este snapshot.";
            return false;
        }
        if (!chownIfExists("root:sshmanager-dnstt", "/etc/sshmanager/dnstt") ||
            !chownIfExists("root:sshmanager-dnstt", "/etc/sshmanager/dnstt/server.key") ||
            !chownIfExists("root:sshmanager-dnstt", "/etc/sshmanager/dnstt/server.pub") ||
            !chmodIfExists("/etc/sshmanager/dnstt", 0750) ||
            !chmodIfExists("/etc/sshmanager/dnstt/server.key", 0640) ||
            !chmodIfExists("/etc/sshmanager/dnstt/server.pub", 0644) ||
            !chmodIfExists("/etc/sshmanager/dnstt/server.conf", 0640)) return false;
    }

    if (fs::exists("/etc/sshmanager/stunnel")) {
        if (process::runCapture({"getent", "group", "sshmanager-stunnel"}).exit_code != 0) {
            error = "Grupo sshmanager-stunnel ausente; configure/instale stunnel antes de restaurar este snapshot.";
            return false;
        }
        if (!chownIfExists("root:sshmanager-stunnel", "/etc/sshmanager/stunnel") ||
            !chownIfExists("root:sshmanager-stunnel", "/etc/sshmanager/stunnel/manager.conf") ||
            !chownIfExists("root:sshmanager-stunnel", "/etc/sshmanager/stunnel/stunnel.conf") ||
            !chownIfExists("root:sshmanager-stunnel", "/etc/sshmanager/stunnel/server.crt") ||
            !chownIfExists("root:sshmanager-stunnel", "/etc/sshmanager/stunnel/server.key") ||
            !chmodIfExists("/etc/sshmanager/stunnel", 0750) ||
            !chmodIfExists("/etc/sshmanager/stunnel/manager.conf", 0640) ||
            !chmodIfExists("/etc/sshmanager/stunnel/stunnel.conf", 0640) ||
            !chmodIfExists("/etc/sshmanager/stunnel/server.crt", 0644) ||
            !chmodIfExists("/etc/sshmanager/stunnel/server.key", 0640)) return false;
    }

    if (fs::exists("/etc/sshmanager/badvpn")) {
        if (process::run({"chown", "-R", "root:root", "/etc/sshmanager/badvpn"}) != 0 ||
            !chmodIfExists("/etc/sshmanager/badvpn", 0700) ||
            !chmodIfExists("/etc/sshmanager/badvpn/manager.conf", 0600)) {
            if (error.empty()) error = "Falha normalizando arquivos do BadVPN.";
            return false;
        }
    }

    const std::array<std::pair<const char*, mode_t>, 6> root_files{{
        {"/etc/ssh/sshd_config.d/99-sshmanager.conf", 0644},
        {"/etc/openvpn/server/server.conf", 0600},
        {"/etc/openvpn/server/crl.pem", 0644},
        {"/etc/systemd/system/sshmanager-dnstt.service", 0644},
        {"/etc/systemd/system/sshmanager-stunnel.service", 0644},
        {"/etc/systemd/system/sshmanager-badvpn.service", 0644}
    }};
    for (const auto& [path, mode] : root_files) {
        if (!chownIfExists("root:root", path) || !chmodIfExists(path, mode)) return false;
    }
    return true;
}

bool validateRestoredConfiguration(std::string& error) {
    if (process::commandExists("sshd")) {
        const auto sshd = process::runCapture({"sshd", "-t"});
        if (sshd.exit_code != 0) {
            error = "sshd -t falhou: " + util::trim(sshd.output);
            return false;
        }
    }

    const std::array<const char*, 3> units{
        "/etc/systemd/system/sshmanager-dnstt.service",
        "/etc/systemd/system/sshmanager-stunnel.service",
        "/etc/systemd/system/sshmanager-badvpn.service"
    };
    for (const char* unit : units) {
        std::error_code ec;
        if (!fs::exists(unit, ec)) continue;
        if (ec) {
            error = "Falha ao verificar unit systemd.";
            return false;
        }
        const auto verify = process::runCapture({"systemd-analyze", "verify", unit});
        if (verify.exit_code != 0) {
            error = std::string("systemd-analyze rejeitou ") + unit + ": " + util::trim(verify.output);
            return false;
        }
    }
    return true;
}

bool rollbackItems(const std::vector<RestoreItem>& items) {
    bool ok = true;
    for (const auto& item : items) {
        if (!removeManagedPath(item.target)) ok = false;
        if (item.existed_before && !copyPreserve(item.rollback_source, item.target.parent_path())) ok = false;
    }
    if (process::run({"systemctl", "daemon-reload"}) != 0) ok = false;
    return ok;
}

} // namespace

const char* BackupManager::backupDirectory() { return kBackupDir; }

bool BackupManager::validateLabel(const std::string& label) {
    if (label.empty()) return true;
    if (label.size() > 32) return false;
    return std::all_of(label.begin(), label.end(), [](unsigned char c) {
        return std::isalnum(c) || c == '.' || c == '_' || c == '-';
    });
}

bool BackupManager::isSafeArchiveEntry(const std::string& input) {
    if (input.empty() || input.size() > 4096 || input.find('\\') != std::string::npos || input.find('\0') != std::string::npos) return false;
    std::string entry = input;
    while (entry.rfind("./", 0) == 0) entry.erase(0, 2);
    while (entry.size() > 1 && entry.back() == '/') entry.pop_back();
    if (entry.empty() || entry.front() == '/') return false;
    fs::path path(entry);
    for (const auto& component : path) {
        const auto part = component.string();
        if (part == ".." || part.empty()) return false;
    }
    return true;
}

std::vector<BackupInfo> BackupManager::list() {
    std::vector<BackupInfo> result;
    std::error_code ec;
    if (!fs::exists(kBackupDir, ec)) return result;
    if (ec) return result;
    for (const auto& entry : fs::directory_iterator(kBackupDir, ec)) {
        if (ec) break;
        if (!entry.is_regular_file(ec) || ec) continue;
        const auto name = entry.path().filename().string();
        if (name.rfind("sshmanager-backup-", 0) != 0 || !name.ends_with(".tar.gz")) continue;
        BackupInfo info;
        info.path = entry.path().string();
        info.size = entry.file_size(ec);
        if (ec) { ec.clear(); info.size = 0; }
        info.checksum_present = fs::is_regular_file(checksumPath(entry.path()), ec);
        if (ec) { ec.clear(); info.checksum_present = false; }
        result.push_back(std::move(info));
    }
    std::sort(result.begin(), result.end(), [](const auto& a, const auto& b) { return a.path > b.path; });
    return result;
}

int BackupManager::create(const std::string& label,
                          std::string& archive_path,
                          std::string& message) {
    archive_path.clear();
    if (!privileged()) { message = "Backup exige root."; return 2; }
    if (!validateLabel(label)) { message = "Rotulo invalido. Use ate 32 letras, numeros, '.', '_' ou '-'."; return 2; }
    if (!process::commandExists("tar") || !process::commandExists("sha256sum") || !process::commandExists("cp")) {
        message = "Dependencias de backup ausentes (tar, sha256sum ou cp).";
        return 3;
    }
    if (!util::ensureDirectory(kBackupDir, 0700)) { message = "Nao foi possivel preparar o diretorio de backups."; return 4; }

    const auto stage = makeTempDirectory("backup");
    if (stage.empty()) { message = "Nao foi possivel criar staging seguro."; return 4; }
    const auto cleanup = [&stage] { std::error_code ec; fs::remove_all(stage, ec); };

    if (!util::ensureDirectory(stage / "payload", 0700) || !util::ensureDirectory(stage / "metadata", 0700)) {
        cleanup(); message = "Falha preparando staging."; return 4;
    }

    for (const char* source_text : kManagedPaths) {
        const fs::path source(source_text);
        std::error_code ec;
        if (!fs::exists(source, ec)) { if (ec) { cleanup(); message = "Falha lendo " + source.string(); return 5; } continue; }
        const auto rel = fs::path(relativeFromRoot(source));
        const auto parent = (stage / "payload" / rel).parent_path();
        if (!copyPreserve(source, parent)) {
            cleanup(); message = "Falha copiando " + source.string(); return 5;
        }
    }

    const auto created = util::timestamp();
    if (!util::writeFileAtomic(stage / "manifest.txt", renderManifest(created), 0600) ||
        !writeUsersInventory(stage / "metadata/users.tsv")) {
        cleanup(); message = "Falha criando manifesto/inventario."; return 5;
    }

    std::string name = "sshmanager-backup-" + created + "-" + sanitizeHostname(hostname());
    if (!label.empty()) name += "-" + label;
    name += ".tar.gz";
    const fs::path archive = fs::path(kBackupDir) / name;

    if (process::run({"tar", "-czf", archive.string(), "-C", stage.string(), "manifest.txt", "metadata", "payload"}) != 0) {
        cleanup(); message = "Falha criando arquivo tar.gz."; return 6;
    }
    if (::chmod(archive.c_str(), 0600) != 0) {
        std::error_code ec; fs::remove(archive, ec); cleanup();
        message = "Falha protegendo permissoes do arquivo de backup."; return 6;
    }
    if (!writeChecksum(archive) || ::chmod(checksumPath(archive).c_str(), 0600) != 0) {
        std::error_code ec; fs::remove(archive, ec); fs::remove(checksumPath(archive), ec); cleanup();
        message = "Falha criando/protegendo SHA-256."; return 6;
    }
    cleanup();

    archive_path = archive.string();
    message = "Backup criado. Contem material sensivel (PKI/chaves); mantenha o arquivo protegido.";
    return 0;
}

int BackupManager::verify(const std::string& archive_text,
                          std::string& message) {
    const fs::path archive(archive_text);
    std::error_code ec;
    const auto archive_status = fs::symlink_status(archive, ec);
    if (ec || !fs::is_regular_file(archive_status)) { message = "Arquivo de backup nao encontrado ou tipo inseguro."; return 2; }
    const auto size = fs::file_size(archive, ec);
    if (ec || size == 0 || size > kMaxArchiveSize) { message = "Tamanho de backup invalido ou acima de 512 MiB."; return 2; }
    const auto checksum_status = fs::symlink_status(checksumPath(archive), ec);
    if (ec || !fs::is_regular_file(checksum_status)) { message = "Arquivo .sha256 correspondente nao encontrado ou tipo inseguro."; return 3; }

    const auto expected = expectedChecksum(archive);
    const auto actual = sha256(archive);
    if (expected.empty() || actual.empty() || expected != actual) { message = "SHA-256 do backup nao confere."; return 4; }

    std::string listing_error;
    if (!validateTarListing(archive, listing_error)) { message = listing_error; return 5; }
    message = "Backup integro: SHA-256 e estrutura validados.";
    return 0;
}

int BackupManager::restore(const std::string& archive_text,
                           std::string& message) {
    if (!privileged()) { message = "Restauracao exige root."; return 2; }
    std::string verification;
    const int verify_rc = verify(archive_text, verification);
    if (verify_rc != 0) { message = "Restauracao cancelada: " + verification; return verify_rc; }

    const fs::path archive(archive_text);
    const auto extract = makeTempDirectory("restore");
    const auto rollback = makeTempDirectory("rollback");
    if (extract.empty() || rollback.empty()) {
        std::error_code ec; if (!extract.empty()) fs::remove_all(extract, ec); if (!rollback.empty()) fs::remove_all(rollback, ec);
        message = "Nao foi possivel criar staging/rollback."; return 6;
    }
    const auto cleanup = [&] { std::error_code ec; fs::remove_all(extract, ec); fs::remove_all(rollback, ec); };

    if (process::run({"tar", "--no-same-owner", "-xzf", archive.string(), "-C", extract.string()}) != 0 || !extractedTreeSafe(extract)) {
        cleanup(); message = "Falha extraindo backup com seguranca."; return 6;
    }
    std::string manifest_error;
    if (!validateManifest(extract / "manifest.txt", manifest_error)) {
        cleanup(); message = manifest_error; return 6;
    }

    std::vector<RestoreItem> items;
    items.reserve(kManagedPaths.size());
    for (const char* target_text : kManagedPaths) {
        RestoreItem item;
        item.target = fs::path(target_text);
        const auto rel = fs::path(relativeFromRoot(item.target));
        item.payload_source = extract / "payload" / rel;
        item.rollback_source = rollback / "payload" / rel;
        std::error_code ec;
        item.existed_before = fs::exists(item.target, ec);
        if (ec) { cleanup(); message = "Falha lendo estado atual de " + item.target.string(); return 7; }
        if (item.existed_before && !copyPreserve(item.target, item.rollback_source.parent_path())) {
            cleanup(); message = "Falha criando rollback de " + item.target.string(); return 7;
        }
        items.push_back(std::move(item));
    }

    for (const auto& item : items) {
        if (!removeManagedPath(item.target)) {
            const bool rolled_back = rollbackItems(items); cleanup(); message = rolled_back ? "Falha removendo configuracao atual; rollback executado." : "Falha removendo configuracao atual E rollback incompleto; intervencao manual necessaria."; return 8;
        }
        std::error_code ec;
        if (fs::exists(item.payload_source, ec)) {
            if (ec || !copyPreserve(item.payload_source, item.target.parent_path())) {
                const bool rolled_back = rollbackItems(items); cleanup(); message = rolled_back ? "Falha aplicando arquivos do backup; rollback executado." : "Falha aplicando backup E rollback incompleto; intervencao manual necessaria."; return 8;
            }
        } else if (ec) {
            const bool rolled_back = rollbackItems(items); cleanup(); message = rolled_back ? "Falha lendo payload; rollback executado." : "Falha lendo payload E rollback incompleto; intervencao manual necessaria."; return 8;
        }
    }

    std::string permission_error;
    if (!normalizeRestoredPermissions(permission_error)) {
        const bool rolled_back = rollbackItems(items);
        cleanup();
        message = (rolled_back ? "Restauracao rejeitada; rollback executado. " : "Restauracao rejeitada E rollback incompleto. ") + permission_error;
        return 9;
    }

    if (process::run({"systemctl", "daemon-reload"}) != 0) {
        const bool rolled_back = rollbackItems(items);
        cleanup();
        message = rolled_back
            ? "Restauracao rejeitada: systemctl daemon-reload falhou; rollback executado."
            : "Restauracao rejeitada: daemon-reload falhou E rollback incompleto; intervencao manual necessaria.";
        return 9;
    }
    std::string validation_error;
    if (!validateRestoredConfiguration(validation_error)) {
        const bool rolled_back = rollbackItems(items);
        cleanup();
        message = (rolled_back ? "Restauracao rejeitada; rollback executado. " : "Restauracao rejeitada E rollback incompleto; intervencao manual necessaria. ") + validation_error;
        return 9;
    }

    cleanup();
    message = "Restauracao concluida e validada. Servicos NAO foram reiniciados automaticamente; revise e recarregue/inicie manualmente quando estiver seguro.";
    return 0;
}

} // namespace sshmanager
