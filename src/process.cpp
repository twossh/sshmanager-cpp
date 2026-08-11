#include "process.hpp"
#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <signal.h>
#include <sys/wait.h>
#include <unistd.h>

namespace sshmanager::process {
namespace {
std::vector<char*> buildArgv(const std::vector<std::string>& args) {
    std::vector<char*> argv;
    argv.reserve(args.size() + 1);
    for (const auto& a : args) argv.push_back(const_cast<char*>(a.c_str()));
    argv.push_back(nullptr);
    return argv;
}
int waitFor(pid_t pid) {
    int status = 0;
    while (::waitpid(pid, &status, 0) == -1) {
        if (errno != EINTR) return 1;
    }
    if (WIFEXITED(status)) return WEXITSTATUS(status);
    if (WIFSIGNALED(status)) return 128 + WTERMSIG(status);
    return 1;
}
bool writeAll(int fd, const std::string& data) {
    std::size_t off = 0;
    while (off < data.size()) {
        const auto n = ::write(fd, data.data() + off, data.size() - off);
        if (n < 0) { if (errno == EINTR) continue; return false; }
        off += static_cast<std::size_t>(n);
    }
    return true;
}
}

Result runCapture(const std::vector<std::string>& args) {
    if (args.empty()) return {};
    int p[2]{};
    if (::pipe(p) != 0) return {};
    const pid_t pid = ::fork();
    if (pid < 0) { ::close(p[0]); ::close(p[1]); return {}; }
    if (pid == 0) {
        ::close(p[0]);
        if (::dup2(p[1], STDOUT_FILENO) == -1 || ::dup2(p[1], STDERR_FILENO) == -1) _exit(126);
        ::close(p[1]);
        auto argv = buildArgv(args);
        ::execvp(argv[0], argv.data());
        _exit(127);
    }
    ::close(p[1]);
    std::string out;
    char buf[4096];
    bool read_ok = true;
    while (true) {
        const auto n = ::read(p[0], buf, sizeof(buf));
        if (n > 0) {
            out.append(buf, static_cast<std::size_t>(n));
            continue;
        }
        if (n == 0) break;
        if (errno == EINTR) continue;
        read_ok = false;
        break;
    }
    ::close(p[0]);
    const int rc = waitFor(pid);
    return {read_ok ? rc : (rc == 0 ? 1 : rc), out};
}

int run(const std::vector<std::string>& args) {
    if (args.empty()) return 1;
    const pid_t pid = ::fork();
    if (pid < 0) return 1;
    if (pid == 0) {
        auto argv = buildArgv(args);
        ::execvp(argv[0], argv.data());
        std::cerr << "Falha ao executar " << args.front() << ": " << std::strerror(errno) << '\n';
        _exit(127);
    }
    return waitFor(pid);
}

int runWithInput(const std::vector<std::string>& args, const std::string& input) {
    if (args.empty()) return 1;
    int p[2]{};
    if (::pipe(p) != 0) return 1;
    const pid_t pid = ::fork();
    if (pid < 0) { ::close(p[0]); ::close(p[1]); return 1; }
    if (pid == 0) {
        ::close(p[1]);
        if (::dup2(p[0], STDIN_FILENO) == -1) _exit(126);
        ::close(p[0]);
        auto argv = buildArgv(args);
        ::execvp(argv[0], argv.data());
        _exit(127);
    }
    ::close(p[0]);

    struct sigaction ignore_action{};
    struct sigaction previous_action{};
    ignore_action.sa_handler = SIG_IGN;
    ::sigemptyset(&ignore_action.sa_mask);
    if (::sigaction(SIGPIPE, &ignore_action, &previous_action) != 0) {
        ::close(p[1]);
        waitFor(pid);
        return 1;
    }

    const bool ok = writeAll(p[1], input);
    ::close(p[1]);
    ::sigaction(SIGPIPE, &previous_action, nullptr);

    const int rc = waitFor(pid);
    return ok ? rc : (rc == 0 ? 1 : rc);
}

bool commandExists(const std::string& command) {
    const char* pathEnv = std::getenv("PATH");
    if (!pathEnv) return false;
    std::string path(pathEnv);
    std::size_t start = 0;
    while (start <= path.size()) {
        const auto end = path.find(':', start);
        const auto dir = path.substr(start, end == std::string::npos ? std::string::npos : end - start);
        const auto candidate = (dir.empty() ? "." : dir) + "/" + command;
        if (::access(candidate.c_str(), X_OK) == 0) return true;
        if (end == std::string::npos) break;
        start = end + 1;
    }
    return false;
}
}
