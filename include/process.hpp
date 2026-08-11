#pragma once
#include <string>
#include <vector>

namespace sshmanager::process {
struct Result {
    int exit_code{1};
    std::string output;
};

Result runCapture(const std::vector<std::string>& args);
int run(const std::vector<std::string>& args);
int runWithInput(const std::vector<std::string>& args, const std::string& input);
bool commandExists(const std::string& command);
}
