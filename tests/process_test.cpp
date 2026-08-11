#include "process.hpp"

#include <cassert>
#include <string>

int main() {
    using namespace sshmanager;

    const auto captured = process::runCapture({"printf", "%s", "ok"});
    assert(captured.exit_code == 0);
    assert(captured.output == "ok");

    const std::string large_input(1024 * 1024, 'x');
    const int early_exit = process::runWithInput({"true"}, large_input);
    assert(early_exit != 128 + 13); // SIGPIPE must never terminate sshmanager.

    return 0;
}
