#include "user_manager.hpp"

#include <cassert>
#include <string>

int main() {
    using sshmanager::UserManager;

    assert(UserManager::validateUsername("cliente1"));
    assert(UserManager::validateUsername("_vpn-user"));
    assert(!UserManager::validateUsername("root@host"));
    assert(!UserManager::validateUsername("Usuario"));

    assert(UserManager::validateDate(""));
    assert(UserManager::validateDate("2026-08-10"));
    assert(!UserManager::validateDate("2026-02-30"));
    assert(!UserManager::validateDate("10/08/2026"));

    assert(UserManager::validatePasswordInput("Senha forte 123!"));
    assert(!UserManager::validatePasswordInput(""));
    assert(!UserManager::validatePasswordInput("senha:invalida"));
    assert(!UserManager::validatePasswordInput("linha1\nlinha2"));
    assert(!UserManager::validatePasswordInput("linha1\rlinha2"));
    assert(!UserManager::validatePasswordInput(std::string("abc\0def", 7)));
    assert(!UserManager::validatePasswordInput(std::string(1025, 'x')));

    return 0;
}
