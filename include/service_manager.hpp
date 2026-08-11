#pragma once
#include <string>
#include <vector>

namespace sshmanager {
struct ServiceInfo {
    std::string id;
    std::string label;
    std::string unit;
    bool installed{false};
    bool active{false};
    bool enabled{false};
};
class ServiceManager {
public:
    static std::vector<ServiceInfo> all();
    static int control(const std::string& id, const std::string& action);
    static int installComponent(const std::string& id);
    static std::string logs(const std::string& id, int lines = 30);
};
}
