#pragma once
#include "profiletemplates.h"
#include <functional>

namespace dhc {

enum class ServiceState { Stopped, Idle, Active, Unknown };

struct BackendEnvironment {
    QString pluginDirectory;
    QString stateDirectory;
    std::function<QString()> installationIdentity;
    std::function<ServiceState()> serviceState;
    std::function<bool(const QString &)> supports;
    // Internal seam for isolated write-failure tests.
    std::function<void(const QString &)> checkpoint;
};

class BackendConfigurationManager {
public:
    explicit BackendConfigurationManager(BackendEnvironment environment);
    QJsonObject status() const;
    QJsonObject plan(const BackendSettings &settings) const;
    QJsonObject apply(const BackendSettings &settings, bool confirmed);
private:
    BackendEnvironment environment_;
};

}
