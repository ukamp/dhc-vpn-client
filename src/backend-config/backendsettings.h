#pragma once

#include <QJsonObject>
#include <QStringList>

namespace dhc {

class BackendSettings {
public:
    static BackendSettings fromFile(const QString &path);
    static BackendSettings projectDefaults();
    const QJsonObject &plugins() const { return plugins_; }
    const QStringList &requiredCapabilities() const { return requiredCapabilities_; }

private:
    BackendSettings() = default;
    QJsonObject plugins_;
    QStringList requiredCapabilities_;
};

}
