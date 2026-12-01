#pragma once

#include <QJsonObject>
#include <QStringList>

namespace dhc {

struct ConnectionDraft {
    QJsonObject settings;
    QStringList requiredCapabilities;
};

class ProfileTemplateManager {
public:
    // The returned draft contains values only, so callers can edit and persist it independently.
    static ConnectionDraft createProfile(const QString &catalog, const QString &id);
};

namespace detail {
QJsonObject readJson(const QString &path);
void require(bool condition, const QString &message);
void checkFields(const QJsonObject &object, const QStringList &required,
                 const QStringList &optional = {});
}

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
