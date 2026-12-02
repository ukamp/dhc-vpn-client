#pragma once

#include "backendsettings.h"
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

}
