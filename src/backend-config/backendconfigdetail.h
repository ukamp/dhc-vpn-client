#pragma once

#include <QJsonObject>
#include <QStringList>

namespace dhc {

namespace detail {
QJsonObject readJson(const QString &path);
void require(bool condition, const QString &message);
void checkFields(const QJsonObject &object, const QStringList &required,
                 const QStringList &optional = {});
}

}
