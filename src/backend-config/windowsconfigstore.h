#pragma once
#include <QFile>

namespace dhc::windows {

void validatePath(const QString &path);
void ensurePrivateDirectory(const QString &path);
void verifyPrivateDirectory(const QString &path);
QString fileIdentity(QFile &file);
void flushFile(QFile &file);

}
