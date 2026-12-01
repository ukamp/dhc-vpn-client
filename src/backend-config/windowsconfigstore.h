#pragma once
#include <QByteArray>
#include <QString>
#include <memory>

namespace dhc::windows {

struct Snapshot {
    QByteArray bytes;
    QByteArray security;
    QString identity;
};

class SecurityPrivileges {
public:
    SecurityPrivileges();
    ~SecurityPrivileges();
    SecurityPrivileges(const SecurityPrivileges &) = delete;
    SecurityPrivileges &operator=(const SecurityPrivileges &) = delete;
private:
    struct State;
    std::unique_ptr<State> state_;
};

void validatePath(const QString &path);
void ensurePrivateDirectory(const QString &path);
void verifyPrivateDirectory(const QString &path);
Snapshot snapshot(const QString &path);
Snapshot stage(const QString &path, const QByteArray &bytes, const QByteArray &security);
void moveWithoutReplacement(const QString &from, const QString &to, const Snapshot &expected);

}
