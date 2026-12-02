#pragma once

#include <QByteArray>
#include <QJsonObject>
#include <QString>

namespace dhc {

// Holds one validated edit in memory until writeExisting() is called.
class ConfigurationFile {
public:
    ConfigurationFile(QString path, QString plugin, const QJsonObject &settings = {});
    bool changed() const { return original_ != edited_; }
    const QString &plugin() const { return plugin_; }
    const QByteArray &originalBytes() const { return original_; }
    const QJsonObject &originalValues() const { return before_; }
    const QJsonObject &editedValues() const { return after_; }
    void writeExisting() const;

private:
    void setValues(const QJsonObject &settings);

    QString path_, plugin_, identity_;
    QByteArray original_, edited_;
    QJsonObject before_, after_;
};

void saveBackup(const QString &path, const QByteArray &bytes);

} // namespace dhc
