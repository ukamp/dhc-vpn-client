#include "backendconfigdetail.h"
#include "profiletemplates.h"
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QRegularExpression>
#include <QSet>
#include <stdexcept>

namespace dhc {
namespace detail {

void require(bool condition, const QString &message)
{
    if (!condition)
        throw std::runtime_error(message.toStdString());
}

QJsonObject readJson(const QString &path)
{
    QFile file(path);
    require(file.open(QIODevice::ReadOnly), QStringLiteral("Cannot read JSON: %1").arg(path));
    require(file.size() <= 1024 * 1024, QStringLiteral("JSON exceeds size limit"));
    const auto bytes = file.readAll();
    QJsonParseError error{};
    const auto doc = QJsonDocument::fromJson(bytes, &error);
    require(error.error == QJsonParseError::NoError && doc.isObject(),
            QStringLiteral("Invalid JSON object: %1").arg(error.errorString()));
    // Qt decodes the JSON. Inspect the original tokens too, since an object
    // produced by Qt cannot retain two occurrences of the same key.
    static const QRegularExpression token(QStringLiteral(R"json("(?:[^"\\]|\\.)*"|[{}:])json"),
                                          QRegularExpression::DotMatchesEverythingOption);
    auto matches = token.globalMatch(QString::fromUtf8(bytes));
    QList<QSet<QString>> keys;
    QString previous;
    while (matches.hasNext()) {
        const auto text = matches.next().captured();
        if (text == u"{") keys.append(QSet<QString>{});
        else if (text == u"}") keys.removeLast();
        else if (text == u":") {
            const auto key = QJsonDocument::fromJson("[" + previous.toUtf8() + "]").array().at(0).toString();
            const auto folded = key.toCaseFolded();
            require(!keys.last().contains(folded), QStringLiteral("Duplicate JSON key: %1").arg(key));
            keys.last().insert(folded);
        }
        previous = text;
    }
    return doc.object();
}

void checkFields(const QJsonObject &object, const QStringList &required, const QStringList &optional)
{
    for (const auto &key : required)
        require(object.contains(key), QStringLiteral("Missing JSON key: %1").arg(key));
    for (auto it = object.begin(); it != object.end(); ++it)
        require(required.contains(it.key()) || optional.contains(it.key()),
                QStringLiteral("Unexpected JSON key: %1").arg(it.key()));
}

}
using detail::require;
using detail::checkFields;

BackendSettings BackendSettings::fromFile(const QString &path)
{
    const auto doc = detail::readJson(path);
    checkFields(doc, {"schemaVersion", "requires", "plugins"});
    require(doc["schemaVersion"].toDouble() == 1 && doc["requires"].isArray() &&
            doc["plugins"].isObject(), QStringLiteral("Unsupported backend settings schema"));
    BackendSettings settings;
    settings.plugins_ = doc["plugins"].toObject();
    require(!settings.plugins_.isEmpty(), QStringLiteral("Missing plugin settings"));
    for (const auto &capability : doc["requires"].toArray()) {
        require(capability.toString() == u"native-ipv6-esp" &&
                !settings.requiredCapabilities_.contains(capability.toString()), QStringLiteral("Invalid backend capability"));
        settings.requiredCapabilities_.append(capability.toString());
    }
    for (auto it = settings.plugins_.begin(); it != settings.plugins_.end(); ++it) {
        const bool wintun = it.key() == u"kernel-wintun";
        require((wintun || it.key() == u"kernel-wfp") && it.value().isObject(),
                QStringLiteral("Unsupported plugin"));
        const auto fields = it.value().toObject();
        require(!fields.isEmpty(), QStringLiteral("Empty plugin settings"));
        checkFields(fields, {}, wintun ? QStringList{"load", "native_esp"} : QStringList{"load"});
        for (auto field = fields.begin(); field != fields.end(); ++field)
            require(field.value().isBool(), QStringLiteral("Plugin values must be Boolean"));
        require(!fields["native_esp"].toBool() || settings.requiredCapabilities_.contains("native-ipv6-esp"),
                QStringLiteral("Native ESP capability is required"));
    }
    return settings;
}

BackendSettings BackendSettings::projectDefaults()
{
    BackendSettings settings;
    // The MSI enables both plugins. The backend defaults native_esp to false
    // when the setting is absent, so applying this preset need not insert it.
    settings.plugins_ = {
        {"kernel-wfp", QJsonObject{{"load", true}}},
        {"kernel-wintun", QJsonObject{{"load", true}, {"native_esp", false}}}
    };
    return settings;
}

ConnectionDraft ProfileTemplateManager::createProfile(const QString &catalog, const QString &id)
{
    require(QRegularExpression(QStringLiteral(R"(\A[a-z0-9]+(?:-[a-z0-9]+)*\z)")).match(id).hasMatch(),
            QStringLiteral("Invalid profile template ID"));
    const QDir folder(QDir(catalog).filePath(id));
    const auto doc = detail::readJson(folder.filePath("template.json"));
    checkFields(doc, {"schemaVersion","id","displayName","connectionDefaults"}, {"backendSettings"});
    require(doc["schemaVersion"].toDouble() == 1 && doc["id"].toString() == id &&
            !doc["displayName"].toString().trimmed().isEmpty() && doc["connectionDefaults"].isObject(),
            QStringLiteral("Invalid profile template metadata"));
    const auto defaults = doc["connectionDefaults"].toObject();
    checkFields(defaults, {"ikeVersion","authentication","ikeProposal","espProposal"},
                {"outerAddressFamily","encap","mobike"});
    require(defaults["ikeVersion"].toDouble() == 2 &&
            QStringList{"certificate","eap-mschapv2","psk"}.contains(defaults["authentication"].toString()),
            QStringLiteral("Invalid IKE or authentication default"));
    for (const auto *key : {"ikeProposal", "espProposal"})
        require(QRegularExpression(QStringLiteral(R"(\A[a-z0-9]+(?:[-,][a-z0-9]+)*\z)"))
                    .match(defaults[key].toString()).hasMatch(), QStringLiteral("Invalid proposal"));
    for (const auto *key : {"encap", "mobike"})
        require(!defaults.contains(key) || defaults[key].isBool(), QStringLiteral("Invalid Boolean default"));
    require(!defaults.contains("outerAddressFamily") ||
            QStringList{"ipv4","ipv6"}.contains(defaults["outerAddressFamily"].toString()),
            QStringLiteral("Invalid outer address family"));

    ConnectionDraft draft{defaults, {}};
    if (doc.contains("backendSettings")) {
        require(doc["backendSettings"].toString() == u"backend/settings.json",
                QStringLiteral("Invalid backend settings reference"));
        draft.requiredCapabilities = BackendSettings::fromFile(folder.filePath("backend/settings.json")).requiredCapabilities();
    }
    return draft;
}
}
