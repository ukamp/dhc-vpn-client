#include "backendconfigurationmanager.h"
#include "configurationfile.h"
#include "backendconfigdetail.h"
#include "windowsconfigstore.h"
#include <QCryptographicHash>
#include <QDir>
#include <QJsonArray>
#include <QLockFile>
#include <QUuid>

namespace dhc {
namespace {
using detail::require;

QString pluginPath(const BackendEnvironment &env, const QString &plugin)
{
    require(plugin == u"kernel-wfp" || plugin == u"kernel-wintun", QStringLiteral("Unexpected plugin"));
    return QDir(env.pluginDirectory).filePath(plugin + ".conf");
}

QList<ConfigurationFile> prepare(const BackendEnvironment &env, const BackendSettings &settings)
{
    for (const auto &capability : settings.requiredCapabilities())
        require(env.supports(capability), QStringLiteral("Missing backend capability: %1").arg(capability));
    QList<ConfigurationFile> changes;
    for (auto it = settings.plugins().begin(); it != settings.plugins().end(); ++it) {
        ConfigurationFile file(pluginPath(env, it.key()), it.key(), it.value().toObject());
        if (file.changed()) changes.append(std::move(file));
    }
    return changes;
}

void ensureStopped(const BackendEnvironment &env, const QString &identity)
{
    require(env.serviceState() == ServiceState::Stopped,
            QStringLiteral("Stop the VPN service explicitly before changing backend files"));
    require(!identity.isEmpty() && env.installationIdentity() == identity, QStringLiteral("Installation changed"));
}

QJsonArray describe(const QList<ConfigurationFile> &changes)
{
    QJsonArray rows;
    for (const auto &change : changes)
        rows.append(QJsonObject{{"plugin", change.plugin()}, {"from", change.originalValues()}, {"to", change.editedValues()}});
    return rows;
}

}

BackendConfigurationManager::BackendConfigurationManager(BackendEnvironment environment)
    : environment_(std::move(environment)) {}

QJsonObject BackendConfigurationManager::status() const
{
    const auto &env = environment_;
    QJsonObject plugins;
    for (const auto *name : {"kernel-wfp", "kernel-wintun"}) {
        const ConfigurationFile file(pluginPath(env, name), name);
        plugins[name] = file.originalValues();
    }
    const auto service = env.serviceState();
    return {{"plugins", plugins},
            {"service", QStringList{"Stopped","Idle","Active","Unknown"}.at(int(service))},
            {"runtime", service == ServiceState::Stopped ? QStringLiteral("Stopped") :
                                                           QStringLiteral("NotVerified")}};
}

QJsonObject BackendConfigurationManager::plan(const BackendSettings &settings) const
{
    return {{"changes", describe(prepare(environment_, settings))}, {"requiresStoppedService", true}};
}

QJsonObject BackendConfigurationManager::apply(const BackendSettings &settings, bool confirmed)
{
    require(confirmed, QStringLiteral("Explicit confirmation required"));
    const auto &env = environment_;
    const auto identity = env.installationIdentity();
    ensureStopped(env, identity);
    windows::ensurePrivateDirectory(env.stateDirectory);
    const auto lockPath = QDir(env.stateDirectory).filePath("configuration.lock");
    windows::validatePath(lockPath);
    QLockFile lock(lockPath);
    lock.setStaleLockTime(0);
    require(lock.tryLock(), QStringLiteral("Configuration lock is unavailable"));
    const auto changes = prepare(env, settings);
    if (changes.isEmpty()) return {{"changes", QJsonArray{}}};

    const auto id = QUuid::createUuid().toString(QUuid::Id128);
    const auto backup = QDir(env.stateDirectory).filePath(id);
    windows::ensurePrivateDirectory(backup);
    QStringList manifest;
    for (const auto &change : changes) {
        const auto name = change.plugin() + ".conf";
        saveBackup(QDir(backup).filePath(name), change.originalBytes());
        const auto hash = QCryptographicHash::hash(change.originalBytes(), QCryptographicHash::Sha256).toHex();
        manifest.append(QString::fromLatin1(hash) + "  " + name);
    }
    saveBackup(QDir(backup).filePath("sha256.txt"), (manifest.join(u'\n') + u'\n').toUtf8());
    for (const auto &change : changes) {
        try {
            ensureStopped(env, identity);
            if (env.checkpoint) env.checkpoint(change.plugin());
            change.writeExisting();
        } catch (const std::exception &error) {
            throw std::runtime_error(QStringLiteral("%1: %2. Changes may be incomplete. "
                "Keep the VPN service stopped and inspect the originals in %3.")
                .arg(change.plugin(), QString::fromUtf8(error.what()), backup).toStdString());
        }
    }
    return {{"changes", describe(changes)}, {"backup", backup}};
}
}
