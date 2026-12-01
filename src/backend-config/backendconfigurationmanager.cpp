#include "backendconfigurationmanager.h"
#include "windowsconfigstore.h"
#include <QCryptographicHash>
#include <QDir>
#include <QFile>
#include <QJsonArray>
#include <QLockFile>
#include <QRegularExpression>
#include <QStringDecoder>
#include <QUuid>

namespace dhc {
namespace {
using detail::require;
constexpr qint64 maxConfigSize = 1024 * 1024;

QString pluginPath(const BackendEnvironment &env, const QString &plugin)
{
    require(plugin == u"kernel-wfp" || plugin == u"kernel-wintun", QStringLiteral("Unexpected plugin"));
    return QDir(env.pluginDirectory).filePath(plugin + ".conf");
}

struct FileState {
    QByteArray bytes;
    QString identity;
};

FileState readOpenFile(QFile &file)
{
    require(file.size() <= maxConfigSize && file.seek(0), QStringLiteral("Cannot read configuration"));
    const auto bytes = file.read(maxConfigSize + 1);
    require(file.error() == QFile::NoError && bytes.size() == file.size() &&
            bytes.size() <= maxConfigSize, QStringLiteral("Configuration read failed or changed"));
    return {bytes, windows::fileIdentity(file)};
}

FileState readFile(const QString &path)
{
    windows::validatePath(path);
    QFile file(path);
    require(file.open(QIODevice::ReadOnly | QIODevice::ExistingOnly),
            QStringLiteral("Cannot open %1: %2").arg(path, file.errorString()));
    return readOpenFile(file);
}

QByteArray edit(const QByteArray &original, const QString &plugin, const QJsonObject &settings, QJsonObject &observed)
{
    QStringDecoder decoder(QStringDecoder::Utf8, QStringConverter::Flag::ConvertInitialBom);
    const QString text = decoder(original);
    require(!decoder.hasError(), QStringLiteral("Plugin file is not UTF-8"));
    const QString bom = text.startsWith(QChar(0xfeff)) ? text.left(1) : QString{};
    const auto body = text.mid(bom.size());
    const auto lines = body.split(u'\n');
    static const QRegularExpression close(QStringLiteral(R"(^[ \t]*\}[ \t]*(?:#.*)?\r?$)"));
    static const QRegularExpression section(QStringLiteral(R"(^[ \t]*([\w.-]+)[ \t]*\{[ \t]*(?:#.*)?\r?$)"));
    static const QRegularExpression assignment(QStringLiteral(R"(^([ \t]*)([\w.-]+)([ \t]*=[ \t]*)([^\r]*)(\r?)$)"));
    static const QRegularExpression scalar(QStringLiteral(R"(^(yes|no|[+-]?\d+)([ \t]*(?:#.*)?)$)"));
    QStringList output;
    QStringList seen;
    QString indentation = "    ";
    int depth = 0;
    bool opened = false;
    for (const auto &line : lines) {
        const auto trimmed = line.trimmed();
        const auto open = section.match(line);
        const auto value = assignment.match(line);
        if (trimmed.isEmpty() || trimmed.startsWith(u'#')) {
            output.append(line);
            continue;
        }
        if (open.hasMatch()) {
            require(depth || (!opened && open.captured(1) == plugin), QStringLiteral("Unexpected plugin section"));
            opened = true;
            ++depth;
        } else if (close.match(line).hasMatch()) {
            require(depth > 0, QStringLiteral("Unexpected closing brace"));
            if (--depth == 0) {
                for (auto it = settings.begin(); it != settings.end(); ++it) {
                    if (seen.contains(it.key())) continue;
                    require(it.key() == u"native_esp", QStringLiteral("Required plugin setting missing"));
                    if (!it.value().toBool()) continue;
                    output.append(indentation + it.key() + " = " + (it.value().toBool() ? "yes" : "no") +
                                  (line.endsWith(u'\r') ? "\r" : ""));
                }
            }
        } else {
            require(depth > 0 && value.hasMatch(), QStringLiteral("Unsupported plugin syntax"));
            const auto key = value.captured(2);
            if (depth == 1 && (key == u"load" || (plugin == u"kernel-wintun" && key == u"native_esp"))) {
                require(!seen.contains(key), QStringLiteral("Duplicate plugin key: %1").arg(key));
                seen.append(key);
                indentation = value.captured(1);
                const auto old = scalar.match(value.captured(4));
                require(old.hasMatch() && (key != u"native_esp" || old.captured(1) == u"yes" || old.captured(1) == u"no"),
                        QStringLiteral("Invalid plugin value: %1").arg(key));
                const auto literal = old.captured(1);
                const QJsonValue current = literal == u"yes" || literal == u"no"
                    ? QJsonValue(literal == u"yes") : QJsonValue(literal);
                observed[key] = current;
                if (settings.contains(key) && current != settings[key]) {
                    output.append(indentation + key + value.captured(3) +
                                  (settings[key].toBool() ? "yes" : "no") + old.captured(2) + value.captured(5));
                    continue;
                }
            }
        }
        output.append(line);
    }
    require(opened && depth == 0, QStringLiteral("Missing or incomplete plugin section"));
    require(observed.contains("load"), QStringLiteral("Required plugin setting missing: load"));
    if (plugin == u"kernel-wintun" && !observed.contains("native_esp")) {
        observed["native_esp"] = false;
        observed["nativeEspImplicit"] = true;
    }
    return (bom + output.join(u'\n')).toUtf8();
}

struct Change {
    QString plugin;
    FileState before;
    QByteArray after;
    QJsonObject from, to;
};

QList<Change> prepare(const BackendEnvironment &env, const BackendSettings &settings)
{
    for (const auto &capability : settings.requiredCapabilities())
        require(env.supports(capability), QStringLiteral("Missing backend capability: %1").arg(capability));
    QList<Change> changes;
    for (auto it = settings.plugins().begin(); it != settings.plugins().end(); ++it) {
        const auto before = readFile(pluginPath(env, it.key()));
        QJsonObject observed, desired;
        const auto after = edit(before.bytes, it.key(), it.value().toObject(), observed);
        edit(after, it.key(), {}, desired);
        if (after != before.bytes) changes.append({it.key(), before, after, observed, desired});
    }
    return changes;
}

void ensureStopped(const BackendEnvironment &env, const QString &identity)
{
    require(env.serviceState() == ServiceState::Stopped,
            QStringLiteral("Stop the VPN service explicitly before changing backend files"));
    require(!identity.isEmpty() && env.installationIdentity() == identity, QStringLiteral("Installation changed"));
}

void saveBackup(const QString &path, const QByteArray &bytes)
{
    QFile file(path);
    require(file.open(QIODevice::WriteOnly | QIODevice::NewOnly) && file.write(bytes) == bytes.size(),
            QStringLiteral("Cannot save backup: %1").arg(path));
    windows::flushFile(file);
    file.close();
    require(readFile(path).bytes == bytes, QStringLiteral("Cannot verify backup: %1").arg(path));
}

void writeExisting(const QString &path, const Change &change)
{
    windows::validatePath(path);
    QFile file(path);
    require(file.open(QIODevice::ReadWrite | QIODevice::ExistingOnly),
            QStringLiteral("Cannot open %1 for writing: %2").arg(path, file.errorString()));
    const auto current = readOpenFile(file);
    require(current.identity == change.before.identity && current.bytes == change.before.bytes,
            QStringLiteral("File changed after planning: %1").arg(path));
    require(file.seek(0) && file.write(change.after) == change.after.size() && file.resize(change.after.size()),
            QStringLiteral("Write or resize failed: %1").arg(path));
    windows::flushFile(file);
    file.close();
    const auto result = readFile(path);
    require(result.bytes == change.after && result.identity == change.before.identity,
            QStringLiteral("File verification failed: %1").arg(path));
}

QJsonArray describe(const QList<Change> &changes)
{
    QJsonArray rows;
    for (const auto &change : changes)
        rows.append(QJsonObject{{"plugin", change.plugin}, {"from", change.from}, {"to", change.to}});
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
        QJsonObject observed;
        edit(readFile(pluginPath(env, name)).bytes, name, {}, observed);
        plugins[name] = observed;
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
        const auto name = change.plugin + ".conf";
        saveBackup(QDir(backup).filePath(name), change.before.bytes);
        const auto hash = QCryptographicHash::hash(change.before.bytes, QCryptographicHash::Sha256).toHex();
        manifest.append(QString::fromLatin1(hash) + "  " + name);
    }
    saveBackup(QDir(backup).filePath("sha256.txt"), (manifest.join(u'\n') + u'\n').toUtf8());
    for (const auto &change : changes) {
        try {
            ensureStopped(env, identity);
            if (env.checkpoint) env.checkpoint(change.plugin);
            writeExisting(pluginPath(env, change.plugin), change);
        } catch (const std::exception &error) {
            throw std::runtime_error(QStringLiteral("%1: %2. Changes may be incomplete. "
                "Keep the VPN service stopped and inspect the originals in %3.")
                .arg(change.plugin, QString::fromUtf8(error.what()), backup).toStdString());
        }
    }
    return {{"changes", describe(changes)}, {"backup", backup}};
}
}
