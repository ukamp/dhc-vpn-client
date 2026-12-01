#include "backendconfigurationmanager.h"
#include "windowsconfigstore.h"
#include <QCryptographicHash>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QLockFile>
#include <QRegularExpression>
#include <QSaveFile>
#include <QScopeGuard>
#include <QStringDecoder>
#include <QUuid>

namespace dhc {
namespace {
using detail::require;
using windows::Snapshot;

QString journalPath(const BackendEnvironment &env) { return QDir(env.stateDirectory).filePath("journal.json"); }

QString livePath(const BackendEnvironment &env, const QString &plugin)
{
    require(plugin == u"kernel-wfp" || plugin == u"kernel-wintun", QStringLiteral("Unexpected plugin"));
    return QDir(env.pluginDirectory).filePath(plugin + ".conf");
}

QString transactionPath(const BackendEnvironment &env, const QString &id, const QString &plugin, const QString &suffix)
{
    require(QRegularExpression(QStringLiteral(R"(\A[0-9a-f]{32}\z)")).match(id).hasMatch(),
            QStringLiteral("Invalid journal transaction ID"));
    livePath(env, plugin);
    return QDir(suffix == u".prepared" ? env.pluginDirectory : env.stateDirectory)
        .filePath(".dhc-" + id + "-" + plugin + suffix);
}

QString hash(const QByteArray &bytes) { return QString::fromLatin1(QCryptographicHash::hash(bytes, QCryptographicHash::Sha256).toHex()); }

QJsonObject saveSnapshot(const Snapshot &snapshot)
{
    return {{"data", QString::fromLatin1(snapshot.bytes.toBase64())},
            {"security", QString::fromLatin1(snapshot.security.toBase64())},
            {"sha256", hash(snapshot.bytes)}, {"securitySha256", hash(snapshot.security)},
            {"fileId", snapshot.identity}};
}

Snapshot loadSnapshot(const QJsonValue &value)
{
    const auto data = value.toObject();
    Snapshot snapshot{QByteArray::fromBase64(data["data"].toString().toLatin1()),
                      QByteArray::fromBase64(data["security"].toString().toLatin1()),
                      data["fileId"].toString()};
    require(!snapshot.identity.isEmpty() && !snapshot.security.isEmpty() &&
            hash(snapshot.bytes) == data["sha256"].toString() &&
            hash(snapshot.security) == data["securitySha256"].toString(),
            QStringLiteral("Invalid or corrupt snapshot"));
    return snapshot;
}

bool same(const Snapshot &a, const Snapshot &b)
{
    return a.identity == b.identity && a.bytes == b.bytes && a.security == b.security;
}

QJsonObject loadJournal(const BackendEnvironment &env)
{
    windows::validatePath(env.stateDirectory);
    if (!QFileInfo::exists(env.stateDirectory)) return {};
    windows::verifyPrivateDirectory(env.stateDirectory);
    const auto path = journalPath(env);
    windows::validatePath(path);
    if (!QFileInfo::exists(path)) return {};
    const auto journal = detail::readJson(path);
    detail::checkFields(journal, {"schema","installation","state","baseline","known"}, {"pending"});
    require(journal["schema"].toDouble() == 1 && !journal["installation"].toString().isEmpty() &&
            (journal["state"].toString() == u"Active" || journal["state"].toString() == u"Restored") &&
            journal["known"].isObject() && journal["baseline"].isObject(),
            QStringLiteral("Unsupported journal schema"));
    return journal;
}

void saveJournal(const BackendEnvironment &env, const QJsonObject &journal)
{
    QSaveFile file(journalPath(env));
    file.setDirectWriteFallback(false);
    const auto bytes = QJsonDocument(journal).toJson(QJsonDocument::Compact);
    require(bytes.size() <= 1024 * 1024, QStringLiteral("Journal exceeds size limit"));
    require(file.open(QIODevice::WriteOnly) && file.write(bytes) == bytes.size() && file.commit(),
            QStringLiteral("Cannot commit protected journal"));
}

QByteArray edit(const QByteArray &original, const QString &plugin, const QJsonObject &settings)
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
                    output.append(indentation + it.key() + " = " + (it.value().toBool() ? "yes" : "no") +
                                  (line.endsWith(u'\r') ? "\r" : ""));
                }
            }
        } else {
            require(depth > 0 && value.hasMatch(), QStringLiteral("Unsupported plugin syntax"));
            const auto key = value.captured(2);
            if (depth == 1 && settings.contains(key)) {
                require(!seen.contains(key), QStringLiteral("Duplicate plugin key: %1").arg(key));
                seen.append(key);
                indentation = value.captured(1);
                const auto old = scalar.match(value.captured(4));
                require(old.hasMatch() && (key != u"native_esp" || old.captured(1) == u"yes" || old.captured(1) == u"no"),
                        QStringLiteral("Invalid plugin value: %1").arg(key));
                output.append(indentation + key + value.captured(3) +
                              (settings[key].toBool() ? "yes" : "no") + old.captured(2) + value.captured(5));
                continue;
            }
        }
        output.append(line);
    }
    require(opened && depth == 0, QStringLiteral("Missing or incomplete plugin section"));
    return (bom + output.join(u'\n')).toUtf8();
}

QString transactionId() { return QUuid::createUuid().toString(QUuid::Id128); }

void verifyKnown(const BackendEnvironment &env, const QJsonObject &known)
{
    for (auto it = known.begin(); it != known.end(); ++it)
        require(same(windows::snapshot(livePath(env, it.key())), loadSnapshot(it.value())),
                QStringLiteral("Configuration drift: %1").arg(it.key()));
}

void allowWrite(const BackendEnvironment &env, const QString &identity)
{
    require(env.installationIdentity() == identity, QStringLiteral("Installation changed"));
    require(env.serviceState() == ServiceState::Stopped,
            QStringLiteral("Stop the VPN service explicitly before changing backend files"));
}

struct TransactionFile {
    QString live, prepared, displaced;
    Snapshot before, after;
};

QList<TransactionFile> transactionFiles(const BackendEnvironment &env, const QJsonObject &pending)
{
    const auto id = pending["id"].toString();
    const auto files = pending["files"].toObject();
    require(!files.isEmpty(), QStringLiteral("Invalid pending transaction"));
    QList<TransactionFile> result;
    for (auto it = files.begin(); it != files.end(); ++it) {
        const auto row = it.value().toObject();
        result.append({livePath(env, it.key()), transactionPath(env, id, it.key(), ".prepared"),
                       transactionPath(env, id, it.key(), ".displaced"), loadSnapshot(row["before"]),
                       loadSnapshot(row["after"])});
    }
    return result;
}

bool isAt(const QString &path, const Snapshot &expected)
{
    return QFileInfo::exists(path) && same(windows::snapshot(path), expected);
}

void recover(const BackendEnvironment &env, QJsonObject journal)
{
    const auto files = transactionFiles(env, journal["pending"].toObject());
    const auto identity = journal["installation"].toString();
    allowWrite(env, identity);
    // Inspect every object before changing any of them. A missing target is
    // acceptable only with a verified displaced original and staged replacement.
    for (const auto &file : files) {
        const bool original = isAt(file.live, file.before);
        const bool published = isAt(file.live, file.after);
        const bool staged = isAt(file.prepared, file.after);
        const bool displaced = isAt(file.displaced, file.before);
        const bool untouched = original && staged && !QFileInfo::exists(file.displaced);
        const bool gap = !QFileInfo::exists(file.live) && displaced && staged;
        const bool applied = published && displaced && !QFileInfo::exists(file.prepared);
        require(untouched || gap || applied, QStringLiteral("Recovery found foreign or missing file state"));
    }
    for (auto it = files.crbegin(); it != files.crend(); ++it) {
        allowWrite(env, identity);
        if (isAt(it->live, it->after))
            windows::moveWithoutReplacement(it->live, it->prepared, it->after);
        if (!QFileInfo::exists(it->live))
            windows::moveWithoutReplacement(it->displaced, it->live, it->before);
        require(isAt(it->live, it->before), QStringLiteral("Recovery verification failed"));
    }
    journal.remove("pending");
    saveJournal(env, journal);
    for (const auto &file : files)
        if (isAt(file.prepared, file.after)) QFile::remove(file.prepared);
}

}

BackendConfigurationManager::BackendConfigurationManager(BackendEnvironment environment)
    : environment_(std::move(environment)) {}

QJsonObject BackendConfigurationManager::status() const
{
    const auto &env = environment_;
    const auto journal = loadJournal(env);
    const auto service = env.serviceState();
    const bool pending = journal.contains("pending");
    bool drift = false;
    if (!journal.isEmpty() && !pending) {
        windows::SecurityPrivileges privileges;
        try { verifyKnown(env, journal["known"].toObject()); }
        catch (const std::exception &) { drift = true; }
    }
    return {{"disk", pending ? QStringLiteral("RecoveryRequired") :
                              journal["state"].toString(QStringLiteral("Unmanaged"))},
            {"runtime", service == ServiceState::Stopped ? QStringLiteral("Stopped") :
                                                           QStringLiteral("NotVerified")},
            {"service", QStringList{"Stopped","Idle","Active","Unknown"}.at(int(service))},
            {"drift", drift}, {"installationChanged", !journal.isEmpty() &&
                         journal["installation"].toString() != env.installationIdentity()}};
}

QJsonObject BackendConfigurationManager::plan(const BackendSettings &settings) const
{
    const auto &env = environment_;
    const auto journal = loadJournal(env);
    require(!journal.contains("pending"), QStringLiteral("Recover the interrupted transaction first"));
    require(journal.isEmpty() || journal["installation"].toString() == env.installationIdentity(),
            QStringLiteral("Installation changed since backup"));
    for (const auto &capability : settings.requiredCapabilities())
        require(env.supports(capability), QStringLiteral("Missing backend capability: %1").arg(capability));
    windows::SecurityPrivileges privileges;
    verifyKnown(env, journal["known"].toObject());
    QJsonArray changes;
    for (auto it = settings.plugins().begin(); it != settings.plugins().end(); ++it) {
        const auto live = windows::snapshot(livePath(env, it.key()));
        if (edit(live.bytes, it.key(), it.value().toObject()) != live.bytes)
            changes.append(it.key());
    }
    return {{"changes", changes}, {"requiresStoppedService", true}};
}

void BackendConfigurationManager::activate(const BackendSettings &settings, bool confirmed)
{
    change(&settings, confirmed);
}

void BackendConfigurationManager::restore(bool confirmed)
{
    change(nullptr, confirmed);
}

void BackendConfigurationManager::change(const BackendSettings *settings, bool confirmed)
{
    require(confirmed, QStringLiteral("Explicit confirmation required"));
    const auto &env = environment_;
    const auto identity = env.installationIdentity();
    require(!identity.isEmpty(), QStringLiteral("Unknown installation identity"));
    allowWrite(env, identity);
    windows::SecurityPrivileges privileges;
    windows::ensurePrivateDirectory(env.stateDirectory);
    const auto lockPath = QDir(env.stateDirectory).filePath("transaction.lock");
    windows::validatePath(lockPath);
    QLockFile lock(lockPath);
    lock.setStaleLockTime(0);
    require(lock.tryLock(), QStringLiteral("Configuration transaction lock is unavailable"));
    auto journal = loadJournal(env);
    require(journal.isEmpty() || journal["installation"].toString() == identity,
            QStringLiteral("Installation changed since backup"));
    if (journal.contains("pending")) {
        require(!settings, QStringLiteral("Use restore to recover the interrupted transaction"));
        recover(env, journal);
        return;
    }
    if (!settings && (journal.isEmpty() || journal["state"].toString() == u"Restored")) return;
    if (settings) plan(*settings);
    auto known = journal.value("known").toObject();
    auto baseline = journal.value("baseline").toObject();
    verifyKnown(env, known);
    const auto targets = settings ? settings->plugins() : baseline;
    const auto id = transactionId();
    QJsonObject files;
    bool journalWritten = false;
    const auto discardUnpublished = qScopeGuard([&] {
        if (journalWritten) return;
        for (auto it = files.begin(); it != files.end(); ++it)
            QFile::remove(transactionPath(env, id, it.key(), ".prepared"));
    });
    for (auto it = targets.begin(); it != targets.end(); ++it) {
        const auto plugin = it.key();
        const auto before = windows::snapshot(livePath(env, plugin));
        if (known.contains(plugin))
            require(same(before, loadSnapshot(known[plugin])), QStringLiteral("Configuration drift"));
        if (!baseline.contains(plugin)) baseline[plugin] = saveSnapshot(before);
        known[plugin] = saveSnapshot(before);
        const auto desired = settings ? edit(before.bytes, plugin, it.value().toObject()) :
                                        loadSnapshot(it.value()).bytes;
        if (desired == before.bytes) continue;
        const auto after = windows::stage(transactionPath(env, id, plugin, ".prepared"), desired, before.security);
        files[plugin] = QJsonObject{{"before", saveSnapshot(before)}, {"after", saveSnapshot(after)}};
    }
    if (files.isEmpty()) return;
    if (journal.isEmpty())
        journal = {{"schema", 1}, {"installation", identity}, {"state", "Restored"}};
    journal["known"] = known;
    journal["baseline"] = baseline;
    journal["pending"] = QJsonObject{{"id", id}, {"files", files}};
    const auto transactions = transactionFiles(env, journal["pending"].toObject());
    saveJournal(env, journal);
    journalWritten = true;
    try {
        for (auto it = files.begin(); it != files.end(); ++it) {
            allowWrite(env, identity);
            const auto row = it.value().toObject();
            const auto source = livePath(env, it.key());
            const auto backup = transactionPath(env, id, it.key(), ".displaced");
            const auto staging = transactionPath(env, id, it.key(), ".prepared");
            windows::moveWithoutReplacement(source, backup, loadSnapshot(row["before"]));
            if (env.checkpoint) env.checkpoint("displaced");
            const auto after = loadSnapshot(row["after"]);
            windows::moveWithoutReplacement(staging, source, after);
            if (env.checkpoint) env.checkpoint("published");
            require(isAt(source, after), QStringLiteral("Published file verification failed"));
            known[it.key()] = row["after"];
        }
        auto committed = journal;
        committed.remove("pending");
        committed["known"] = known;
        committed["state"] = settings ? "Active" : "Restored";
        verifyKnown(env, known);
        saveJournal(env, committed);
    } catch (...) {
        recover(env, journal);
        throw;
    }
    for (const auto &file : transactions)
        if (isAt(file.displaced, file.before)) QFile::remove(file.displaced);
}

}
