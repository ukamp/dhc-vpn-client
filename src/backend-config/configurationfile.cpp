#include "configurationfile.h"
#include "backendconfigdetail.h"
#include "windowsconfigstore.h"

#include <QFile>
#include <QRegularExpression>
#include <QStringDecoder>

namespace dhc {
namespace {
using detail::require;
constexpr qint64 maxConfigSize = 1024 * 1024;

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

} // namespace

ConfigurationFile::ConfigurationFile(QString path, QString plugin, const QJsonObject &settings)
    : path_(std::move(path)), plugin_(std::move(plugin))
{
    auto snapshot = readFile(path_);
    original_ = std::move(snapshot.bytes);
    identity_ = std::move(snapshot.identity);
    setValues(settings);
}

void ConfigurationFile::setValues(const QJsonObject &settings)
{
    QJsonObject before, after;
    auto edited = edit(original_, plugin_, settings, before);
    if (settings.isEmpty()) after = before;
    else edit(edited, plugin_, {}, after);
    before_ = std::move(before);
    edited_ = std::move(edited);
    after_ = std::move(after);
}

void ConfigurationFile::writeExisting() const
{
    windows::validatePath(path_);
    QFile file(path_);
    require(file.open(QIODevice::ReadWrite | QIODevice::ExistingOnly),
            QStringLiteral("Cannot open %1 for writing: %2").arg(path_, file.errorString()));
    const auto current = readOpenFile(file);
    require(current.identity == identity_ && current.bytes == original_,
            QStringLiteral("File changed after planning: %1").arg(path_));
    require(file.seek(0) && file.write(edited_) == edited_.size() && file.resize(edited_.size()),
            QStringLiteral("Write or resize failed: %1").arg(path_));
    windows::flushFile(file);
    file.close();
    const auto result = readFile(path_);
    require(result.bytes == edited_ && result.identity == identity_,
            QStringLiteral("File verification failed: %1").arg(path_));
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

} // namespace dhc
