#define NOMINMAX
#include <windows.h>
#include <shlobj.h>
#include <msi.h>
#include "backendconfigurationmanager.h"
#include "windowsconfigstore.h"
#include <QCommandLineParser>
#include <QCoreApplication>
#include <QCryptographicHash>
#include <QDir>
#include <QFile>
#include <QJsonDocument>
#include <QProcess>
#include <QTextStream>

namespace {
using dhc::detail::require;
using ServiceHandle = std::unique_ptr<std::remove_pointer_t<SC_HANDLE>, decltype(&CloseServiceHandle)>;

QString programFiles()
{
    PWSTR path = nullptr;
    require(SUCCEEDED(SHGetKnownFolderPath(FOLDERID_ProgramFilesX64, 0, nullptr, &path)),
            QStringLiteral("Cannot locate 64-bit Program Files"));
    const auto result = QString::fromWCharArray(path);
    CoTaskMemFree(path);
    return result;
}

ServiceHandle openService(DWORD access)
{
    ServiceHandle scm(OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT), CloseServiceHandle);
    require(bool(scm), QStringLiteral("Cannot open Service Control Manager"));
    ServiceHandle service(OpenServiceW(scm.get(), L"charon-svc", access), CloseServiceHandle);
    require(bool(service), QStringLiteral("Cannot open charon-svc"));
    return service;
}

QByteArray readFile(const QString &path)
{
    dhc::windows::validatePath(path);
    QFile file(path);
    require(file.open(QIODevice::ReadOnly), QStringLiteral("Cannot read installed backend"));
    return file.readAll();
}

QString installation(const QString &root, const QString &exe, const QString &lib)
{
    auto service = openService(SERVICE_QUERY_CONFIG);
    DWORD size = 0;
    QueryServiceConfigW(service.get(), nullptr, 0, &size);
    require(size > 0, QStringLiteral("Cannot query service configuration"));
    QByteArray data(size, Qt::Uninitialized);
    auto *config = reinterpret_cast<QUERY_SERVICE_CONFIGW *>(data.data());
    require(QueryServiceConfigW(service.get(), config, size, &size), QStringLiteral("Cannot read service location"));
    auto image = QString::fromWCharArray(config->lpBinaryPathName).trimmed();
    if (image.startsWith(u'"') && image.endsWith(u'"')) image = image.mid(1, image.size() - 2);
    require(QDir::fromNativeSeparators(image).compare(exe, Qt::CaseInsensitive) == 0,
            QStringLiteral("A nonstandard service location is unsupported"));
    constexpr auto upgrade = L"{0A8C5F3E-7D4B-4E1F-9A6C-2B8E4D1F6A9C}";
    wchar_t product[39]{};
    wchar_t duplicate[39]{};
    require(MsiEnumRelatedProductsW(upgrade, 0, 0, product) == ERROR_SUCCESS &&
            MsiEnumRelatedProductsW(upgrade, 0, 1, duplicate) == ERROR_NO_MORE_ITEMS,
            QStringLiteral("Expected exactly one installed dhc-vpn MSI product"));
    wchar_t version[64]{};
    DWORD versionLength = 64;
    require(MsiGetProductInfoW(product, L"VersionString", version, &versionLength) == ERROR_SUCCESS,
            QStringLiteral("Cannot read MSI version"));
    constexpr auto serviceKey = LR"(SYSTEM\CurrentControlSet\Services\charon-svc)";
    DWORD bytes = 0;
    require(RegGetValueW(HKEY_LOCAL_MACHINE, serviceKey, L"Environment", RRF_RT_REG_MULTI_SZ,
                         nullptr, nullptr, &bytes) == ERROR_SUCCESS && bytes <= 65536,
            QStringLiteral("Cannot read service configuration environment"));
    QByteArray env(bytes, 0);
    require(RegGetValueW(HKEY_LOCAL_MACHINE, serviceKey, L"Environment", RRF_RT_REG_MULTI_SZ,
                         nullptr, env.data(), &bytes) == ERROR_SUCCESS,
            QStringLiteral("Cannot verify service configuration environment"));
    const auto serviceEnvironment = QString::fromWCharArray(
        reinterpret_cast<const wchar_t *>(env.constData()), bytes / sizeof(wchar_t)).split(QChar(0), Qt::SkipEmptyParts);
    QStringList conf;
    for (const auto &value : serviceEnvironment)
        if (value.startsWith("STRONGSWAN_CONF=", Qt::CaseInsensitive))
            conf.append(QDir::fromNativeSeparators(value.mid(16)));
    require(conf.size() == 1 && conf.first().compare(root + "/etc/strongswan.conf", Qt::CaseInsensitive) == 0,
            QStringLiteral("Nonstandard strongSwan service configuration"));
    QCryptographicHash hash(QCryptographicHash::Sha256);
    hash.addData(QCryptographicHash::hash(readFile(exe), QCryptographicHash::Sha256));
    hash.addData(QCryptographicHash::hash(readFile(lib), QCryptographicHash::Sha256));
    return QString::fromWCharArray(product) + ":" + QString::fromWCharArray(version) +
           ":" + QString::fromLatin1(hash.result().toHex());
}

dhc::ServiceState serviceState(const QString &root)
{
    try {
        auto service = openService(SERVICE_QUERY_STATUS);
        SERVICE_STATUS status{};
        if (!QueryServiceStatus(service.get(), &status)) return dhc::ServiceState::Unknown;
        if (status.dwCurrentState == SERVICE_STOPPED) return dhc::ServiceState::Stopped;
        if (status.dwCurrentState != SERVICE_RUNNING) return dhc::ServiceState::Unknown;
        const auto swanctl = root + "/sbin/swanctl.exe";
        dhc::windows::validatePath(swanctl);
        QProcess process;
        auto environment = QProcessEnvironment::systemEnvironment();
        environment.insert("STRONGSWAN_CONF", root + "/etc/strongswan.conf");
        process.setProcessEnvironment(environment);
        process.start(swanctl, {"--list-sas"});
        if (!process.waitForStarted(2000) || !process.waitForFinished(8000)) {
            process.kill();
            process.waitForFinished(1000);
            return dhc::ServiceState::Unknown;
        }
        if (process.exitStatus() != QProcess::NormalExit || process.exitCode() ||
            !process.readAllStandardError().trimmed().isEmpty()) return dhc::ServiceState::Unknown;
        return process.readAllStandardOutput().trimmed().isEmpty() ?
            dhc::ServiceState::Idle : dhc::ServiceState::Active;
    } catch (const std::exception &) {
        return dhc::ServiceState::Unknown;
    }
}
}

int main(int argc, char **argv)
{
    QCoreApplication app(argc, argv);
    QCommandLineParser parser;
    parser.setApplicationDescription("Manage global dhc-vpn backend configuration. The service must be stopped explicitly before writes.");
    parser.addHelpOption();
    parser.addPositionalArgument("action", "status, plan, activate, or restore");
    parser.addPositionalArgument("backend", "Backend preset for plan or activate (fritzbox-6490)", "[backend]");
    const QCommandLineOption confirmation("confirm", "Explicitly confirm global backend changes.");
    parser.addOption(confirmation);
    parser.process(app);
    try {
        const auto args = parser.positionalArguments();
        require(!args.isEmpty(), QStringLiteral("An action is required"));
        const auto root = QDir(programFiles()).filePath("dhc-vpn");
        const auto exe = root + "/bin/charon-svc.exe";
        const auto lib = root + "/bin/libcharon-0.dll";
        installation(root, exe, lib);
        dhc::BackendConfigurationManager manager({
            root + "/etc/strongswan.d/charon", root + "/etc/.backend-configuration",
            [&] { return installation(root, exe, lib); }, [&] { return serviceState(root); },
            [&](const QString &capability) {
                return capability == u"native-ipv6-esp" &&
                    readFile(lib).contains(QByteArrayLiteral("%s.plugins.kernel-wintun.native_esp\0"));
            }, {}});
        QJsonObject result;
        if (args.first() == u"status" && args.size() == 1) result = manager.status();
        else if (args.first() == u"restore" && args.size() == 1) {
            manager.restore(parser.isSet(confirmation));
            result = manager.status();
        } else {
            require(args.size() == 2 && (args.first() == u"plan" || args.first() == u"activate") &&
                    args.last() == u"fritzbox-6490", QStringLiteral("Invalid operation or backend preset"));
            const auto settings = dhc::BackendSettings::fromFile(":/templates/fritzbox-6490/backend/settings.json");
            if (args.first() == u"plan") result = manager.plan(settings);
            else {
                manager.activate(settings, parser.isSet(confirmation));
                result = manager.status();
            }
        }
        QTextStream(stdout) << QString::fromUtf8(QJsonDocument(result).toJson());
        return 0;
    } catch (const std::exception &error) {
        QTextStream(stderr) << error.what() << Qt::endl;
        return 1;
    }
}
