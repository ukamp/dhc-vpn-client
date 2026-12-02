#define NOMINMAX
#include <windows.h>
#include <sddl.h>
#include <aclapi.h>
#include "backendconfigdetail.h"
#include "profiletemplates.h"
#include "backendconfigurationmanager.h"
#include "windowsconfigstore.h"
#include <QCoreApplication>
#include <QCryptographicHash>
#include <QDir>
#include <QFile>
#include <QLockFile>
#include <QProcess>
#include <QTemporaryDir>
#include <QtTest>

namespace {
using dhc::detail::require;
using dhc::ServiceState;
const QString source = QStringLiteral(TEMPLATE_SOURCE);
const QByteArray wfp = "\xef\xbb\xbfkernel-wfp {\r\n\tload = yes  # keep\r\n\tunknown = untouched\r\n}\r\n";
const QByteArray wintun = "kernel-wintun {\n    load = no\n    next {\n        native_esp = no\n    }\n}\n";

void write(const QString &path, const QByteArray &bytes)
{
    QFile file(path);
    require(file.open(QIODevice::WriteOnly | QIODevice::Truncate) && file.write(bytes) == bytes.size(),
            QStringLiteral("Cannot write test file"));
}

void setFixtureSecurity(const QString &path, const wchar_t *sddl)
{
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    require(ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, SDDL_REVISION_1, &descriptor, nullptr),
            "Cannot decode MSI fixture descriptor");
    const auto release = qScopeGuard([&] { LocalFree(descriptor); });
    const auto name = QDir::toNativeSeparators(path).toStdWString();
    const auto file = CreateFileW(name.c_str(), WRITE_DAC | WRITE_OWNER | ACCESS_SYSTEM_SECURITY, 0,
                                  nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr);
    require(file != INVALID_HANDLE_VALUE, "Cannot open MSI fixture object");
    const auto close = qScopeGuard([&] { CloseHandle(file); });
    WIN32_STREAM_ID header{};
    header.dwStreamId = BACKUP_SECURITY_DATA;
    header.dwStreamAttributes = STREAM_CONTAINS_SECURITY;
    header.Size.QuadPart = GetSecurityDescriptorLength(descriptor);
    QByteArray stream(reinterpret_cast<const char *>(&header), offsetof(WIN32_STREAM_ID, cStreamName));
    stream.append(static_cast<const char *>(descriptor), header.Size.QuadPart);
    void *context = nullptr;
    DWORD written = 0, ignored = 0;
    const auto restored = BackupWrite(file, reinterpret_cast<LPBYTE>(stream.data()), DWORD(stream.size()),
                                      &written, FALSE, TRUE, &context);
    BackupWrite(file, nullptr, 0, &ignored, TRUE, TRUE, &context);
    require(restored && written == DWORD(stream.size()), "Cannot restore MSI fixture security");
}

void createMsiFiles(const QString &parent, const QString &wfpPath, const QString &wintunPath)
{
    // These are the file and parent descriptors from a standard MSI install.
    // The parent clone is nested below an independent protected test root.
    constexpr auto fileSecurity = L"O:SYG:SYD:AI(A;ID;FA;;;SY)(A;ID;FA;;;BA)"
        L"(A;ID;0x1200a9;;;BU)(A;ID;0x1200a9;;;AC)(A;ID;0x1200a9;;;S-1-15-2-2)";
    constexpr auto parentSecurity = L"O:SYG:SYD:AI"
        L"(A;ID;FA;;;S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464)"
        L"(A;CIIOID;GA;;;S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464)"
        L"(A;ID;FA;;;SY)(A;OICIIOID;GA;;;SY)(A;ID;FA;;;BA)(A;OICIIOID;GA;;;BA)"
        L"(A;ID;0x1200a9;;;BU)(A;OICIIOID;GXGR;;;BU)(A;OICIIOID;GA;;;CO)"
        L"(A;ID;0x1200a9;;;AC)(A;OICIIOID;GXGR;;;AC)"
        L"(A;ID;0x1200a9;;;S-1-15-2-2)(A;OICIIOID;GXGR;;;S-1-15-2-2)";
    require(QDir().mkpath(parent), "Cannot create MSI test directory");
    setFixtureSecurity(parent, parentSecurity);
    const auto name = QDir::toNativeSeparators(parent).toStdWString();
    const auto directory = CreateFileW(name.c_str(), READ_CONTROL | ACCESS_SYSTEM_SECURITY,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
        OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr);
    require(directory != INVALID_HANDLE_VALUE, "Cannot verify MSI fixture parent");
    const auto close = qScopeGuard([&] { CloseHandle(directory); });
    constexpr SECURITY_INFORMATION flags = OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION |
        DACL_SECURITY_INFORMATION | SACL_SECURITY_INFORMATION | LABEL_SECURITY_INFORMATION |
        ATTRIBUTE_SECURITY_INFORMATION | SCOPE_SECURITY_INFORMATION;
    DWORD size = 0;
    GetKernelObjectSecurity(directory, flags, nullptr, 0, &size);
    QByteArray actual(size, 0);
    require(size && GetKernelObjectSecurity(directory, flags, actual.data(), size, &size),
            "Cannot read MSI fixture parent descriptor");
    actual.resize(size);
    require(QCryptographicHash::hash(actual, QCryptographicHash::Sha256).toHex() ==
        "95f8aab8585785dbec98ebd48149985224bc2d50078db6a1c17e47e45eda9b82",
        "MSI fixture parent descriptor differs from the observed descriptor");

    write(wfpPath, wfp);
    write(wintunPath, wintun);
    setFixtureSecurity(wfpPath, fileSecurity);
    setFixtureSecurity(wintunPath, fileSecurity);
}

struct Fixture {
    QTemporaryDir scratch{QDir::temp().filePath("dhc-qt-test-XXXXXX")};
    QString protectedRoot = scratch.filePath("protected");
    QString plugins = QDir(protectedRoot).filePath("plugins");
    QString state = QDir(protectedRoot).filePath("state");
    QString identity = "msi-a";
    ServiceState service = ServiceState::Stopped;
    bool capability = true;
    std::function<void(const QString &)> checkpoint;
    dhc::BackendConfigurationManager manager{{
        plugins, state, [&] { return identity; }, [&] { return service; },
        [&](const QString &) { return capability; },
        [&](const QString &step) { if (checkpoint) checkpoint(step); }}};
    Fixture() {
        require(scratch.isValid(), "Cannot create isolated temporary directory");
        dhc::windows::ensurePrivateDirectory(protectedRoot);
        createMsiFiles(plugins, path("kernel-wfp"), path("kernel-wintun"));
    }
    QString path(const QString &plugin) const { return QDir(plugins).filePath(plugin + ".conf"); }
};

dhc::BackendSettings settings()
{
    return dhc::BackendSettings::fromFile(QDir(source).filePath("fritzbox-6490/backend/settings.json"));
}
}

namespace {
void enableFixturePrivileges()
{
    HANDLE token = nullptr;
    require(OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &token),
            "Fixture token unavailable");
    const auto release = qScopeGuard([&] { CloseHandle(token); });
    for (const auto *name : {L"SeRestorePrivilege", L"SeSecurityPrivilege"}) {
        TOKEN_PRIVILEGES privilege{};
        privilege.PrivilegeCount = 1;
        require(LookupPrivilegeValueW(nullptr, name, &privilege.Privileges[0].Luid), "Fixture privilege unavailable");
        privilege.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
        require(AdjustTokenPrivileges(token, FALSE, &privilege, 0, nullptr, nullptr) &&
                GetLastError() == ERROR_SUCCESS, "Fixture requires an elevated test process");
    }
}

QByteArray read(const QString &path)
{
    QFile file(path);
    require(file.open(QIODevice::ReadOnly | QIODevice::ExistingOnly), "Cannot read test file");
    return file.readAll();
}

SECURITY_DESCRIPTOR_CONTROL control(const QByteArray &descriptor)
{
    SECURITY_DESCRIPTOR_CONTROL flags{};
    DWORD revision = 0;
    require(GetSecurityDescriptorControl(const_cast<char *>(descriptor.constData()), &flags, &revision),
            "Cannot read fixture descriptor control flags");
    return flags;
}

struct Snapshot {
    QByteArray bytes, security;
    QString identity;
};

Snapshot snapshot(const QString &path)
{
    QFile file(path);
    require(file.open(QIODevice::ReadOnly | QIODevice::ExistingOnly), "Cannot read fixture bytes");
    const auto name = QDir::toNativeSeparators(path).toStdWString();
    const auto handle = CreateFileW(name.c_str(), READ_CONTROL | ACCESS_SYSTEM_SECURITY,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, 0, nullptr);
    require(handle != INVALID_HANDLE_VALUE, "Cannot read full fixture security");
    const auto close = qScopeGuard([&] { CloseHandle(handle); });
    constexpr SECURITY_INFORMATION flags = OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION |
        DACL_SECURITY_INFORMATION | SACL_SECURITY_INFORMATION | LABEL_SECURITY_INFORMATION |
        ATTRIBUTE_SECURITY_INFORMATION | SCOPE_SECURITY_INFORMATION;
    DWORD size = 0;
    GetKernelObjectSecurity(handle, flags, nullptr, 0, &size);
    QByteArray security(size, 0);
    require(size && GetKernelObjectSecurity(handle, flags, security.data(), size, &size),
            "Cannot read fixture descriptor");
    security.resize(size);
    return {file.readAll(), security, dhc::windows::fileIdentity(file)};
}
}

class BackendTests : public QObject {
    Q_OBJECT
private slots:
    void profileDraftIndependent()
    {
        QTemporaryDir scratch;
        QVERIFY(scratch.isValid());
        const auto id = "default";
        const auto base = scratch.filePath(id);
        QVERIFY(QDir().mkpath(base));
        const auto path = QDir(base).filePath("template.json");
        QVERIFY(QFile::copy(QDir(source).filePath("default/template.json"), path));
        const auto sentinel = scratch.filePath("backend.conf");
        write(sentinel, "Global settings sentinel");
        auto draft = dhc::ProfileTemplateManager::createProfile(scratch.path(), id);
        auto other = dhc::ProfileTemplateManager::createProfile(scratch.path(), id);
        draft.settings["ikeProposal"] = "custom";
        QFile original(path);
        QVERIFY(original.open(QIODevice::ReadOnly));
        auto changed = original.readAll();
        original.close();
        write(path, changed.replace("aes256-sha256-modp2048", "aes128-sha256-modp2048"));
        QCOMPARE(dhc::ProfileTemplateManager::createProfile(scratch.path(), id).settings["ikeProposal"].toString(),
                 QStringLiteral("aes128-sha256-modp2048"));
        QVERIFY(QFile::remove(path));
        QCOMPARE(draft.settings["ikeProposal"].toString(), QStringLiteral("custom"));
        QCOMPARE(other.settings["ikeProposal"].toString(), QStringLiteral("aes256-sha256-modp2048"));
        QVERIFY_EXCEPTION_THROWN(dhc::ProfileTemplateManager::createProfile(scratch.path(), id), std::runtime_error);
        QVERIFY(!draft.settings.contains("id"));
        QFile backend(sentinel);
        QVERIFY(backend.open(QIODevice::ReadOnly));
        QCOMPARE(backend.readAll(), QByteArray("Global settings sentinel"));
        QCOMPARE(dhc::ProfileTemplateManager::createProfile(source, "fritzbox-6490").requiredCapabilities,
                 QStringList{"native-ipv6-esp"});
    }

    void rejectsMalformedSettings()
    {
        QTemporaryDir scratch;
        const auto path = scratch.filePath("settings.json");
        for (const auto &json : {
             R"({"schemaVersion":1,"requires":[],"plugins":{"kernel-wfp":{"load":false,"l\u006fad":true}}})",
             R"({"schemaVersion":1,"requires":[],"plugins":{"kernel-wfp":{"extra":false}}})",
             R"({"schemaVersion":1,"requires":[],"plugins":{"kernel-wintun":{"native_esp":true}}})",
             R"({"schemaVersion":1,"requires":[],"plugins":{"../kernel-wfp":{"load":false}}})"}) {
            write(path, json);
            QVERIFY_EXCEPTION_THROWN(dhc::BackendSettings::fromFile(path), std::runtime_error);
        }
        QVERIFY_EXCEPTION_THROWN(dhc::ProfileTemplateManager::createProfile(source, "../default"), std::runtime_error);
    }

    void appliesInPlace()
    {
        if (qEnvironmentVariable("DHC_PRIVILEGED_TESTS") != u"1") QSKIP("Opt-in privileged Windows fixture");
        try {
            Fixture f;
            const auto one = snapshot(f.path("kernel-wfp"));
            const auto two = snapshot(f.path("kernel-wintun"));
            QCOMPARE(QCryptographicHash::hash(one.security, QCryptographicHash::Sha256).toHex(),
                QByteArray("48a7ec2cb29ee275f35e347e8b4f52fe5f33d746c07936720f4c32b4270d0180"));
            QVERIFY((control(one.security) & SE_DACL_AUTO_INHERITED) != 0);
            QVERIFY(!(control(one.security) & SE_DACL_PROTECTED));
            QCOMPARE(f.manager.plan(settings())["changes"].toArray().size(), 2);
            QVERIFY(!QFileInfo::exists(f.state));
            QVERIFY_EXCEPTION_THROWN(f.manager.apply(settings(), false), std::runtime_error);
            const auto result = f.manager.apply(settings(), true);
            const auto backup = result["backup"].toString();
            dhc::windows::verifyPrivateDirectory(backup);
            QCOMPARE(read(QDir(backup).filePath("kernel-wfp.conf")), one.bytes);
            QCOMPARE(read(QDir(backup).filePath("kernel-wintun.conf")), two.bytes);
            QVERIFY(read(QDir(backup).filePath("sha256.txt")).contains(QCryptographicHash::hash(
                one.bytes, QCryptographicHash::Sha256).toHex()));
            const auto appliedOne = snapshot(f.path("kernel-wfp"));
            const auto appliedTwo = snapshot(f.path("kernel-wintun"));
            QCOMPARE(appliedOne.bytes, QByteArray(wfp).replace("yes  #", "no  #"));
            QVERIFY(appliedOne.bytes.size() < one.bytes.size());
            QVERIFY(appliedTwo.bytes.size() > two.bytes.size());
            QVERIFY(appliedTwo.bytes.contains("        native_esp = no\n    }\n    native_esp = yes"));
            QCOMPARE(appliedOne.identity, one.identity);
            QCOMPARE(appliedOne.security, one.security);
            QCOMPARE(appliedTwo.identity, two.identity);
            QCOMPARE(appliedTwo.security, two.security);
            QVERIFY(f.manager.apply(settings(), true)["changes"].toArray().isEmpty());
            QCOMPARE(QDir(f.state).entryList(QDir::Dirs | QDir::NoDotAndDotDot).size(), 1);
            const auto standard = f.manager.apply(dhc::BackendSettings::projectDefaults(), true);
            QVERIFY(standard["backup"].toString() != backup);
            QCOMPARE(read(QDir(backup).filePath("kernel-wfp.conf")), one.bytes);
            QCOMPARE(f.manager.status()["plugins"].toObject()["kernel-wintun"].toObject()["native_esp"].toBool(), false);
            QCOMPARE(snapshot(f.path("kernel-wintun")).security, two.security);
            QCOMPARE(snapshot(f.path("kernel-wintun")).identity, two.identity);
            // Exercise the emergency procedure manually. It does not go through the manager.
            write(f.path("kernel-wfp"), read(QDir(backup).filePath("kernel-wfp.conf")));
            write(f.path("kernel-wintun"), read(QDir(backup).filePath("kernel-wintun.conf")));
            const auto restoredOne = snapshot(f.path("kernel-wfp"));
            const auto restoredTwo = snapshot(f.path("kernel-wintun"));
            QCOMPARE(restoredOne.bytes, one.bytes);
            QCOMPARE(restoredOne.identity, one.identity);
            QCOMPARE(restoredOne.security, one.security);
            QCOMPARE(restoredTwo.bytes, two.bytes);
            QCOMPARE(restoredTwo.identity, two.identity);
            QCOMPARE(restoredTwo.security, two.security);
        } catch (const std::exception &error) { QFAIL(error.what()); }
    }

    void rejectsUnsafeChanges()
    {
        if (qEnvironmentVariable("DHC_PRIVILEGED_TESTS") != u"1") QSKIP("Opt-in privileged Windows fixture");
        try {
            Fixture f;
            const auto initial = snapshot(f.path("kernel-wfp"));
            for (const auto state : {ServiceState::Idle, ServiceState::Active, ServiceState::Unknown}) {
                f.service = state;
                QVERIFY_EXCEPTION_THROWN(f.manager.apply(settings(), true), std::runtime_error);
                QVERIFY(!QFileInfo::exists(f.state));
            }
            f.service = ServiceState::Stopped;
            f.capability = false;
            QVERIFY_EXCEPTION_THROWN(f.manager.apply(settings(), true), std::runtime_error);
            f.capability = true;
            QLockFile lock(QDir(f.state).filePath("configuration.lock"));
            QVERIFY(lock.tryLock());
            QVERIFY_EXCEPTION_THROWN(f.manager.apply(settings(), true), std::runtime_error);
            lock.unlock();
            QCOMPARE(snapshot(f.path("kernel-wfp")).bytes, initial.bytes);
            f.checkpoint = [&](const QString &plugin) {
                if (plugin == u"kernel-wfp") write(f.path(plugin), "foreign");
            };
            QVERIFY_EXCEPTION_THROWN(f.manager.apply(settings(), true), std::runtime_error);
            QCOMPARE(read(f.path("kernel-wfp")), QByteArray("foreign"));
            QCOMPARE(read(f.path("kernel-wintun")), wintun);
        } catch (const std::exception &error) { QFAIL(error.what()); }
    }

    void validatesAllFilesBeforeWriting()
    {
        if (qEnvironmentVariable("DHC_PRIVILEGED_TESTS") != u"1") QSKIP("Opt-in privileged Windows fixture");
        try {
            Fixture f;
            const auto first = snapshot(f.path("kernel-wfp"));
            write(f.path("kernel-wintun"), "kernel-wintun {\n    load = yes\n    load = no\n}\n");
            const auto second = snapshot(f.path("kernel-wintun"));
            bool reachedWrite = false;
            f.checkpoint = [&](const QString &) { reachedWrite = true; };

            QVERIFY_EXCEPTION_THROWN(f.manager.plan(settings()), std::runtime_error);
            QVERIFY_EXCEPTION_THROWN(f.manager.apply(settings(), true), std::runtime_error);
            QVERIFY(!reachedWrite);
            QCOMPARE(snapshot(f.path("kernel-wfp")).bytes, first.bytes);
            QCOMPARE(snapshot(f.path("kernel-wintun")).bytes, second.bytes);
            QVERIFY(QDir(f.state).entryList(QDir::Dirs | QDir::NoDotAndDotDot).isEmpty());
        } catch (const std::exception &error) { QFAIL(error.what()); }
    }

    void leavesBackupOnIncompleteWrite()
    {
        if (qEnvironmentVariable("DHC_PRIVILEGED_TESTS") != u"1") QSKIP("Opt-in privileged Windows fixture");
        try {
            Fixture f;
            const auto before = snapshot(f.path("kernel-wintun"));
            // A read handle excludes another writer on the second file,
            // while allowing the planning and verification reads.
            const auto name = QDir::toNativeSeparators(f.path("kernel-wintun")).toStdWString();
            const auto locked = CreateFileW(name.c_str(), GENERIC_READ, FILE_SHARE_READ,
                nullptr, OPEN_EXISTING, 0, nullptr);
            QVERIFY(locked != INVALID_HANDLE_VALUE);
            const auto close = qScopeGuard([&] { CloseHandle(locked); });
            QString error;
            try { f.manager.apply(settings(), true); }
            catch (const std::exception &failure) { error = QString::fromUtf8(failure.what()); }
            QVERIFY(error.contains("Changes may be incomplete"));
            QVERIFY(error.contains("kernel-wintun"));
            const QDir backups(f.state);
            const auto dirs = backups.entryList(QDir::Dirs | QDir::NoDotAndDotDot);
            QCOMPARE(dirs.size(), 1);
            const QDir backup(backups.filePath(dirs.first()));
            QVERIFY(error.contains(backup.path()));
            QCOMPARE(read(backup.filePath("kernel-wfp.conf")), wfp);
            QCOMPARE(read(backup.filePath("kernel-wintun.conf")), before.bytes);
            QCOMPARE(snapshot(f.path("kernel-wintun")).security, before.security);
            QCOMPARE(read(f.path("kernel-wfp")), QByteArray(wfp).replace("yes  #", "no  #"));
        } catch (const std::exception &error) { QFAIL(error.what()); }
    }
};

int main(int argc, char **argv)
{
    QCoreApplication app(argc, argv);
    if (qEnvironmentVariable("DHC_PRIVILEGED_TESTS") == u"1") {
        try { enableFixturePrivileges(); }
        catch (const std::exception &error) { qCritical("%s", error.what()); return 2; }
    }
    BackendTests test;
    return QTest::qExec(&test, argc, argv);
}

#include "backend-config-tests.moc"
