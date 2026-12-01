#define NOMINMAX
#include <windows.h>
#include <sddl.h>
#include <aclapi.h>
#include "backendconfigurationmanager.h"
#include "windowsconfigstore.h"
#include <QCoreApplication>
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

void createSystemFile(const QString &path, const QByteArray &bytes, bool inherited)
{
    PSECURITY_DESCRIPTOR sd = nullptr;
    require(ConvertStringSecurityDescriptorToSecurityDescriptorW(
                inherited ? L"O:SYG:SYS:P(AU;SA;FW;;;WD)(ML;;NW;;;ME)" :
                            L"O:SYG:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)S:P(AU;SA;FW;;;WD)(ML;;NW;;;ME)",
                SDDL_REVISION_1, &sd, nullptr), "Cannot construct MSI-like test descriptor");
    const auto release = qScopeGuard([&] { LocalFree(sd); });
    SECURITY_ATTRIBUTES security{sizeof(security), sd, FALSE};
    const auto name = QDir::toNativeSeparators(path).toStdWString();
    const auto handle = CreateFileW(name.c_str(), GENERIC_WRITE | WRITE_OWNER | ACCESS_SYSTEM_SECURITY,
                                    0, &security, CREATE_NEW, 0, nullptr);
    require(handle != INVALID_HANDLE_VALUE, "Cannot create SYSTEM-owned test file");
    const auto close = qScopeGuard([&] { CloseHandle(handle); });
    DWORD count = 0;
    require(WriteFile(handle, bytes.constData(), DWORD(bytes.size()), &count, nullptr) &&
            count == DWORD(bytes.size()), "Cannot create test config bytes");
    PACL sacl = nullptr;
    BOOL present = FALSE, defaulted = FALSE;
    require(GetSecurityDescriptorSacl(sd, &present, &sacl, &defaulted), "Missing fixture SACL");
    const auto rc = SetSecurityInfo(handle, SE_FILE_OBJECT,
        SACL_SECURITY_INFORMATION | LABEL_SECURITY_INFORMATION | PROTECTED_SACL_SECURITY_INFORMATION,
        nullptr, nullptr, nullptr, sacl);
    require(rc == ERROR_SUCCESS, QStringLiteral("Cannot set fixture auditing and label: %1").arg(rc));
}

struct Fixture {
    QTemporaryDir scratch{QDir::temp().filePath("dhc-qt-test-XXXXXX")};
    QString plugins = scratch.filePath("plugins");
    QString state = scratch.filePath("state");
    QString identity = "msi-a";
    ServiceState service = ServiceState::Stopped;
    bool capability = true;
    std::function<void(const QString &)> checkpoint;
    dhc::BackendConfigurationManager manager{{
        plugins, state, [&] { return identity; }, [&] { return service; },
        [&](const QString &) { return capability; },
        [&](const QString &step) { if (checkpoint) checkpoint(step); }}};
    explicit Fixture(bool inherited = false) {
        require(scratch.isValid(), "Cannot create isolated temporary directory");
        dhc::windows::ensurePrivateDirectory(plugins);
        createSystemFile(path("kernel-wfp"), wfp, inherited);
        createSystemFile(path("kernel-wintun"), wintun, inherited);
    }
    QString path(const QString &plugin) const { return QDir(plugins).filePath(plugin + ".conf"); }
};

dhc::BackendSettings settings()
{
    return dhc::BackendSettings::fromFile(QDir(source).filePath("fritzbox-6490/backend/settings.json"));
}
}

class BackendTests : public QObject {
    Q_OBJECT
private slots:
    void unelevatedPrivilegeCheck()
    {
        HANDLE token = nullptr;
        QVERIFY(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token));
        const auto close = qScopeGuard([&] { CloseHandle(token); });
        TOKEN_ELEVATION elevation{};
        DWORD bytes = 0;
        QVERIFY(GetTokenInformation(token, TokenElevation, &elevation, sizeof(elevation), &bytes));
        if (elevation.TokenIsElevated) QSKIP("Run this token check without elevation");
        QVERIFY_EXCEPTION_THROWN(dhc::windows::SecurityPrivileges(), std::runtime_error);
    }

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

    void realExchangeAndRestore_data()
    {
        QTest::addColumn<bool>("inherited");
        QTest::newRow("protected-dacl") << false;
        QTest::newRow("inherited-dacl") << true;
    }

    void realExchangeAndRestore()
    {
        try {
            if (qEnvironmentVariable("DHC_PRIVILEGED_TESTS") != u"1") QSKIP("Opt-in privileged Windows fixture");
            dhc::windows::SecurityPrivileges privileges;
            QFETCH(bool, inherited);
            Fixture f(inherited);
            const auto a = dhc::windows::snapshot(f.path("kernel-wfp"));
            const auto b = dhc::windows::snapshot(f.path("kernel-wintun"));
            auto *sd = const_cast<char *>(a.security.constData());
            PSID owner = nullptr, group = nullptr;
            BOOL defaulted = FALSE, present = FALSE;
            PACL sacl = nullptr;
            QVERIFY(GetSecurityDescriptorOwner(sd, &owner, &defaulted));
            QVERIFY(GetSecurityDescriptorGroup(sd, &group, &defaulted));
            QVERIFY(IsWellKnownSid(owner, WinLocalSystemSid));
            QVERIFY(IsWellKnownSid(group, WinLocalSystemSid));
            QVERIFY(GetSecurityDescriptorSacl(sd, &present, &sacl, &defaulted));
            QVERIFY(present && sacl && sacl->AceCount >= 2);
            bool audit = false, label = false;
            for (DWORD i = 0; i < sacl->AceCount; ++i) {
                void *entry = nullptr;
                QVERIFY(GetAce(sacl, i, &entry));
                const auto type = static_cast<ACE_HEADER *>(entry)->AceType;
                audit = audit || type == SYSTEM_AUDIT_ACE_TYPE;
                label = label || type == SYSTEM_MANDATORY_LABEL_ACE_TYPE;
            }
            QVERIFY(audit && label);
            QCOMPARE(f.manager.plan(settings())["changes"].toArray().size(), 2);
            QVERIFY(!QFileInfo::exists(f.state));
            QVERIFY_EXCEPTION_THROWN(f.manager.activate(settings(), false), std::runtime_error);
            f.manager.activate(settings(), true);
            const auto applied = dhc::windows::snapshot(f.path("kernel-wfp"));
            QCOMPARE(applied.bytes, QByteArray(wfp).replace("yes  #", "no  #"));
            QCOMPARE(applied.security, a.security);
            const auto appliedWintun = dhc::windows::snapshot(f.path("kernel-wintun"));
            QVERIFY(appliedWintun.bytes.contains("        native_esp = no\n    }\n    native_esp = yes"));
            QCOMPARE(appliedWintun.security, b.security);
            f.manager.activate(settings(), true);
            QCOMPARE(dhc::windows::snapshot(f.path("kernel-wfp")).identity, applied.identity);
            f.manager.restore(true);
            QCOMPARE(dhc::windows::snapshot(f.path("kernel-wfp")).bytes, a.bytes);
            QCOMPARE(dhc::windows::snapshot(f.path("kernel-wfp")).security, a.security);
            QCOMPARE(dhc::windows::snapshot(f.path("kernel-wintun")).security, b.security);
            QCOMPARE(f.manager.status()["disk"].toString(), QStringLiteral("Restored"));
        } catch (const std::exception &error) { QFAIL(error.what()); }
    }

    void rejectsDriftAndActiveService()
    {
        try {
            if (qEnvironmentVariable("DHC_PRIVILEGED_TESTS") != u"1") QSKIP("Opt-in privileged Windows fixture");
            dhc::windows::SecurityPrivileges privileges;
            Fixture f;
            f.service = ServiceState::Active;
            QVERIFY_EXCEPTION_THROWN(f.manager.activate(settings(), true), std::runtime_error);
            QVERIFY(!QFileInfo::exists(f.state));
            f.service = ServiceState::Stopped;
            f.capability = false;
            QVERIFY_EXCEPTION_THROWN(f.manager.activate(settings(), true), std::runtime_error);
            f.capability = true;
            f.manager.activate(settings(), true);
            f.identity = "msi-b";
            QVERIFY(f.manager.status()["installationChanged"].toBool());
            QVERIFY_EXCEPTION_THROWN(f.manager.restore(true), std::runtime_error);
            f.identity = "msi-a";
            write(f.path("kernel-wfp"), "foreign");
            QVERIFY(f.manager.status()["drift"].toBool());
            QVERIFY_EXCEPTION_THROWN(f.manager.restore(true), std::runtime_error);
            QCOMPARE(dhc::windows::snapshot(f.path("kernel-wfp")).bytes, QByteArray("foreign"));
        } catch (const std::exception &error) { QFAIL(error.what()); }
    }

    void lockAndPrivilegeFailures()
    {
        if (qEnvironmentVariable("DHC_PRIVILEGED_TESTS") != u"1") QSKIP("Opt-in privileged Windows fixture");
        try {
            dhc::windows::SecurityPrivileges privileges;
            Fixture f;
            const auto before = dhc::windows::snapshot(f.path("kernel-wfp"));
            dhc::windows::ensurePrivateDirectory(f.state);
            QLockFile lock(QDir(f.state).filePath("transaction.lock"));
            QVERIFY(lock.tryLock());
            for (const auto *mode : {"locked", "without-privilege"}) {
                QProcess child;
                child.start(QCoreApplication::applicationFilePath(), {"--crash", f.scratch.path(), mode});
                QVERIFY(child.waitForStarted(5000));
                QVERIFY(child.waitForFinished(15000));
                const auto message = child.readAllStandardError();
                QVERIFY2(child.exitCode() == 2, message.constData());
                QVERIFY2(message.contains(mode == QByteArray("locked") ? "lock is unavailable" :
                                          "Required privilege unavailable"), message.constData());
                lock.unlock();
            }
            const auto after = dhc::windows::snapshot(f.path("kernel-wfp"));
            QCOMPARE(after.identity, before.identity);
            QCOMPARE(after.bytes, before.bytes);
            QCOMPARE(after.security, before.security);
            QVERIFY(!QFileInfo::exists(QDir(f.state).filePath("journal.json")));
        } catch (const std::exception &error) { QFAIL(error.what()); }
    }

    void lockedTargetDoesNotChangeFiles()
    {
        if (qEnvironmentVariable("DHC_PRIVILEGED_TESTS") != u"1") QSKIP("Opt-in privileged Windows fixture");
        try {
            dhc::windows::SecurityPrivileges privileges;
            Fixture f;
            const auto before = dhc::windows::snapshot(f.path("kernel-wfp"));
            const auto filename = f.path("kernel-wintun").toStdWString();
            const auto handle = CreateFileW(filename.c_str(), GENERIC_READ, FILE_SHARE_READ,
                                            nullptr, OPEN_EXISTING, 0, nullptr);
            QVERIFY(handle != INVALID_HANDLE_VALUE);
            const auto release = qScopeGuard([&] { CloseHandle(handle); });
            QVERIFY_EXCEPTION_THROWN(f.manager.activate(settings(), true), std::runtime_error);
            const auto after = dhc::windows::snapshot(f.path("kernel-wfp"));
            QCOMPARE(after.identity, before.identity);
            QCOMPARE(after.security, before.security);
            QCOMPARE(after.bytes, before.bytes);
            QVERIFY(!f.manager.status()["drift"].toBool());
        } catch (const std::exception &error) { QFAIL(error.what()); }
    }

    void rejectsMalformedPlugin()
    {
        if (qEnvironmentVariable("DHC_PRIVILEGED_TESTS") != u"1") QSKIP("Opt-in privileged Windows fixture");
        try {
            dhc::windows::SecurityPrivileges privileges;
            Fixture f;
            for (const auto *bad : {
                 "kernel-wfp {\nload = yes\nload = no\n}\n",
                 "kernel-wfp {\nload = maybe\n}\n",
                 "kernel-wfp {\ninclude other.conf\nload = yes\n}\n"}) {
                write(f.path("kernel-wfp"), bad);
                QVERIFY_EXCEPTION_THROWN(f.manager.activate(settings(), true), std::runtime_error);
                QCOMPARE(dhc::windows::snapshot(f.path("kernel-wfp")).bytes, QByteArray(bad));
            }
            QVERIFY(QFile::remove(f.path("kernel-wfp")));
            QVERIFY_EXCEPTION_THROWN(f.manager.activate(settings(), true), std::runtime_error);
        } catch (const std::exception &error) { QFAIL(error.what()); }
    }

    void rollbackAndRecovery_data()
    {
        QTest::addColumn<QString>("mode");
        QTest::newRow("ordinary-failure") << QStringLiteral("failure");
        QTest::newRow("exit-after-displacement") << QStringLiteral("displaced");
        QTest::newRow("exit-after-publication") << QStringLiteral("published");
        QTest::newRow("foreign-file-after-exit") << QStringLiteral("foreign");
    }

    void rollbackAndRecovery()
    {
        try {
            if (qEnvironmentVariable("DHC_PRIVILEGED_TESTS") != u"1") QSKIP("Opt-in privileged Windows fixture");
            QFETCH(QString, mode);
            dhc::windows::SecurityPrivileges privileges;
            Fixture f;
            const auto original = dhc::windows::snapshot(f.path("kernel-wfp"));
            if (mode == u"failure") {
                f.checkpoint = [](const QString &step) { if (step == u"published") throw std::runtime_error("Injected stop"); };
                QVERIFY_EXCEPTION_THROWN(f.manager.activate(settings(), true), std::runtime_error);
            } else {
                QProcess child;
                child.start(QCoreApplication::applicationFilePath(),
                            {"--crash", f.scratch.path(), mode == u"foreign" ? QStringLiteral("displaced") : mode});
                QVERIFY(child.waitForStarted(5000));
                QVERIFY(child.waitForFinished(15000));
                QVERIFY2(child.exitCode() == 75, child.readAllStandardError().constData());
                QCOMPARE(f.manager.status()["disk"].toString(), QStringLiteral("RecoveryRequired"));
                if (mode == u"foreign") {
                    write(f.path("kernel-wfp"), "foreign");
                    QVERIFY_EXCEPTION_THROWN(f.manager.restore(true), std::runtime_error);
                    QCOMPARE(dhc::windows::snapshot(f.path("kernel-wfp")).bytes, QByteArray("foreign"));
                    return;
                }
                f.manager.restore(true);
            }
            const auto restored = dhc::windows::snapshot(f.path("kernel-wfp"));
            QCOMPARE(restored.bytes, original.bytes);
            QCOMPARE(restored.security, original.security);
            QCOMPARE(restored.identity, original.identity);
        } catch (const std::exception &error) { QFAIL(error.what()); }
    }
};

int main(int argc, char **argv)
{
    QCoreApplication app(argc, argv);
    const auto args = app.arguments();
    if (args.size() == 4 && args[1] == u"--crash" && qEnvironmentVariable("DHC_PRIVILEGED_TESTS") == u"1") {
        try {
            const QDir root(args[2]);
            require(root.dirName().startsWith("dhc-qt-test-") &&
                    QFileInfo(root.path()).absolutePath().compare(QDir::tempPath(), Qt::CaseInsensitive) == 0,
                    "Unexpected fixture root");
            dhc::windows::verifyPrivateDirectory(root.filePath("plugins"));
            if (args[3] == u"without-privilege") {
                HANDLE token = nullptr;
                require(OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES, &token),
                        "Cannot open child test token");
                const auto close = qScopeGuard([&] { CloseHandle(token); });
                TOKEN_PRIVILEGES change{};
                change.PrivilegeCount = 1;
                require(LookupPrivilegeValueW(nullptr, L"SeRestorePrivilege", &change.Privileges[0].Luid),
                        "Cannot locate test privilege");
                change.Privileges[0].Attributes = SE_PRIVILEGE_REMOVED;
                require(AdjustTokenPrivileges(token, FALSE, &change, 0, nullptr, nullptr) &&
                        GetLastError() == ERROR_SUCCESS, "Cannot remove test privilege");
            }
            dhc::BackendConfigurationManager manager({root.filePath("plugins"), root.filePath("state"),
                [] { return QStringLiteral("msi-a"); }, [] { return ServiceState::Stopped; },
                [](const QString &) { return true; },
                [&](const QString &step) { if (step == args[3]) ExitProcess(75); }});
            manager.activate(settings(), true);
        } catch (const std::exception &error) {
            qCritical("%s", error.what());
        }
        return 2;
    }
    BackendTests test;
    return QTest::qExec(&test, argc, argv);
}

#include "backend-config-tests.moc"
