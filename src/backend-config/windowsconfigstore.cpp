#define NOMINMAX
#include <windows.h>
#include <sddl.h>
#include <aclapi.h>
#include "windowsconfigstore.h"
#include "backendconfigdetail.h"
#include <QDir>
#include <QFileInfo>
#include <io.h>
#include <mutex>
#include <QScopeGuard>


namespace dhc::windows {
namespace {
using detail::require;
using Handle = std::unique_ptr<void, decltype(&CloseHandle)>;
using Local = std::unique_ptr<void, decltype(&LocalFree)>;

const wchar_t *native(const QString &path) { return reinterpret_cast<const wchar_t *>(path.utf16()); }

void check(bool success, const QString &operation, DWORD error)
{
    require(success, QStringLiteral("%1 (Windows error %2)").arg(operation).arg(error));
}

void check(bool success, const QString &operation)
{
    const DWORD error = GetLastError();
    check(success, operation, error);
}

Handle openFile(const QString &path, DWORD access, DWORD share, DWORD mode,
                SECURITY_ATTRIBUTES *security = nullptr, DWORD flags = FILE_FLAG_OPEN_REPARSE_POINT)
{
    const auto full = QDir::toNativeSeparators(path);
    auto handle = CreateFileW(native(full), access, share, security, mode, flags, nullptr);
    check(handle != INVALID_HANDLE_VALUE, QStringLiteral("Cannot open %1").arg(path));
    return Handle(handle, CloseHandle);
}

Local descriptorFromString(const wchar_t *sddl)
{
    PSECURITY_DESCRIPTOR result = nullptr;
    check(ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, SDDL_REVISION_1,
                                                               &result, nullptr), "Invalid security descriptor");
    return Local(result, LocalFree);
}

}

void validatePath(const QString &path)
{
    require(QDir::isAbsolutePath(path) && !path.startsWith("//") && !path.startsWith("\\\\"),
            QStringLiteral("Only absolute local paths are supported"));
    const auto full = QDir::toNativeSeparators(QDir::cleanPath(path));
    require(full.size() >= 3 && full.at(1) == u':' && full.mid(2).indexOf(u':') < 0,
            QStringLiteral("Unsupported Windows path"));
    QString current = full;
    while (!current.isEmpty()) {
        const auto attributes = GetFileAttributesW(native(current));
        if (attributes == INVALID_FILE_ATTRIBUTES) {
            const auto code = GetLastError();
            check(code == ERROR_FILE_NOT_FOUND || code == ERROR_PATH_NOT_FOUND,
                  "Cannot check configuration path", code);
        } else {
            require(!(attributes & FILE_ATTRIBUTE_REPARSE_POINT), QStringLiteral("Reparse point rejected"));
        }
        const auto index = current.lastIndexOf(u'\\');
        if (index <= 2) break;
        current = current.left(index);
    }
    const auto drive = full.left(3);
    wchar_t fileSystem[16]{};
    check(GetDriveTypeW(native(drive)) == DRIVE_FIXED &&
          GetVolumeInformationW(native(drive), nullptr, 0, nullptr, nullptr, nullptr, fileSystem, 16),
          "Cannot verify local volume");
    require(QString::fromWCharArray(fileSystem) == u"NTFS", QStringLiteral("Local NTFS is required"));
}

void verifyPrivateDirectory(const QString &path)
{
    validatePath(path);
    const auto directory = openFile(path, READ_CONTROL, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                    OPEN_EXISTING, nullptr, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT);
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    const auto result = GetSecurityInfo(directory.get(), SE_FILE_OBJECT,
        OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION, nullptr, nullptr, nullptr, nullptr, &descriptor);
    Local security(descriptor, LocalFree);
    check(result == ERROR_SUCCESS, "Cannot read state directory security", result);
    PSID owner = nullptr;
    PACL dacl = nullptr;
    BOOL present = FALSE, defaulted = FALSE;
    SECURITY_DESCRIPTOR_CONTROL control{};
    DWORD revision = 0;
    check(GetSecurityDescriptorOwner(descriptor, &owner, &defaulted) &&
          GetSecurityDescriptorDacl(descriptor, &present, &dacl, &defaulted) &&
          GetSecurityDescriptorControl(descriptor, &control, &revision), "Cannot inspect state directory ACL");
    require(owner && (IsWellKnownSid(owner, WinBuiltinAdministratorsSid) || IsWellKnownSid(owner, WinLocalSystemSid)) &&
            present && dacl && (control & SE_DACL_PROTECTED), QStringLiteral("Unsafe state directory ACL"));
    for (DWORD i = 0; i < dacl->AceCount; ++i) {
        void *ace = nullptr;
        check(GetAce(dacl, i, &ace), "Invalid state directory ACE");
        require(static_cast<ACE_HEADER *>(ace)->AceType == ACCESS_ALLOWED_ACE_TYPE,
                QStringLiteral("Unexpected state directory ACE"));
        const auto sid = &static_cast<ACCESS_ALLOWED_ACE *>(ace)->SidStart;
        require(IsWellKnownSid(sid, WinBuiltinAdministratorsSid) || IsWellKnownSid(sid, WinLocalSystemSid),
                QStringLiteral("Unexpected access to state directory"));
    }
}

void ensurePrivateDirectory(const QString &path)
{
    validatePath(path);
    if (!QFileInfo::exists(path)) {
        const auto sd = descriptorFromString(L"O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)");
        SECURITY_ATTRIBUTES security{sizeof(security), sd.get(), FALSE};
        const auto full = QDir::toNativeSeparators(path);
        if (!CreateDirectoryW(native(full), &security))
            check(GetLastError() == ERROR_ALREADY_EXISTS, "Cannot create protected state directory");
    }
    verifyPrivateDirectory(path);
}

QString fileIdentity(QFile &file)
{
    const auto handle = reinterpret_cast<HANDLE>(_get_osfhandle(file.handle()));
    BY_HANDLE_FILE_INFORMATION info{};
    check(handle != INVALID_HANDLE_VALUE && GetFileInformationByHandle(handle, &info),
          "Cannot identify configuration file");
    require(!(info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) &&
            info.nNumberOfLinks == 1, QStringLiteral("Unsupported file attributes or hard links"));
    return QStringLiteral("%1:%2:%3").arg(info.dwVolumeSerialNumber)
        .arg(info.nFileIndexHigh).arg(info.nFileIndexLow);
}

void flushFile(QFile &file)
{
    require(file.flush(), QStringLiteral("Cannot flush Qt file buffers"));
    const auto handle = reinterpret_cast<HANDLE>(_get_osfhandle(file.handle()));
    check(handle != INVALID_HANDLE_VALUE && FlushFileBuffers(handle), "Cannot flush Windows file buffers");
}

}
