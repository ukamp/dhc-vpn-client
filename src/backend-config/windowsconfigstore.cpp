#define NOMINMAX
#include <windows.h>
#include <sddl.h>
#include <aclapi.h>
#include "windowsconfigstore.h"
#include "profiletemplates.h"
#include <QDir>
#include <QFileInfo>
#include <array>
#include <mutex>
#include <QScopeGuard>
#include <cstring>

namespace dhc::windows {
namespace {
using detail::require;
using Handle = std::unique_ptr<void, decltype(&CloseHandle)>;
using Local = std::unique_ptr<void, decltype(&LocalFree)>;

constexpr SECURITY_INFORMATION securityFlags = OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION |
    DACL_SECURITY_INFORMATION | SACL_SECURITY_INFORMATION | LABEL_SECURITY_INFORMATION |
    ATTRIBUTE_SECURITY_INFORMATION | SCOPE_SECURITY_INFORMATION;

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

QByteArray securityOf(HANDLE handle, SECURITY_INFORMATION flags = securityFlags)
{
    DWORD size = 0;
    GetKernelObjectSecurity(handle, flags, nullptr, 0, &size);
    check(size > 0, "Cannot size security descriptor");
    QByteArray result(size, Qt::Uninitialized);
    check(GetKernelObjectSecurity(handle, flags, result.data(), size, &size), "Cannot read security descriptor");
    result.resize(size);
    return result;
}

Snapshot readHandle(HANDLE handle)
{
    BY_HANDLE_FILE_INFORMATION info{};
    check(GetFileInformationByHandle(handle, &info), "Cannot identify configuration file");
    require(!(info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT |
             FILE_ATTRIBUTE_ENCRYPTED | FILE_ATTRIBUTE_COMPRESSED)) && info.nNumberOfLinks == 1 &&
            !info.nFileSizeHigh && info.nFileSizeLow <= 1024 * 1024,
            QStringLiteral("Unsupported file attributes or configuration size"));
    QByteArray bytes(info.nFileSizeLow, Qt::Uninitialized);
    DWORD count = 0;
    check(ReadFile(handle, bytes.data(), info.nFileSizeLow, &count, nullptr) && count == info.nFileSizeLow,
          "Cannot read configuration bytes");
    return {bytes, securityOf(handle), QStringLiteral("%1:%2:%3").arg(info.dwVolumeSerialNumber)
            .arg(info.nFileIndexHigh).arg(info.nFileIndexLow)};
}

}

namespace { std::recursive_mutex processPrivileges; }

struct SecurityPrivileges::State {
    std::lock_guard<std::recursive_mutex> lock{processPrivileges};
    Handle token{nullptr, CloseHandle};
    std::array<TOKEN_PRIVILEGES, 2> previous{};
    size_t adjusted = 0;
    ~State() {
        while (adjusted)
            AdjustTokenPrivileges(token.get(), FALSE, &previous[--adjusted], 0, nullptr, nullptr);
    }
};

SecurityPrivileges::SecurityPrivileges() : state_(std::make_unique<State>())
{
    HANDLE token = nullptr;
    check(OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &token),
          "Cannot access process token");
    state_->token.reset(token);
    for (const auto *name : {L"SeRestorePrivilege", L"SeSecurityPrivilege"}) {
        TOKEN_PRIVILEGES desired{};
        desired.PrivilegeCount = 1;
        check(LookupPrivilegeValueW(nullptr, name, &desired.Privileges[0].Luid), "Cannot identify privilege");
        desired.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
        DWORD size = 0;
        SetLastError(ERROR_SUCCESS);
        const BOOL ok = AdjustTokenPrivileges(token, FALSE, &desired, sizeof(TOKEN_PRIVILEGES),
                                              &state_->previous[state_->adjusted], &size);
        const DWORD error = GetLastError();
        check(ok && error == ERROR_SUCCESS, "Required privilege unavailable", error);
        ++state_->adjusted;
    }
}
SecurityPrivileges::~SecurityPrivileges() = default;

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
    const auto sd = securityOf(directory.get(), OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION);
    auto *descriptor = const_cast<char *>(sd.constData());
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

Snapshot snapshot(const QString &path)
{
    validatePath(path);
    const auto full = QDir::toNativeSeparators(path);
    WIN32_FIND_STREAM_DATA stream{};
    const auto streams = FindFirstStreamW(native(full), FindStreamInfoStandard, &stream, 0);
    check(streams != INVALID_HANDLE_VALUE, "Cannot enumerate configuration streams");
    const bool single = QString::fromWCharArray(stream.cStreamName) == u"::$DATA" &&
        !FindNextStreamW(streams, &stream) && GetLastError() == ERROR_HANDLE_EOF;
    FindClose(streams);
    require(single, QStringLiteral("Configuration has unsupported alternate data streams"));
    const auto handle = openFile(path, GENERIC_READ | ACCESS_SYSTEM_SECURITY,
                                FILE_SHARE_READ | FILE_SHARE_DELETE, OPEN_EXISTING);
    return readHandle(handle.get());
}

Snapshot stage(const QString &path, const QByteArray &bytes, const QByteArray &security)
{
    validatePath(path);
    auto *descriptor = const_cast<char *>(security.constData());
    check(IsValidSecurityDescriptor(descriptor), "Invalid archived security descriptor");
    SECURITY_ATTRIBUTES attributes{sizeof(attributes), descriptor, FALSE};
    bool created = false;
    const auto cleanup = qScopeGuard([&] {
        if (created) {
            const auto full = QDir::toNativeSeparators(path);
            DeleteFileW(native(full));
        }
    });
    {
        const auto handle = openFile(path, GENERIC_WRITE,
                                    0, CREATE_NEW, &attributes);
        created = true;
        DWORD written = 0;
        check(WriteFile(handle.get(), bytes.constData(), DWORD(bytes.size()), &written, nullptr) &&
              written == DWORD(bytes.size()) && FlushFileBuffers(handle.get()), "Cannot stage configuration");

    }
    const auto result = snapshot(path);
    require(result.bytes == bytes && result.security == security, QStringLiteral("Staged security or byte verification failed"));
    created = false;
    return result;
}

void moveWithoutReplacement(const QString &from, const QString &to, const Snapshot &expected)
{
    validatePath(from);
    validatePath(to);
    const auto file = openFile(from, GENERIC_READ | ACCESS_SYSTEM_SECURITY | DELETE, FILE_SHARE_READ | FILE_SHARE_DELETE, OPEN_EXISTING);
    const auto actual = readHandle(file.get());
    require(actual.bytes == expected.bytes && actual.security == expected.security &&
            actual.identity == expected.identity, QStringLiteral("Source changed before rename"));
    const auto destination = QDir::toNativeSeparators(to);
    const auto bytes = destination.size() * sizeof(wchar_t);
    QByteArray buffer(offsetof(FILE_RENAME_INFO, FileName) + bytes + sizeof(wchar_t), 0);
    auto *rename = reinterpret_cast<FILE_RENAME_INFO *>(buffer.data());
    rename->FileNameLength = DWORD(bytes);
    std::memcpy(rename->FileName, native(destination), bytes);
    check(SetFileInformationByHandle(file.get(), FileRenameInfo, rename, DWORD(buffer.size())),
          QStringLiteral("Cannot rename without replacing %1").arg(to));
}

}
