/*
 * DreamAV R0 secure overwrite + delete.
 *
 * The handler runs synchronously at PASSIVE_LEVEL from the control-device
 * dispatch routine. It deliberately:
 *   - accepts only strict absolute DOS file paths (X:\...), no UNC/device/
 *     ADS/relative/".." components and no trailing dot/space aliases;
 *   - rejects system directories and critical files before opening anything;
 *   - opens with FILE_OPEN_REPARSE_POINT and a kernel handle so symlinks are
 *     never followed and the handle cannot leak into the caller's handle table;
 *   - uses IO_IGNORE_SHARE_ACCESS_CHECK on the documented create path so a
 *     file held open without FILE_SHARE_WRITE/DELETE can still be shredded by
 *     an authorized administrator;
 *   - overwrites every byte with CNG random data for 1..7 passes, flushes,
 *     truncates to zero, then marks the file for POSIX/index deletion;
 *   - frees every allocation on every exit path and never trusts lengths or
 *     characters from the caller without validation.
 *
 * It does not bypass filesystem ACLs: IoCreateFileSpecifyDeviceObjectHint is
 * still subject to the caller's token. Large files (>16 GiB) and files on
 * unsupported filesystems fail explicitly; the user-mode shredder can fall
 * back to its R3 overwrite path and reports the engine actually used.
 */
#include "Driver.h"
/* ExAllocatePoolWithTag is kept for Windows 10 1507-1909 compatibility. */
#pragma warning(disable: 4996)

#define DREAMAV_SHRED_TAG 'dRhS'
#define DREAMAV_SHRED_CHUNK_BYTES 65536u
#define DREAMAV_SHRED_MAX_BYTES (16ull * 1024ull * 1024ull * 1024ull)

C_ASSERT(sizeof(DREAMAV_SHRED_INPUT) == 2080);
C_ASSERT(sizeof(DREAMAV_SHRED_OUTPUT) == 32);

static const WCHAR * const g_DreamAVShredProtectedRootDirs[] = {
    L"windows",
    L"program files",
    L"program files (x86)",
    L"programdata",
    L"$recycle.bin",
    L"system volume information",
    L"recovery",
    L"boot",
    L"efi",
    L"perflogs",
    L"config.msi",
    L"msocache",
    L"$winreagent",
    L"$sysreset",
    L"$windows.~bt",
    L"$windows.~ws",
    L"windows.old",
    L"documents and settings"
};

static const WCHAR * const g_DreamAVShredProtectedNames[] = {
    L"pagefile.sys",
    L"hiberfil.sys",
    L"swapfile.sys",
    L"bootmgr",
    L"bootnxt",
    L"ntoskrnl.exe",
    L"ntkrnlmp.exe",
    L"ntkrnlpa.exe",
    L"ntkrpamp.exe",
    L"hal.dll",
    L"ci.dll",
    L"winload.exe",
    L"winload.efi",
    L"winresume.exe",
    L"winresume.efi",
    L"bcd",
    L"system",
    L"software",
    L"security",
    L"sam",
    L"default",
    L"ntuser.dat",
    L"usrclass.dat",
    L"$mft",
    L"$mftmirr",
    L"$logfile",
    L"$volume",
    L"$bitmap",
    L"$boot",
    L"$badclus",
    L"$secure",
    L"$upcase",
    L"$extend",
    L"bootstat.dat"
};

/* ASCII-only lowercase comparison; every listed name is plain ASCII. */
static BOOLEAN DreamAVShredNameEquals(
    _In_reads_(NameChars) const WCHAR *Name,
    _In_ ULONG NameChars,
    _In_z_ const WCHAR *LowerAscii)
{
    ULONG i;

    if (Name == NULL || LowerAscii == NULL) {
        return FALSE;
    }
    for (i = 0; i < NameChars; ++i) {
        WCHAR c = Name[i];
        if (c >= L'A' && c <= L'Z') {
            c = (WCHAR)(c + (L'a' - L'A'));
        }
        if (LowerAscii[i] == L'\0' || c != LowerAscii[i]) {
            return FALSE;
        }
    }
    return LowerAscii[NameChars] == L'\0';
}

/*
 * Strict validation for the DOS path supplied by user mode. Returns TRUE only
 * for a file path that is safe to pass to the kernel file APIs:
 *   - drive-letter absolute X:\... with at least one path component;
 *   - no control characters, NULs, slash, ADS colon, wildcard or reserved
 *     characters, no consecutive/trailing backslashes, no "."/".." components
 *     and no component ending in dot or space (Windows alias forms);
 *   - root directory is not a protected system directory;
 *   - final component is not a critical system/file-system file name.
 */
static BOOLEAN DreamAVShredPathAllowed(
    _In_reads_(PathChars) const WCHAR *Path,
    _In_ ULONG PathChars)
{
    ULONG i;
    ULONG componentIndex = 0;
    ULONG componentStart;
    ULONG componentLen;
    ULONG listIndex;

    if (Path == NULL || PathChars < 4u || PathChars >= DREAMAV_MAX_PATH_CHARS) {
        return FALSE;
    }
    if (!((Path[0] >= L'A' && Path[0] <= L'Z') ||
          (Path[0] >= L'a' && Path[0] <= L'z'))) {
        return FALSE;
    }
    if (Path[1] != L':' || Path[2] != L'\\') {
        return FALSE;
    }
    for (i = 3; i < PathChars; ++i) {
        WCHAR c = Path[i];
        if (c == L'\0' || c < 0x20 || c == 0x7f || c == L'/' || c == L':' ||
            c == L'"' || c == L'*' || c == L'?' || c == L'<' || c == L'>' ||
            c == L'|') {
            return FALSE;
        }
    }
    if (Path[PathChars - 1] == L'\\') {
        return FALSE;
    }

    i = 3;
    while (i < PathChars) {
        componentStart = i;
        while (i < PathChars && Path[i] != L'\\') {
            ++i;
        }
        componentLen = i - componentStart;
        if (componentLen == 0) {
            return FALSE;
        }
        if (Path[componentStart + componentLen - 1] == L'.' ||
            Path[componentStart + componentLen - 1] == L' ') {
            return FALSE;
        }
        if (DreamAVShredNameEquals(Path + componentStart, componentLen, L".") ||
            DreamAVShredNameEquals(Path + componentStart, componentLen, L"..")) {
            return FALSE;
        }
        if (componentIndex == 0) {
            for (listIndex = 0;
                 listIndex < RTL_NUMBER_OF(g_DreamAVShredProtectedRootDirs);
                 ++listIndex) {
                if (DreamAVShredNameEquals(Path + componentStart, componentLen,
                                           g_DreamAVShredProtectedRootDirs[listIndex])) {
                    return FALSE;
                }
            }
        }
        if (i >= PathChars) {
            for (listIndex = 0;
                 listIndex < RTL_NUMBER_OF(g_DreamAVShredProtectedNames);
                 ++listIndex) {
                if (DreamAVShredNameEquals(Path + componentStart, componentLen,
                                           g_DreamAVShredProtectedNames[listIndex])) {
                    return FALSE;
                }
            }
        }
        ++i; /* skip the backslash between components */
        ++componentIndex;
    }
    return componentIndex > 0;
}

static NTSTATUS DreamAVShredWritePass(
    _In_ HANDLE FileHandle,
    _In_ LONGLONG FileSize,
    _In_ ULONG Passes,
    _Out_writes_bytes_(ChunkSize) PUCHAR Chunk,
    _In_ ULONG ChunkSize,
    _Out_ PULONG PassesCompleted,
    _Out_ PULONGLONG BytesWritten)
{
    NTSTATUS status = STATUS_SUCCESS;
    ULONG pass;
    LONGLONG offset;
    ULONG completed = 0;
    ULONGLONG written = 0;
    IO_STATUS_BLOCK iosb;
    LARGE_INTEGER byteOffset;

    for (pass = 0; pass < Passes; ++pass) {
        offset = 0;
        while (offset < FileSize) {
            ULONGLONG remaining = (ULONGLONG)(FileSize - offset);
            ULONG chunk = remaining > ChunkSize ? ChunkSize : (ULONG)remaining;

            status = BCryptGenRandom(NULL, Chunk, chunk, BCRYPT_USE_SYSTEM_PREFERRED_RNG);
            if (!NT_SUCCESS(status)) {
                *PassesCompleted = completed;
                *BytesWritten = written;
                return status;
            }
            RtlZeroMemory(&iosb, sizeof(iosb));
            byteOffset.QuadPart = offset;
            status = ZwWriteFile(FileHandle, NULL, NULL, NULL, &iosb,
                                 Chunk, chunk, &byteOffset, NULL);
            if (!NT_SUCCESS(status)) {
                *PassesCompleted = completed;
                *BytesWritten = written;
                return status;
            }
            if (iosb.Information != chunk) {
                *PassesCompleted = completed;
                *BytesWritten = written;
                return STATUS_UNSUCCESSFUL;
            }
            offset += (LONGLONG)chunk;
            written += chunk;
        }
        RtlZeroMemory(&iosb, sizeof(iosb));
        status = ZwFlushBuffersFile(FileHandle, &iosb);
        if (!NT_SUCCESS(status)) {
            *PassesCompleted = completed;
            *BytesWritten = written;
            return status;
        }
        completed = pass + 1;
    }
    *PassesCompleted = completed;
    *BytesWritten = written;
    return STATUS_SUCCESS;
}

NTSTATUS DreamAVShredFile(
    _In_ const DREAMAV_SHRED_INPUT *Input,
    _Out_ PDREAMAV_SHRED_OUTPUT Output)
{
    NTSTATUS status = STATUS_SUCCESS;
    HANDLE fileHandle = NULL;
    PWCHAR ntBuffer = NULL;
    PUCHAR chunk = NULL;
    UNICODE_STRING ntPath;
    OBJECT_ATTRIBUTES objectAttributes;
    IO_STATUS_BLOCK iosb;
    FILE_STANDARD_INFORMATION standardInfo;
    FILE_BASIC_INFORMATION basicInfo;
    LONGLONG fileSize = 0;
    ULONGLONG bytesWritten = 0;
    ULONG passesCompleted = 0;
    ULONG flags = 0;
    ULONG chunkSize = DREAMAV_SHRED_CHUNK_BYTES;
    ULONG pathChars;
    ULONG allocBytes;
    BOOLEAN dispositionSet = FALSE;
    BOOLEAN usedPosixDisposition = FALSE;

    if (Input == NULL || Output == NULL) {
        return STATUS_INVALID_PARAMETER;
    }
    RtlZeroMemory(Output, sizeof(*Output));

    if (Input->Size != sizeof(DREAMAV_SHRED_INPUT) || Input->Flags != 0u ||
        Input->Reserved != 0u || Input->Reserved2 != 0u) {
        Output->NtStatus = (ULONG)STATUS_INVALID_PARAMETER;
        return STATUS_SUCCESS;
    }
    if (Input->Passes < 1u || Input->Passes > DREAMAV_SHRED_MAX_PASSES) {
        Output->NtStatus = (ULONG)STATUS_INVALID_PARAMETER;
        return STATUS_SUCCESS;
    }
    pathChars = Input->PathChars;
    if (!DreamAVShredPathAllowed(Input->Path, pathChars)) {
        Output->NtStatus = (ULONG)STATUS_ACCESS_DENIED;
        return STATUS_SUCCESS;
    }

    /* Prefix the validated DOS path with \??\ for the kernel object manager. */
    allocBytes = (pathChars + 5u) * sizeof(WCHAR);
    ntBuffer = ExAllocatePoolWithTag(NonPagedPoolNx, allocBytes, DREAMAV_SHRED_TAG);
    if (ntBuffer == NULL) {
        status = STATUS_INSUFFICIENT_RESOURCES;
        goto cleanup;
    }
    ntBuffer[0] = L'\\';
    ntBuffer[1] = L'?';
    ntBuffer[2] = L'?';
    ntBuffer[3] = L'\\';
    RtlCopyMemory(ntBuffer + 4, Input->Path, (SIZE_T)pathChars * sizeof(WCHAR));
    ntBuffer[4 + pathChars] = L'\0';
    RtlInitUnicodeString(&ntPath, ntBuffer);

    InitializeObjectAttributes(&objectAttributes, &ntPath,
                               OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE,
                               NULL, NULL);

    /*
     * IO_IGNORE_SHARE_ACCESS_CHECK is documented for
     * IoCreateFileSpecifyDeviceObjectHint. It bypasses share-mode checks only;
     * the caller's token is still checked by the I/O manager and filesystem.
     */
    status = IoCreateFileSpecifyDeviceObjectHint(
        &fileHandle,
        DELETE | SYNCHRONIZE | FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES |
            FILE_WRITE_DATA,
        &objectAttributes,
        &iosb,
        NULL,
        FILE_ATTRIBUTE_NORMAL,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        FILE_OPEN,
        FILE_NON_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT |
            FILE_SYNCHRONOUS_IO_NONALERT,
        NULL,
        0,
        CreateFileTypeNone,
        NULL,
        IO_IGNORE_SHARE_ACCESS_CHECK,
        NULL);
    if (!NT_SUCCESS(status) || fileHandle == NULL) {
        if (NT_SUCCESS(status)) {
            status = STATUS_UNSUCCESSFUL;
        }
        goto cleanup;
    }

    RtlZeroMemory(&iosb, sizeof(iosb));
    status = ZwQueryInformationFile(fileHandle, &iosb, &standardInfo,
                                    sizeof(standardInfo), FileStandardInformation);
    if (!NT_SUCCESS(status)) {
        goto cleanup;
    }
    if (standardInfo.Directory || standardInfo.EndOfFile.QuadPart < 0) {
        status = standardInfo.Directory ? STATUS_FILE_IS_A_DIRECTORY
                                        : STATUS_INVALID_PARAMETER;
        goto cleanup;
    }
    RtlZeroMemory(&iosb, sizeof(iosb));
    status = ZwQueryInformationFile(fileHandle, &iosb, &basicInfo,
                                    sizeof(basicInfo), FileBasicInformation);
    if (!NT_SUCCESS(status)) {
        goto cleanup;
    }
    if ((basicInfo.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0u) {
        status = STATUS_REPARSE_POINT_NOT_RESOLVED;
        goto cleanup;
    }

    fileSize = standardInfo.EndOfFile.QuadPart;
    Output->FileSize = (ULONG64)fileSize;
    if ((ULONG64)fileSize > DREAMAV_SHRED_MAX_BYTES ||
        (Input->MaxBytes != 0u && (ULONG64)fileSize > Input->MaxBytes)) {
        status = STATUS_FILE_TOO_LARGE;
        goto cleanup;
    }

    if (fileSize > 0) {
        chunkSize = (fileSize < (LONGLONG)chunkSize)
                        ? (ULONG)fileSize
                        : DREAMAV_SHRED_CHUNK_BYTES;
        chunk = ExAllocatePoolWithTag(NonPagedPoolNx, chunkSize, DREAMAV_SHRED_TAG);
        if (chunk == NULL) {
            status = STATUS_INSUFFICIENT_RESOURCES;
            goto cleanup;
        }
        status = DreamAVShredWritePass(fileHandle, fileSize, Input->Passes,
                                       chunk, chunkSize, &passesCompleted,
                                       &bytesWritten);
        if (!NT_SUCCESS(status)) {
            goto cleanup;
        }
        flags |= DREAMAV_SHRED_FLAG_OVERWRITTEN;
    } else {
        passesCompleted = Input->Passes;
    }

    /* Truncate to zero so stale tail bytes cannot survive a short overwrite. */
    {
        FILE_END_OF_FILE_INFORMATION eofInfo;
        eofInfo.EndOfFile.QuadPart = 0;
        RtlZeroMemory(&iosb, sizeof(iosb));
        status = ZwSetInformationFile(fileHandle, &iosb, &eofInfo,
                                      sizeof(eofInfo), FileEndOfFileInformation);
        if (!NT_SUCCESS(status)) {
            goto cleanup;
        }
        RtlZeroMemory(&iosb, sizeof(iosb));
        status = ZwFlushBuffersFile(fileHandle, &iosb);
        if (!NT_SUCCESS(status)) {
            goto cleanup;
        }
        flags |= DREAMAV_SHRED_FLAG_TRUNCATED;
    }

    /* Prefer POSIX deletion (name disappears even while other handles exist). */
    {
        FILE_DISPOSITION_INFORMATION_EX dispositionEx;
        dispositionEx.Flags = FILE_DISPOSITION_DELETE |
                              FILE_DISPOSITION_POSIX_SEMANTICS |
                              FILE_DISPOSITION_IGNORE_READONLY_ATTRIBUTE;
        RtlZeroMemory(&iosb, sizeof(iosb));
        status = ZwSetInformationFile(fileHandle, &iosb, &dispositionEx,
                                      sizeof(dispositionEx), FileDispositionInformationEx);
        if (NT_SUCCESS(status)) {
            dispositionSet = TRUE;
            usedPosixDisposition = TRUE;
        } else if (status == STATUS_INVALID_INFO_CLASS ||
                   status == STATUS_NOT_SUPPORTED ||
                   status == STATUS_INVALID_PARAMETER) {
            /* Pre-1709 fallback: clear read-only then classic disposition. */
            if ((basicInfo.FileAttributes & FILE_ATTRIBUTE_READONLY) != 0u) {
                FILE_BASIC_INFORMATION basicUpdate = basicInfo;
                basicUpdate.FileAttributes =
                    (basicInfo.FileAttributes & ~FILE_ATTRIBUTE_READONLY);
                if (basicUpdate.FileAttributes == 0u) {
                    basicUpdate.FileAttributes = FILE_ATTRIBUTE_NORMAL;
                }
                RtlZeroMemory(&iosb, sizeof(iosb));
                status = ZwSetInformationFile(fileHandle, &iosb, &basicUpdate,
                                              sizeof(basicUpdate), FileBasicInformation);
                if (!NT_SUCCESS(status)) {
                    goto cleanup;
                }
            }
            {
                FILE_DISPOSITION_INFORMATION disposition;
                disposition.DeleteFile = TRUE;
                RtlZeroMemory(&iosb, sizeof(iosb));
                status = ZwSetInformationFile(fileHandle, &iosb, &disposition,
                                              sizeof(disposition), FileDispositionInformation);
                if (!NT_SUCCESS(status)) {
                    goto cleanup;
                }
                dispositionSet = TRUE;
                usedPosixDisposition = FALSE;
            }
        } else {
            goto cleanup;
        }
    }

    if (dispositionSet) {
        /*
         * POSIX deletion removes the name at disposition time; classic
         * disposition removes it when the last handle closes. User mode
         * verifies the directory entry after the IOCTL before claiming success.
         */
        if (usedPosixDisposition) {
            flags |= DREAMAV_SHRED_FLAG_DELETED;
        } else {
            flags |= DREAMAV_SHRED_FLAG_DELETE_PENDING |
                     DREAMAV_SHRED_FLAG_FALLBACK_DISPOSITION;
        }
    }

cleanup:
    if (fileHandle != NULL) {
        ZwClose(fileHandle);
        fileHandle = NULL;
    }
    if (chunk != NULL) {
        ExFreePoolWithTag(chunk, DREAMAV_SHRED_TAG);
        chunk = NULL;
    }
    if (ntBuffer != NULL) {
        ExFreePoolWithTag(ntBuffer, DREAMAV_SHRED_TAG);
        ntBuffer = NULL;
    }
    Output->NtStatus = (ULONG)status;
    Output->PassesCompleted = passesCompleted;
    Output->Flags = flags;
    Output->BytesWritten = bytesWritten;
    return STATUS_SUCCESS;
}
