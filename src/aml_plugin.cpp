#include <mod/amlmod.h>
#include <mod/logger.h>

#include "aml_asi/pe_image.h"

#include <cerrno>
#include <cctype>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <string>
#include <sys/stat.h>
#include <unistd.h>
#include <vector>

MYMOD(net.yyouki.aml_asi_loader, AML ASI Compatibility Loader, 0.1.0, yyouki)

namespace {

constexpr std::size_t kMaximumAsiFileSize = 128U * 1024U * 1024U;
constexpr const char* kAsiDirectoryName = "ASI";

bool HasAsiExtension(const char* name) {
    if (name == nullptr) {
        return false;
    }
    const std::size_t length = std::strlen(name);
    if (length < 4) {
        return false;
    }

    const char* extension = name + length - 4;
    return extension[0] == '.' &&
           std::tolower(static_cast<unsigned char>(extension[1])) == 'a' &&
           std::tolower(static_cast<unsigned char>(extension[2])) == 's' &&
           std::tolower(static_cast<unsigned char>(extension[3])) == 'i';
}

bool ReadFileLimited(const std::string& path, std::vector<std::uint8_t>* bytes) {
    if (bytes == nullptr) {
        return false;
    }
    bytes->clear();

    // O_NOFOLLOW prevents a plugin-directory symlink from redirecting reads.
    const int file_descriptor = open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (file_descriptor < 0) {
        return false;
    }

    struct stat file_status {};
    if (fstat(file_descriptor, &file_status) != 0 || !S_ISREG(file_status.st_mode) ||
        file_status.st_size <= 0 ||
        static_cast<std::uint64_t>(file_status.st_size) > kMaximumAsiFileSize) {
        close(file_descriptor);
        return false;
    }

    bytes->resize(static_cast<std::size_t>(file_status.st_size));
    std::size_t total_read = 0;
    while (total_read < bytes->size()) {
        const ssize_t amount = read(file_descriptor, bytes->data() + total_read,
                                    bytes->size() - total_read);
        if (amount < 0 && errno == EINTR) {
            continue;
        }
        if (amount <= 0) {
            bytes->clear();
            close(file_descriptor);
            return false;
        }
        total_read += static_cast<std::size_t>(amount);
    }

    close(file_descriptor);
    return true;
}

std::string JoinPath(const char* base, const char* leaf) {
    std::string path(base != nullptr ? base : "");
    if (!path.empty() && path.back() != '/') {
        path.push_back('/');
    }
    path += leaf;
    return path;
}

void InspectAsiFile(const std::string& path, const char* name) {
    std::vector<std::uint8_t> bytes;
    if (!ReadFileLimited(path, &bytes)) {
        logger->Print(LogP_Warn, "Skipping %s: unable to read file or file exceeds %zu MiB",
                     name, kMaximumAsiFileSize / (1024U * 1024U));
        return;
    }

    aml_asi::PeImageInfo info{};
    const aml_asi::PeParseError error =
        aml_asi::ParsePe32X86(bytes.data(), bytes.size(), &info);
    if (error != aml_asi::PeParseError::None) {
        logger->Print(LogP_Warn, "Rejected %s: %s", name, aml_asi::PeParseErrorName(error));
        return;
    }

    logger->Info("Detected Windows x86 ASI candidate: %s (sections=%u, image=0x%X, entry=0x%X)",
                 name,
                 static_cast<unsigned>(info.section_count),
                 static_cast<unsigned>(info.image_size),
                 static_cast<unsigned>(info.entry_point_rva));
}

void ScanAsiDirectory() {
    if (aml == nullptr) {
        logger->Error("AML interface is unavailable; cannot resolve the app data directory");
        return;
    }

    const char* data_path = aml->GetAndroidDataPath();
    if (data_path == nullptr || data_path[0] == '\0') {
        logger->Error("AML returned an empty Android data path");
        return;
    }

    const std::string asi_path = JoinPath(data_path, kAsiDirectoryName);
    if (mkdir(asi_path.c_str(), 0771) != 0 && errno != EEXIST) {
        logger->Error("Cannot create ASI directory %s (errno=%d)", asi_path.c_str(), errno);
        return;
    }

    struct stat directory_status {};
    if (lstat(asi_path.c_str(), &directory_status) != 0 ||
        !S_ISDIR(directory_status.st_mode)) {
        logger->Error("ASI path is not a real directory: %s", asi_path.c_str());
        return;
    }

    DIR* directory = opendir(asi_path.c_str());
    if (directory == nullptr) {
        logger->Error("Cannot open ASI directory %s (errno=%d)", asi_path.c_str(), errno);
        return;
    }

    unsigned int discovered = 0;
    dirent* entry = nullptr;
    while ((entry = readdir(directory)) != nullptr) {
        if (!HasAsiExtension(entry->d_name)) {
            continue;
        }

        ++discovered;
        InspectAsiFile(JoinPath(asi_path.c_str(), entry->d_name), entry->d_name);
    }
    closedir(directory);

    if (discovered == 0) {
        logger->Info("No .asi files found. Place Windows ASI files in: %s", asi_path.c_str());
    } else {
        logger->Info("Finished inspecting %u candidate ASI file(s). No Windows code was executed.",
                     discovered);
    }
}

}  // namespace

ON_MOD_LOAD() {
    logger->SetTag("AML ASI Loader");
    logger->Info("AML ASI Compatibility Loader 0.1.0 starting");
    logger->Info("This build only validates PE32/x86 headers; it does not execute Windows DLLs");
    ScanAsiDirectory();
}
