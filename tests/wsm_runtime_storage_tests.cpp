#include "wsm/runtime_storage.hpp"
#include <windows.h>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <vector>

namespace {
constexpr unsigned long long kRequiredFree = 59700000000ull;

bool enough_space(const std::filesystem::path& path) {
    std::error_code ec;
    const auto space = std::filesystem::space(path, ec);
    return !ec && space.available >= kRequiredFree;
}

// WSM redirects its folders with junctions, which exFAT and FAT volumes cannot store.
bool supports_junctions(const std::filesystem::path& volume) {
    wchar_t filesystem[MAX_PATH] = {};
    if (!GetVolumeInformationW(volume.c_str(), nullptr, 0, nullptr, nullptr, nullptr, filesystem, MAX_PATH)) return false;
    const std::wstring name = filesystem;
    return name == L"NTFS" || name == L"ReFS";
}

bool usable_volume(const std::filesystem::path& volume) {
    return supports_junctions(volume) && enough_space(volume);
}

std::vector<std::filesystem::path> local_volumes() {
    std::vector<std::filesystem::path> volumes;
    const DWORD length = GetLogicalDriveStringsW(0, nullptr);
    std::wstring buffer(length, L'\0');
    if (length == 0 || GetLogicalDriveStringsW(length, buffer.data()) == 0) return volumes;
    for (size_t i = 0; i < length && buffer[i] != L'\0';) {
        const std::wstring name = buffer.c_str() + i;
        i += name.size() + 1;
        if (GetDriveTypeW(name.c_str()) == DRIVE_FIXED) volumes.emplace_back(name);
    }
    return volumes;
}
}  // namespace

int main() {
    namespace fs = std::filesystem;
    const auto start = fs::current_path();
    // The runtime must live on a volume with room for macOS, so pick a work directory there
    // instead of assuming the build drive (often a small or nearly full system SSD) has it.
    auto parent = start;
    if (!usable_volume(parent)) {
        for (const auto& volume : local_volumes()) {
            if (usable_volume(volume)) { parent = volume; break; }
        }
    }
    if (!usable_volume(parent)) {
        std::cout << "SKIP: no local volume has the 59.7 GB the runtime storage check requires\n";
        return 0;
    }
    const auto base = parent / ("wsm-storage-test-" + std::to_string(GetCurrentProcessId()));
    const auto root = base / "app", target = base / "data with spaces";
    fs::create_directories(root);
    std::string error;
    if (!wsm::runtime::select_runtime_storage(root, target, error)) {
        std::cerr << error << '\n'; return 1;
    }
    const auto vms = root / "runtime/reims-ctl/vms";
    std::ofstream(vms / "disk-test.txt") << "preserve";
    std::ofstream(root / "runtime/reims-ctl/installers/download-test.txt") << "download";
    std::ofstream(root / "cache/tmp/temporary-test.txt") << "temporary";
    if (!fs::exists(target / "vms/disk-test.txt") || !fs::exists(target / "installers/download-test.txt") ||
        !fs::exists(target / "tmp/temporary-test.txt") || wsm::runtime::runtime_storage_path(root) != target) return 2;
    if (wsm::runtime::select_runtime_storage(root, base / "other", error)) return 3;
    if (!fs::exists(target / "vms/disk-test.txt")) return 4;
    const auto other_root = base / "existing-app";
    fs::create_directories(other_root / "runtime/reims-ctl/vms");
    std::ofstream(other_root / "runtime/reims-ctl/vms/existing.qcow2") << "untouched";
    if (wsm::runtime::select_runtime_storage(other_root, base / "refused", error)) return 5;
    if (!fs::exists(other_root / "runtime/reims-ctl/vms/existing.qcow2")) return 6;
    if (wsm::runtime::select_runtime_storage(base / "unsafe", base / "unsafe/cache/tmp/child", error)) return 7;
    // Exercise a genuinely different volume, rather than only two folders on the same drive.
    for (const auto& drive : local_volumes()) {
        std::error_code ec;
        if (!usable_volume(drive) || drive.root_name() == parent.root_name()) continue;
        const auto external = drive / ("WSM-Storage-Test-" + std::to_string(GetCurrentProcessId()));
        if (fs::exists(external)) return 10;
        const auto cross_root = base / "cross-volume";
        if (!wsm::runtime::select_runtime_storage(cross_root, external, error)) { std::cerr << error; return 11; }
        std::ofstream(cross_root / "runtime/reims-ctl/vms/cross-volume.txt") << "cross-volume";
        if (!fs::exists(external / "vms/cross-volume.txt")) return 12;
        for (auto suffix : {"runtime/reims-ctl/vms", "runtime/reims-ctl/installers", "cache/tmp"})
            if (!RemoveDirectoryW((cross_root / suffix).c_str())) return 13;
        if (external.parent_path() != drive || external.filename().string().rfind("WSM-Storage-Test-", 0) != 0) return 14;
        fs::remove_all(external);
        break;
    }
    // Delete the test junctions themselves before recursively cleaning this verified unique test directory.
    for (auto suffix : {"runtime/reims-ctl/vms", "runtime/reims-ctl/installers", "cache/tmp"})
        if (!RemoveDirectoryW((root / suffix).c_str())) return 8;
    if (base.parent_path() != parent || base.filename().string().rfind("wsm-storage-test-", 0) != 0) return 9;
    fs::remove_all(base);
    std::cout << "PASS: VM, installer and temporary files redirected; existing runtime and unsafe targets protected\n";
}
