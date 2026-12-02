#include "wsm/host_probe.hpp"

#include <windows.h>
#include <WinHvPlatform.h>
#include <dxgi1_6.h>
#include <shellscalingapi.h>
#include <wrl/client.h>

#include <cstring>
#include <sstream>
#include <vector>

#pragma comment(lib, "WinHvPlatform.lib")
#pragma comment(lib, "dxgi.lib")
#pragma comment(lib, "Shcore.lib")

namespace wsm::core {

namespace {

// Minimal Vulkan types for dynamic loading (no Vulkan SDK required at compile time)
using VkResult = int32_t;
using VkFlags = uint32_t;
using VkInstance = void*;
using VkPhysicalDevice = void*;

struct VkApplicationInfo {
    uint32_t sType;
    const void* pNext;
    const char* pApplicationName;
    uint32_t applicationVersion;
    const char* pEngineName;
    uint32_t engineVersion;
    uint32_t apiVersion;
};

struct VkInstanceCreateInfo {
    uint32_t sType;
    const void* pNext;
    VkFlags flags;
    const VkApplicationInfo* pApplicationInfo;
    uint32_t enabledLayerCount;
    const char* const* ppEnabledLayerNames;
    uint32_t enabledExtensionCount;
    const char* const* ppEnabledExtensionNames;
};

struct VkPhysicalDeviceProperties {
    uint32_t apiVersion;
    uint32_t driverVersion;
    uint32_t vendorID;
    uint32_t deviceID;
    uint32_t deviceType;
    char deviceName[256];
    uint8_t pipelineCacheUUID[16];
    uint8_t limits_and_sparse[1024]; // oversized padding for ABI safety
};

struct VkExtensionProperties {
    char extensionName[256];
    uint32_t specVersion;
};

using PFN_vkCreateInstance = VkResult(__stdcall*)(const VkInstanceCreateInfo*, const void*, VkInstance*);
using PFN_vkDestroyInstance = void(__stdcall*)(VkInstance, const void*);
using PFN_vkEnumeratePhysicalDevices = VkResult(__stdcall*)(VkInstance, uint32_t*, VkPhysicalDevice*);
using PFN_vkGetPhysicalDeviceProperties = void(__stdcall*)(VkPhysicalDevice, VkPhysicalDeviceProperties*);
using PFN_vkEnumerateDeviceExtensionProperties = VkResult(__stdcall*)(VkPhysicalDevice, const char*, uint32_t*, VkExtensionProperties*);

std::string wide_to_utf8(const wchar_t* wstr) {
    if (!wstr || !*wstr) return {};
    int len = WideCharToMultiByte(CP_UTF8, 0, wstr, -1, nullptr, 0, nullptr, nullptr);
    if (len <= 1) return {};
    std::string out(static_cast<size_t>(len - 1), '\0');
    WideCharToMultiByte(CP_UTF8, 0, wstr, -1, out.data(), len, nullptr, nullptr);
    return out;
}

std::string json_escape(const std::string& s) {
    std::string out;
    out.reserve(s.size() + 8);
    for (char c : s) {
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default: out.push_back(c); break;
        }
    }
    return out;
}

std::string read_cpu_brand_string() {
    HKEY hKey = nullptr;
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE,
                      "HARDWARE\\DESCRIPTION\\System\\CentralProcessor\\0",
                      0, KEY_READ, &hKey) != ERROR_SUCCESS) {
        return "Unknown x86_64 CPU";
    }
    char buf[256] = {};
    DWORD size = sizeof(buf) - 1;
    DWORD type = 0;
    std::string result = "Unknown x86_64 CPU";
    if (RegQueryValueExA(hKey, "ProcessorNameString", nullptr, &type,
                         reinterpret_cast<LPBYTE>(buf), &size) == ERROR_SUCCESS) {
        result = buf;
    }
    RegCloseKey(hKey);
    return result;
}

std::string read_os_version() {
    HKEY hKey = nullptr;
    std::string product = "Windows 11";
    std::string build = "unknown";
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE,
                      "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion",
                      0, KEY_READ, &hKey) == ERROR_SUCCESS) {
        char buf[128] = {};
        DWORD size = sizeof(buf) - 1;
        if (RegQueryValueExA(hKey, "ProductName", nullptr, nullptr,
                             reinterpret_cast<LPBYTE>(buf), &size) == ERROR_SUCCESS) {
            product = buf;
        }
        size = sizeof(buf) - 1;
        if (RegQueryValueExA(hKey, "CurrentBuildNumber", nullptr, nullptr,
                             reinterpret_cast<LPBYTE>(buf), &size) == ERROR_SUCCESS) {
            build = buf;
        }
        RegCloseKey(hKey);
    }
    return product + " (Build " + build + ")";
}

} // namespace

WhpxCapabilities probe_whpx(bool verify_partition_lifecycle) {
    WhpxCapabilities caps{};

    HMODULE hWhp = LoadLibraryW(L"WinHvPlatform.dll");
    if (!hWhp) {
        caps.error_detail = "WinHvPlatform.dll not found. Enable Windows Hypervisor Platform.";
        return caps;
    }
    caps.dll_present = true;
    FreeLibrary(hWhp);

    WHV_CAPABILITY cap{};
    UINT32 written = 0;
    HRESULT hr = WHvGetCapability(WHvCapabilityCodeHypervisorPresent, &cap, sizeof(cap), &written);
    if (FAILED(hr) || !cap.HypervisorPresent) {
        std::ostringstream oss;
        oss << "WHvGetCapability(HypervisorPresent) failed or false (hr=0x"
            << std::hex << static_cast<uint32_t>(hr) << ")";
        caps.error_detail = oss.str();
        return caps;
    }
    caps.hypervisor_present = true;

    std::memset(&cap, 0, sizeof(cap));
    if (SUCCEEDED(WHvGetCapability(WHvCapabilityCodeFeatures, &cap, sizeof(cap), &written))) {
        caps.features_mask = cap.Features.AsUINT64;
    }

    std::memset(&cap, 0, sizeof(cap));
    if (SUCCEEDED(WHvGetCapability(WHvCapabilityCodeExtendedVmExits, &cap, sizeof(cap), &written))) {
        caps.extended_vm_exits_mask = cap.ExtendedVmExits.AsUINT64;
    }

    std::memset(&cap, 0, sizeof(cap));
    if (SUCCEEDED(WHvGetCapability(WHvCapabilityCodeProcessorVendor, &cap, sizeof(cap), &written))) {
        caps.processor_vendor = static_cast<uint32_t>(cap.ProcessorVendor);
    }

    if (verify_partition_lifecycle) {
        WHV_PARTITION_HANDLE partition = nullptr;
        hr = WHvCreatePartition(&partition);
        if (SUCCEEDED(hr) && partition != nullptr) {
            WHV_PARTITION_PROPERTY prop{};
            prop.ProcessorCount = 1;
            hr = WHvSetPartitionProperty(partition, WHvPartitionPropertyCodeProcessorCount, &prop, sizeof(prop));
            if (SUCCEEDED(hr)) {
                hr = WHvSetupPartition(partition);
                if (SUCCEEDED(hr)) {
                    hr = WHvCreateVirtualProcessor(partition, 0, 0);
                    if (SUCCEEDED(hr)) {
                        caps.partition_create_verified = true;
                        WHvDeleteVirtualProcessor(partition, 0);
                    } else {
                        caps.error_detail = "WHvCreateVirtualProcessor failed";
                    }
                } else {
                    caps.error_detail = "WHvSetupPartition failed";
                }
            } else {
                caps.error_detail = "WHvSetPartitionProperty(ProcessorCount) failed";
            }
            WHvDeletePartition(partition);
        } else {
            caps.error_detail = "WHvCreatePartition failed";
        }
    }

    return caps;
}

GpuAdapterInfo probe_primary_gpu() {
    GpuAdapterInfo info{};

    // 1. DXGI probe for discrete GPU + VRAM
    Microsoft::WRL::ComPtr<IDXGIFactory6> factory;
    if (SUCCEEDED(CreateDXGIFactory1(IID_PPV_ARGS(&factory)))) {
        Microsoft::WRL::ComPtr<IDXGIAdapter1> adapter;
        for (UINT idx = 0;
             factory->EnumAdapterByGpuPreference(idx, DXGI_GPU_PREFERENCE_HIGH_PERFORMANCE,
                                                 IID_PPV_ARGS(&adapter)) != DXGI_ERROR_NOT_FOUND;
             ++idx) {
            DXGI_ADAPTER_DESC1 desc{};
            if (SUCCEEDED(adapter->GetDesc1(&desc))) {
                if (desc.Flags & DXGI_ADAPTER_FLAG_SOFTWARE) {
                    adapter.Reset();
                    continue;
                }
                info.name = wide_to_utf8(desc.Description);
                info.vendor_id = desc.VendorId;
                info.device_id = desc.DeviceId;
                info.dedicated_vram_bytes = static_cast<uint64_t>(desc.DedicatedVideoMemory);
                info.is_discrete = (desc.DedicatedVideoMemory >= 1024ULL * 1024ULL * 1024ULL);
                break;
            }
            adapter.Reset();
        }
    }

    // 2. Vulkan dynamic probe (vulkan-1.dll) for API version and Win32 external memory extensions
    HMODULE hVk = LoadLibraryW(L"vulkan-1.dll");
    if (hVk) {
        auto fnCreateInstance = reinterpret_cast<PFN_vkCreateInstance>(GetProcAddress(hVk, "vkCreateInstance"));
        auto fnDestroyInstance = reinterpret_cast<PFN_vkDestroyInstance>(GetProcAddress(hVk, "vkDestroyInstance"));
        auto fnEnumPhys = reinterpret_cast<PFN_vkEnumeratePhysicalDevices>(GetProcAddress(hVk, "vkEnumeratePhysicalDevices"));
        auto fnGetProps = reinterpret_cast<PFN_vkGetPhysicalDeviceProperties>(GetProcAddress(hVk, "vkGetPhysicalDeviceProperties"));
        auto fnEnumExt = reinterpret_cast<PFN_vkEnumerateDeviceExtensionProperties>(GetProcAddress(hVk, "vkEnumerateDeviceExtensionProperties"));

        if (fnCreateInstance && fnDestroyInstance && fnEnumPhys && fnGetProps && fnEnumExt) {
            VkApplicationInfo appInfo{};
            appInfo.sType = 0; // VK_STRUCTURE_TYPE_APPLICATION_INFO
            appInfo.pApplicationName = "WSM";
            appInfo.applicationVersion = 1;
            appInfo.pEngineName = "WSM";
            appInfo.engineVersion = 1;
            appInfo.apiVersion = (1u << 22) | (3u << 12); // Vulkan 1.3

            VkInstanceCreateInfo ci{};
            ci.sType = 1; // VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO
            ci.pApplicationInfo = &appInfo;

            VkInstance inst = nullptr;
            if (fnCreateInstance(&ci, nullptr, &inst) == 0 && inst != nullptr) {
                uint32_t devCount = 0;
                if (fnEnumPhys(inst, &devCount, nullptr) == 0 && devCount > 0) {
                    std::vector<VkPhysicalDevice> devs(devCount);
                    if (fnEnumPhys(inst, &devCount, devs.data()) == 0) {
                        VkPhysicalDevice chosen = devs[0];
                        VkPhysicalDeviceProperties chosenProps{};
                        for (auto d : devs) {
                            VkPhysicalDeviceProperties p{};
                            fnGetProps(d, &p);
                            if (p.deviceType == 2) { // VK_PHYSICAL_DEVICE_TYPE_DISCRETE_GPU
                                chosen = d;
                                chosenProps = p;
                                break;
                            }
                            if (chosen == d) chosenProps = p;
                        }
                        info.vulkan_supported = true;
                        info.vulkan_api_major = (chosenProps.apiVersion >> 22) & 0x7Fu;
                        info.vulkan_api_minor = (chosenProps.apiVersion >> 12) & 0x3FFu;
                        info.vulkan_api_patch = chosenProps.apiVersion & 0xFFFu;
                        if (info.name.empty()) {
                            info.name = chosenProps.deviceName;
                            info.vendor_id = chosenProps.vendorID;
                            info.device_id = chosenProps.deviceID;
                        }

                        uint32_t extCount = 0;
                        if (fnEnumExt(chosen, nullptr, &extCount, nullptr) == 0 && extCount > 0) {
                            std::vector<VkExtensionProperties> exts(extCount);
                            if (fnEnumExt(chosen, nullptr, &extCount, exts.data()) == 0) {
                                for (const auto& e : exts) {
                                    if (std::strcmp(e.extensionName, "VK_KHR_external_memory_win32") == 0) {
                                        info.ext_external_memory_win32 = true;
                                    } else if (std::strcmp(e.extensionName, "VK_KHR_external_semaphore_win32") == 0) {
                                        info.ext_external_semaphore_win32 = true;
                                    }
                                }
                            }
                        }
                    }
                }
                fnDestroyInstance(inst, nullptr);
            }
        }
        FreeLibrary(hVk);
    }

    return info;
}

HostDisplayInfo probe_primary_display() {
    HostDisplayInfo d;
    DEVMODEW dm{};
    dm.dmSize = sizeof(dm);
    if (!EnumDisplaySettingsW(nullptr, ENUM_CURRENT_SETTINGS, &dm)) return d;
    d.width_px = dm.dmPelsWidth;
    d.height_px = dm.dmPelsHeight;
    d.refresh_hz = dm.dmDisplayFrequency > 1 ? dm.dmDisplayFrequency : 60;   // 0 and 1 both mean "hardware default"
    // Windows and SDL size windows in points, where a point is a pixel at 100% scaling: a
    // 3440x1440 monitor at 125% takes a 2752x1152 window. wsmd has no DPI manifest, so Windows
    // treats it as DPI-unaware and GetDpiForMonitor answers with the system DPI, which is the
    // scaling the primary monitor set at logon: right for this question, and never below 96.
    UINT dpi = 96;
    POINT origin{0, 0};
    HMONITOR mon = MonitorFromPoint(origin, MONITOR_DEFAULTTOPRIMARY);
    if (mon) {
        UINT dx = 0, dy = 0;
        if (SUCCEEDED(GetDpiForMonitor(mon, MDT_EFFECTIVE_DPI, &dx, &dy)) && dx >= 96) dpi = dx;
    }
    d.dpi = dpi;
    d.width_points = d.width_px * 96 / dpi;
    d.height_points = d.height_px * 96 / dpi;
    d.valid = d.width_points > 0 && d.height_points > 0;
    return d;
}

GuestDisplayPlan plan_guest_display(const HostDisplayInfo& display) {
    GuestDisplayPlan plan;   // the headless mode: 1920x1080 at 60 Hz, whatever the host has
    if (!display.valid) return plan;
    // Never shrink the guest: a monitor narrower or shorter than the fixed mode keeps the fixed
    // mode (a 1600x1200 screen is better served by 1920x1080 than by its own, lower, size).
    if (display.width_points < plan.width || display.height_points < plan.height) return plan;
    // A window is worth it when the host can do something the fixed mode cannot: more pixels, or
    // more than 60 frames a second.
    if (display.width_points == plan.width && display.height_points == plan.height && display.refresh_hz <= 60)
        return plan;
    // A nonsense report (a broken driver, a virtual desktop) is not worth a frame the host
    // cannot capture: 8192 px wide is already 32 MB of RGB per screendump.
    if (display.width_points > 8192 || display.height_points > 8192) return plan;
    plan.width = display.width_points;
    plan.height = display.height_points & ~1u;   // display modes are even-height
    plan.windowed = true;
    plan.host_refresh_hz = display.refresh_hz;
    return plan;
}

HostSystemReport probe_host_system(const std::string& wsm_root) {
    HostSystemReport r{};
    r.os_version = read_os_version();
    r.cpu_name = read_cpu_brand_string();
    r.wsm_root = wsm_root;

    SYSTEM_INFO si{};
    GetSystemInfo(&si);
    r.logical_cpus = si.dwNumberOfProcessors;

    MEMORYSTATUSEX ms{};
    ms.dwLength = sizeof(ms);
    if (GlobalMemoryStatusEx(&ms)) {
        r.total_ram_bytes = ms.ullTotalPhys;
        r.avail_ram_bytes = ms.ullAvailPhys;
    }

    ULARGE_INTEGER freeBytes{};
    if (GetDiskFreeSpaceExA(wsm_root.c_str(), &freeBytes, nullptr, nullptr)) {
        r.storage_free_bytes = freeBytes.QuadPart;
    }

    r.whpx = probe_whpx(true);
    r.primary_gpu = probe_primary_gpu();
    r.primary_display = probe_primary_display();
    return r;
}

std::string host_report_to_json(const HostSystemReport& r) {
    const GuestDisplayPlan plan = plan_guest_display(r.primary_display);
    std::ostringstream oss;
    oss << "{\n"
        << "  \"os_version\": \"" << json_escape(r.os_version) << "\",\n"
        << "  \"cpu_name\": \"" << json_escape(r.cpu_name) << "\",\n"
        << "  \"logical_cpus\": " << r.logical_cpus << ",\n"
        << "  \"total_ram_mb\": " << (r.total_ram_bytes / (1024ULL * 1024ULL)) << ",\n"
        << "  \"avail_ram_mb\": " << (r.avail_ram_bytes / (1024ULL * 1024ULL)) << ",\n"
        << "  \"wsm_root\": \"" << json_escape(r.wsm_root) << "\",\n"
        << "  \"storage_free_gb\": " << (r.storage_free_bytes / (1024ULL * 1024ULL * 1024ULL)) << ",\n"
        << "  \"whpx\": {\n"
        << "    \"dll_present\": " << (r.whpx.dll_present ? "true" : "false") << ",\n"
        << "    \"hypervisor_present\": " << (r.whpx.hypervisor_present ? "true" : "false") << ",\n"
        << "    \"partition_create_verified\": " << (r.whpx.partition_create_verified ? "true" : "false") << ",\n"
        << "    \"features_mask\": " << r.whpx.features_mask << ",\n"
        << "    \"extended_vm_exits_mask\": " << r.whpx.extended_vm_exits_mask << ",\n"
        << "    \"error_detail\": \"" << json_escape(r.whpx.error_detail) << "\"\n"
        << "  },\n"
        << "  \"gpu\": {\n"
        << "    \"name\": \"" << json_escape(r.primary_gpu.name) << "\",\n"
        << "    \"vendor_id\": " << r.primary_gpu.vendor_id << ",\n"
        << "    \"device_id\": " << r.primary_gpu.device_id << ",\n"
        << "    \"dedicated_vram_mb\": " << (r.primary_gpu.dedicated_vram_bytes / (1024ULL * 1024ULL)) << ",\n"
        << "    \"is_discrete\": " << (r.primary_gpu.is_discrete ? "true" : "false") << ",\n"
        << "    \"vulkan_supported\": " << (r.primary_gpu.vulkan_supported ? "true" : "false") << ",\n"
        << "    \"vulkan_api\": \"" << r.primary_gpu.vulkan_api_major << "."
                                    << r.primary_gpu.vulkan_api_minor << "."
                                    << r.primary_gpu.vulkan_api_patch << "\",\n"
        << "    \"ext_external_memory_win32\": " << (r.primary_gpu.ext_external_memory_win32 ? "true" : "false") << ",\n"
        << "    \"ext_external_semaphore_win32\": " << (r.primary_gpu.ext_external_semaphore_win32 ? "true" : "false") << "\n"
        << "  },\n"
        << "  \"display\": {\n"
        << "    \"width\": " << r.primary_display.width_px << ",\n"
        << "    \"height\": " << r.primary_display.height_px << ",\n"
        << "    \"width_points\": " << r.primary_display.width_points << ",\n"
        << "    \"height_points\": " << r.primary_display.height_points << ",\n"
        << "    \"refresh_hz\": " << r.primary_display.refresh_hz << ",\n"
        << "    \"dpi\": " << r.primary_display.dpi << ",\n"
        << "    \"guest_width\": " << plan.width << ",\n"
        << "    \"guest_height\": " << plan.height << ",\n"
        << "    \"windowed\": " << (plan.windowed ? "true" : "false") << "\n"
        << "  }\n"
        << "}";
    return oss.str();
}

} // namespace wsm::core
