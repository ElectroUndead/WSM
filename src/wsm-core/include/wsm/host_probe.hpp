#pragma once
#include "wsm/paths.hpp"
#include <cstdint>
#include <string>

namespace wsm::core {

struct WhpxCapabilities {
    bool dll_present = false;
    bool hypervisor_present = false;
    bool partition_create_verified = false;
    uint64_t features_mask = 0;
    uint64_t extended_vm_exits_mask = 0;
    uint32_t processor_vendor = 0;
    std::string error_detail;
};

struct GpuAdapterInfo {
    std::string name;
    uint32_t vendor_id = 0;
    uint32_t device_id = 0;
    uint64_t dedicated_vram_bytes = 0;
    bool vulkan_supported = false;
    uint32_t vulkan_api_major = 0;
    uint32_t vulkan_api_minor = 0;
    uint32_t vulkan_api_patch = 0;
    bool ext_external_memory_win32 = false;
    bool ext_external_semaphore_win32 = false;
    bool is_discrete = false;
};

// The host's primary monitor. Windows sizes windows in points (a pixel per point below 100%
// scaling), and reims-vgpu's window sizes are points too, so both are kept.
struct HostDisplayInfo {
    bool valid = false;
    uint32_t width_px = 0;
    uint32_t height_px = 0;
    uint32_t width_points = 0;
    uint32_t height_points = 0;
    uint32_t refresh_hz = 0;
    uint32_t dpi = 96;
};

// The guest display to ask reims-vgpu for. Without a window (REIMS_VGPU_WINDOW=0, "-display
// none") the device offers macOS one fixed mode, 1920x1080 at 60 Hz, and [display] resolution
// changes nothing the guest can see; a window is the only way to a bigger mode and to the host
// screen's refresh rate. So the host's own size is asked for when it is at least that big.
struct GuestDisplayPlan {
    uint32_t width = 1920;
    uint32_t height = 1080;
    bool windowed = false;          // REIMS_VGPU_WINDOW=1: a window per display, which the device parks off-screen
    uint32_t host_refresh_hz = 60;  // what macOS will be offered, for diagnostics (not a setting)
};

struct HostSystemReport {
    std::string os_version;
    std::string cpu_name;
    uint32_t logical_cpus = 0;
    uint64_t total_ram_bytes = 0;
    uint64_t avail_ram_bytes = 0;
    WhpxCapabilities whpx;
    GpuAdapterInfo primary_gpu;
    std::string wsm_root;
    uint64_t storage_free_bytes = 0;
    HostDisplayInfo primary_display;
};

WhpxCapabilities probe_whpx(bool verify_partition_lifecycle = true);
GpuAdapterInfo probe_primary_gpu();
HostDisplayInfo probe_primary_display();
HostSystemReport probe_host_system(const std::string& wsm_root = wsm::core::resolve_wsm_root() + "");
GuestDisplayPlan plan_guest_display(const HostDisplayInfo& display);
std::string host_report_to_json(const HostSystemReport& r);

} // namespace wsm::core
