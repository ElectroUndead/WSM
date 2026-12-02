#pragma once
// Automated, invisible macOS provisioning for WSM.
//
// Apple offers no unattended install for non-Apple hardware, so the provisioner drives macOS
// Recovery itself over QMP (keyboard + screendump) inside a runtime whose window is parked
// off-screen. The user only ever sees the setup wizard's progress.
//
// Install target selection is by device identity, never by path guessing: the system disk is
// erased by identifier with a fixed volume name, and `installer`/`startosinstall` only run
// after `diskutil info` confirms that name is a mounted, writable volume. (Guessing
// /Volumes/Untitled is what made the old script install "at base path /" and fail with
// "can't create the folder //Install.XXXX".)
#include <atomic>
#include <cstdint>
#include <functional>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace wsm::runtime {

enum class ProvState {
    Idle, Preparing, Downloading, CreatingRuntime, BootingRecovery, PreparingDisk,
    CopyingInstaller, Installing, FirstBoot, Finishing, Ready, Failed
};

struct ProvSnapshot {
    ProvState state = ProvState::Idle;
    double percent = 0;
    std::string title, detail, error;
};

struct ProvPlan {
    bool reuse_installer = false;
    bool whpx_ready = false;
    std::string installer_path, macos_name = "macOS Tahoe";
    uint64_t download_bytes = 0, disk_needed_bytes = 0, free_bytes = 0;
    std::string drive;
    int minutes = 45;
};

class Provisioner {
public:
    explicit Provisioner(std::string wsm_root);
    ~Provisioner();

    ProvPlan plan() const;                        // discovery: reusable installers, space, sizes
    bool begin(bool license_accepted, std::string& err);
    ProvSnapshot snapshot() const;
    std::string to_json() const;
    bool busy() const { return running_.load(); }
    // Runs only the first-boot setup (WSM's user, SSH key, auto-login, sudo) against an installed
    // runtime, in the background: repairs a runtime WSM can't log in to, and tests the step on a
    // copy (vm/ssh_port of that copy). Progress and result come through snapshot().
    bool repair_first_boot(const std::string& vm, int ssh_port, std::string& err);

private:
    void run();
    void set(ProvState s, double pct, const std::string& title, const std::string& detail = {});
    void fail(const std::string& why);
    bool step_create_runtime();
    bool step_boot_recovery();
    bool step_install();
    bool step_wait_first_boot();
    bool step_first_boot_setup();   // user, SSH, auto-login, sudo: from the disk's own Recovery
    bool step_finish();

    // first-boot setup helpers
    bool make_payload(std::string& dir, std::string& err);
    bool boot_into_recovery();      // OpenCore Cmd+R hotkey, then Terminal (Shift+Cmd+T)
    bool restart_vm();              // power off, wait for QEMU to be gone, start (retried)
    struct SetupLock {              // runtime\config\setup-running while setup drives the VM
        explicit SetupLock(const std::string& root);
        ~SetupLock();
        std::string path_;
    };
    bool ssh_ok(uint32_t timeout_ms) const;
    bool click_blue_button();       // Apple's first-run "Get Started"/"Continue", if on screen

    // helpers
    int reims(const std::string& args, std::string* out = nullptr) const;
    bool vm_running() const;
    bool screen_dump(std::vector<uint8_t>& rgb, int& w, int& h) const;
    double screen_fraction_nonblack() const;
    bool open_recovery_terminal();
    bool terminal_visible() const;                // Terminal's window is on the guest screen
    bool guest_shell(const std::string& cmd);     // types into Recovery Terminal
    bool wait_for_marker(const std::string& marker_file, int timeout_s, const std::function<void(int)>& tick);
    uint64_t disk_bytes() const;
    void log(const std::string& line) const;

    std::string root_, vm_dir_, reims_ctl_, qemu_img_, share_dir_;
    std::string vm_ = "wsm-default";
    int ssh_port_ = 2222;
    mutable std::mutex mu_;
    mutable ProvSnapshot snap_;
    std::atomic<bool> running_{false};
    std::thread worker_;
};

const char* prov_state_name(ProvState s);

enum class FirstBootAction { Wait, StartVm, ForceRestartVm, CheckScreen, Ready };

struct FirstBootWaitState {
    uint64_t start_bytes = 0;
    uint64_t quiet_anchor_bytes = 0;
    int64_t quiet_since_s = 0;
    int64_t black_since_s = -1;
    int qmp_down_ticks = 0;
    bool initialized = false;
};

struct FirstBootTickResult {
    FirstBootAction action = FirstBootAction::Wait;
    double min_percent = 58.0;
};

// Pure state transition for one tick of Provisioner::step_wait_first_boot().
FirstBootTickResult evaluate_first_boot_tick(FirstBootWaitState& state,
                                             int64_t now_s,
                                             bool vm_up,
                                             uint64_t disk_bytes,
                                             double screen_lit_fraction,
                                             bool screen_checked);

} // namespace wsm::runtime
