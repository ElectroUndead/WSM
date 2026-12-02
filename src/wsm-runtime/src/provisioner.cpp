#include "wsm/provisioner.hpp"
#include "wsm/host_probe.hpp"
#include "wsm/qmp_unix.hpp"

#include <windows.h>
#include <aclapi.h>

#include <chrono>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <initializer_list>
#include <iterator>
#include <random>
#include <sstream>
#include <vector>

namespace fs = std::filesystem;

namespace wsm::runtime {
namespace {

std::string esc(const std::string& s) {
    std::string o;
    for (char c : s) {
        if (c == '"' || c == '\\') { o.push_back('\\'); o.push_back(c); }
        else if (c == '\n') o += "\\n";
        else if (static_cast<unsigned char>(c) >= 0x20) o.push_back(c);
    }
    return o;
}

// Colour-coded result channel. Recovery has no network and no shared disk, so a command's
// outcome is reported by painting Terminal's window green (success) or red (failure), which
// the host reads from a QMP screendump. Robust across fonts, languages and resolutions.
constexpr const char* kColourFns =
    "G(){ printf '\\033[42m'; printf '\\033[2J\\033[3J\\033[H'; i=0; while [ $i -lt 40 ]; do printf '%130s\\n' ''; i=$((i+1)); done; printf '\\033[0m'; };"
    "R(){ printf '\\033[41m'; printf '\\033[2J\\033[3J\\033[H'; i=0; while [ $i -lt 40 ]; do printf '%130s\\n' ''; i=$((i+1)); done; printf '\\033[0m'; };";

enum class Verdict { None, Green, Red };

} // namespace

const char* prov_state_name(ProvState s) {
    switch (s) {
        case ProvState::Idle: return "idle";
        case ProvState::Preparing: return "preparing";
        case ProvState::Downloading: return "downloading";
        case ProvState::CreatingRuntime: return "creating";
        case ProvState::BootingRecovery: return "booting";
        case ProvState::PreparingDisk: return "disk";
        case ProvState::CopyingInstaller: return "copying";
        case ProvState::Installing: return "installing";
        case ProvState::FirstBoot: return "first_boot";
        case ProvState::Finishing: return "finishing";
        case ProvState::Ready: return "ready";
        case ProvState::Failed: return "failed";
    }
    return "unknown";
}

Provisioner::Provisioner(std::string root) : root_(std::move(root)) {
    vm_dir_ = root_ + "\\runtime\\reims-ctl\\vms\\wsm-default";
    reims_ctl_ = root_ + "\\cache\\cargo\\bin\\reims-ctl.exe";
    qemu_img_ = root_ + "\\runtime\\reims-ctl\\qemu\\current\\bin\\qemu-img.exe";
    share_dir_ = root_ + "\\fs";
    if (fs::exists(root_ + "\\runtime\\config\\runtime-ready.json")) {
        snap_.state = ProvState::Ready; snap_.percent = 100; snap_.title = "macOS is ready";
    }
}

Provisioner::~Provisioner() { if (worker_.joinable()) worker_.detach(); }

void Provisioner::log(const std::string& line) const {
    fs::create_directories(root_ + "\\logs");
    std::ofstream f(root_ + "\\logs\\provision.log", std::ios::app);
    SYSTEMTIME st; GetLocalTime(&st);
    char ts[32]; snprintf(ts, sizeof(ts), "%02d:%02d:%02d ", st.wHour, st.wMinute, st.wSecond);
    f << ts << line << "\n";
}

void Provisioner::set(ProvState s, double pct, const std::string& title, const std::string& detail) {
    std::lock_guard<std::mutex> l(mu_);
    snap_.state = s; snap_.percent = pct; snap_.title = title; snap_.detail = detail;
    log(std::string("[") + prov_state_name(s) + "] " + title + (detail.empty() ? "" : " — " + detail));
}

void Provisioner::fail(const std::string& why) {
    {
        std::lock_guard<std::mutex> l(mu_);
        snap_.state = ProvState::Failed; snap_.error = why;
    }
    log("[failed] " + why);
}

ProvSnapshot Provisioner::snapshot() const { std::lock_guard<std::mutex> l(mu_); return snap_; }

std::string Provisioner::to_json() const {
    auto s = snapshot();
    std::ostringstream o;
    o << "{\"state\":\"" << prov_state_name(s.state) << "\",\"percent\":" << s.percent
      << ",\"title\":\"" << esc(s.title) << "\",\"detail\":\"" << esc(s.detail)
      << "\",\"error\":\"" << esc(s.error) << "\",\"busy\":" << (running_ ? "true" : "false") << "}";
    return o.str();
}

// ---------------------------------------------------------------- discovery

ProvPlan Provisioner::plan() const {
    ProvPlan p;
    const auto whpx = wsm::core::probe_whpx(true);
    p.whpx_ready = whpx.hypervisor_present && whpx.partition_create_verified;
    std::error_code ec;
    fs::path inst = fs::path(root_) / "runtime" / "reims-ctl" / "installers";
    for (auto& e : fs::directory_iterator(inst, ec)) {
        auto n = e.path().filename().string();
        // A complete offline installer image is 13-20 GB; a partial download ends in .part.
        if (n.find("-offline-installer.img") != std::string::npos && n.find(".part") == std::string::npos &&
            e.file_size(ec) > 10ull * 1000 * 1000 * 1000) {
            p.reuse_installer = true; p.installer_path = e.path().string();
            if (n.rfind("macOS-", 0) == 0) {
                auto rest = n.substr(6);
                auto dash = rest.find('-');
                p.macos_name = "macOS " + rest.substr(0, dash) + " " + rest.substr(dash + 1, rest.find('-', dash + 1) - dash - 1);
            }
        }
    }
    p.download_bytes = p.reuse_installer ? 0 : 19700000000ull;
    p.disk_needed_bytes = (p.reuse_installer ? 0 : 19700000000ull) + 40000000000ull;
    p.drive = root_.substr(0, 2);
    ULARGE_INTEGER freeb{};
    if (GetDiskFreeSpaceExA((root_ + "\\").c_str(), &freeb, nullptr, nullptr)) p.free_bytes = freeb.QuadPart;
    p.minutes = p.reuse_installer ? 45 : 75;
    return p;
}

// ---------------------------------------------------------------- process helpers

int Provisioner::reims(const std::string& args, std::string* out) const {
    std::string cmd = "\"" + reims_ctl_ + "\" " + args;
    SECURITY_ATTRIBUTES sa{sizeof(sa), nullptr, TRUE};
    HANDLE rd = nullptr, wr = nullptr;
    CreatePipe(&rd, &wr, &sa, 0);
    SetHandleInformation(rd, HANDLE_FLAG_INHERIT, 0);
    STARTUPINFOA si{}; si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES | STARTF_USESHOWWINDOW; si.wShowWindow = SW_HIDE;
    // An empty input: with wsmd's own (a background service has none worth reading) the macOS
    // download in `reims-ctl create` waited on it forever and setup stuck at 2 %.
    HANDLE nul = CreateFileA("NUL", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, &sa, OPEN_EXISTING, 0, nullptr);
    si.hStdOutput = wr; si.hStdError = wr; si.hStdInput = nul;
    PROCESS_INFORMATION pi{};
    // reims-ctl keeps its VMs and downloads under XDG_DATA_HOME; QEMU must never open a visible window.
    std::string env_data = root_ + "\\runtime", env_cache = root_ + "\\cache";
    SetEnvironmentVariableA("XDG_DATA_HOME", env_data.c_str());
    SetEnvironmentVariableA("XDG_CACHE_HOME", env_cache.c_str());
    std::vector<char> buf(cmd.begin(), cmd.end()); buf.push_back(0);
    BOOL started = CreateProcessA(nullptr, buf.data(), nullptr, nullptr, TRUE, CREATE_NO_WINDOW, nullptr, root_.c_str(), &si, &pi);
    if (nul != INVALID_HANDLE_VALUE) CloseHandle(nul);
    if (!started) {
        CloseHandle(rd); CloseHandle(wr);
        log("could not start reims-ctl: " + std::to_string(GetLastError()));
        return -1;
    }
    CloseHandle(wr);
    std::string acc; char chunk[4096]; DWORD n = 0;
    while (ReadFile(rd, chunk, sizeof(chunk), &n, nullptr) && n) {
        acc.append(chunk, n);
        // Surface download progress lines ("... 41% ...") to the wizard.
        auto pct = acc.rfind('%');
        if (pct != std::string::npos && pct >= 2) {
            size_t b = pct; while (b > 0 && (isdigit(static_cast<unsigned char>(acc[b - 1])) || acc[b - 1] == '.')) --b;
            if (b < pct) {
                double v = atof(acc.substr(b, pct - b).c_str());
                std::lock_guard<std::mutex> l(mu_);
                if (snap_.state == ProvState::Downloading) snap_.percent = 2 + v * 0.38;
            }
        }
    }
    CloseHandle(rd);
    WaitForSingleObject(pi.hProcess, INFINITE);
    DWORD code = 1; GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
    log("reims-ctl " + args + " -> " + std::to_string(code) + "\n" + acc.substr(acc.size() > 4000 ? acc.size() - 4000 : 0));
    if (out) *out = acc;
    return static_cast<int>(code);
}

bool Provisioner::vm_running() const {
    std::string resp;
    return wsm::core::QmpUnixClient(vm_dir_ + "\\qmp.sock").execute("{\"execute\":\"query-status\"}", resp, 1500);
}

uint64_t Provisioner::disk_bytes() const {
    std::error_code ec; auto s = fs::file_size(vm_dir_ + "\\disk.qcow2", ec); return ec ? 0 : s;
}

bool Provisioner::screen_dump(std::vector<uint8_t>& rgb, int& w, int& h) const {
    std::string ppm = root_ + "\\cache\\tmp\\prov_screen.ppm", err;
    fs::create_directories(root_ + "\\cache\\tmp");
    if (!wsm::core::QmpUnixClient(vm_dir_ + "\\qmp.sock").capture_screendump_ppm(ppm, err)) return false;
    std::ifstream f(ppm, std::ios::binary);
    std::string magic; int maxv = 0;
    f >> magic >> w >> h >> maxv; f.get();
    if (magic != "P6" || w <= 0 || h <= 0) return false;
    rgb.resize(static_cast<size_t>(w) * h * 3);
    f.read(reinterpret_cast<char*>(rgb.data()), rgb.size());
    return static_cast<size_t>(f.gcount()) == rgb.size();
}

double Provisioner::screen_fraction_nonblack() const {
    std::vector<uint8_t> px; int w = 0, h = 0;
    if (!screen_dump(px, w, h)) return -1;
    size_t lit = 0, total = static_cast<size_t>(w) * h;
    for (size_t i = 0; i < total; i += 7) if (px[i * 3] + px[i * 3 + 1] + px[i * 3 + 2] > 60) ++lit;
    return static_cast<double>(lit) / (total / 7.0);
}

static Verdict read_verdict(const std::vector<uint8_t>& px, int w, int h) {
    size_t green = 0, red = 0, total = static_cast<size_t>(w) * h;
    for (size_t i = 0; i < total; i += 3) {
        int r = px[i * 3], g = px[i * 3 + 1], b = px[i * 3 + 2];
        // Relative, so any Terminal theme works (Tahoe's Recovery paints a muted 108,170,113).
        if (g > 120 && g > r + 40 && g > b + 40) ++green;
        else if (r > 140 && r > g + 50 && r > b + 50) ++red;
    }
    double gf = green / (total / 3.0), rf = red / (total / 3.0);
    if (gf > 0.04 && gf > rf) return Verdict::Green;
    if (rf > 0.04) return Verdict::Red;
    return Verdict::None;
}

bool Provisioner::guest_shell(const std::string& cmd) {
    wsm::core::QmpUnixClient q(vm_dir_ + "\\qmp.sock");
    // Paint neutral first so a stale green from a previous command can't be misread.
    std::string line = std::string(kColourFns) + " printf '\\033[0m'; printf '\\033[2J\\033[3J\\033[H'; ( " + cmd + " ) && G || R";
    log("guest$ " + cmd);
    // Clear any partial line or unclosed-quote continuation prompt (>) from an interrupted
    // command or retry before typing into Terminal.
    q.send_key_combo({"ctrl", "c"}, 40);
    Sleep(200);
    // Keystrokes reach the guest after type_ascii_text returns, so the previous command's green
    // could still be on screen when the next verdict is read, and pass a command that hadn't
    // even run yet. Clear to neutral first and wait until the screen really shows no verdict.
    // (The leading empty line also absorbs a keystroke lost while Terminal's window comes up.)
    if (!q.type_ascii_text("\nprintf '\\033[0m\\033[2J\\033[3J\\033[H'\n")) return false;
    for (int i = 0; i < 60; ++i) {
        std::vector<uint8_t> px; int w = 0, h = 0;
        if (screen_dump(px, w, h) && read_verdict(px, w, h) == Verdict::None) break;
        Sleep(1000);
    }
    return q.type_ascii_text(line + "\n");
}

// Waits for the colour verdict of the last guest_shell command.
static Verdict wait_verdict(Provisioner* self, const std::function<bool(std::vector<uint8_t>&, int&, int&)>& dump,
                            int timeout_s, const std::function<void(int)>& tick) {
    for (int t = 0; t < timeout_s; t += 3) {
        std::vector<uint8_t> px; int w = 0, h = 0;
        if (dump(px, w, h)) { auto v = read_verdict(px, w, h); if (v != Verdict::None) return v; }
        if (tick) tick(t);
        Sleep(3000);
    }
    (void)self;
    return Verdict::None;
}

bool Provisioner::wait_for_marker(const std::string&, int, const std::function<void(int)>&) { return false; }

// Recovery's menu bar is at the top; Utilities > Terminal is the third item of the Utilities menu.
// Positions are fractions of the guest display, so they hold at any resolution. Each attempt is
// verified through the colour channel before anything destructive runs.
// Terminal's window: its slate background (about 38,44,56) over a real part of the screen.
// Recovery itself is neutral grey and Apple's setup screens don't use this colour, so nothing is
// ever typed into the installer's or Recovery's own windows.
bool Provisioner::terminal_visible() const {
    std::vector<uint8_t> px; int w = 0, h = 0;
    if (!screen_dump(px, w, h)) return false;
    size_t hit = 0, n = 0;
    for (int y = 0; y < h; y += 6)
        for (int x = 0; x < w; x += 6, ++n) {
            const uint8_t* p = &px[(static_cast<size_t>(y) * w + x) * 3];
            if (std::abs(p[0] - 38) <= 9 && std::abs(p[1] - 44) <= 9 && std::abs(p[2] - 56) <= 9 && p[2] >= p[0] + 10) ++hit;
        }
    return n && hit * 20 > n;   // > 5 % of the screen
}

// Recovery (the installer's, or the installed disk's): Utilities > Terminal by its shortcut
// (Shift+Cmd+T, any resolution), else through the menu. Verified twice: Terminal's window on
// screen before anything is typed, then a command's green verdict.
bool Provisioner::open_recovery_terminal() {
    wsm::core::QmpUnixClient q(vm_dir_ + "\\qmp.sock");
    auto dump = [this](std::vector<uint8_t>& p, int& w, int& h) { return screen_dump(p, w, h); };
    for (int attempt = 0; attempt < 4; ++attempt) {
        q.send_key_qcode("esc");
        Sleep(800);
        q.send_key_combo({"shift", "meta_l", "t"}, 100);
        Sleep(6000);
        if (!terminal_visible()) {
            q.send_mouse_click(static_cast<int>(122.0 / 872 * 32767), static_cast<int>(7.0 / 492 * 32767));
            Sleep(1200);
            q.send_mouse_click(static_cast<int>(125.0 / 872 * 32767), static_cast<int>(48.0 / 492 * 32767));
            Sleep(5000);
        }
        if (terminal_visible()) {
            Sleep(3000);
            guest_shell("true");
            if (wait_verdict(this, dump, 30, nullptr) == Verdict::Green) return true;
        }
        log("Terminal not confirmed, retrying");
        q.send_key_qcode("esc");
        Sleep(5000);
    }
    return false;
}

// ---------------------------------------------------------------- steps

bool Provisioner::step_create_runtime() {
    if (fs::exists(vm_dir_ + "\\vm.toml")) { log("reusing existing runtime definition"); return true; }
    auto p = plan();
    set(p.reuse_installer ? ProvState::CreatingRuntime : ProvState::Downloading, 2,
        p.reuse_installer ? "Preparing macOS" : "Downloading macOS from Apple",
        p.reuse_installer ? "Using the installer already on this PC" : "About 19.7 GB");
    // reims-util reuses a complete installer image in the downloads folder and resumes a partial one.
    int rc = reims("create wsm-default --macos tahoe --offline --memory 5G --cpus 4 --ssh-port 2222 --network false");
    if (rc != 0) { fail("macOS couldn't be prepared. Check the internet connection and free space, then try again."); return false; }
    reims("set wsm-default --env REIMS_VGPU_WINDOW=1");
    return true;
}

bool Provisioner::step_boot_recovery() {
    set(ProvState::BootingRecovery, 42, "Starting the macOS installer");
    if (!vm_running() && reims("start wsm-default") != 0) { fail("The macOS installer didn't start."); return false; }
    // Recovery's desktop is a mostly-dark full-screen picture; wait until it has drawn and settled.
    for (int t = 0; t < 600; t += 5) {
        double lit = screen_fraction_nonblack();
        if (lit > 0.02) { Sleep(15000); break; }
        Sleep(5000);
        if (t >= 595) { fail("The macOS installer didn't finish starting within 10 minutes."); return false; }
    }
    if (!open_recovery_terminal()) { fail("WSM couldn't take control of the macOS installer."); return false; }
    return true;
}

bool Provisioner::step_install() {
    auto dump = [this](std::vector<uint8_t>& p, int& w, int& h) { return screen_dump(p, w, h); };
    set(ProvState::PreparingDisk, 46, "Preparing the disk");
    // The system disk is the internal physical disk that holds neither OpenCore nor the installer.
    // If it already carries "Macintosh HD" with the Install app (an interrupted earlier run), keep it.
    guest_shell(
        "if [ -d '/Volumes/Macintosh HD/Applications' ] || [ -d /Volumes/MacintoshHD/Applications ]; then true; else "
        "T=; for d in $(diskutil list internal physical | grep '^/dev/disk' | cut -d' ' -f1); do "
        "diskutil list $d | grep -qE 'OPENCORE|Installer|RECOVERY' || T=$d; done; "
        "[ -n \"$T\" ] && diskutil eraseDisk APFS 'Macintosh HD' GPT $T; fi");
    if (wait_verdict(this, dump, 180, nullptr) != Verdict::Green) { fail("The disk for macOS couldn't be prepared."); return false; }

    // Resolve the verified target: a mounted, writable volume (never a bare directory on the
    // read-only Recovery root, which is what made the old script fail with //Install.XXXX).
    const std::string pick_target =
        "V=; for c in '/Volumes/Macintosh HD' /Volumes/MacintoshHD; do "
        "diskutil info \"$c\" 2>/dev/null | grep -qE '(Volume Read-Only|Read-Only Volume): *No' && V=$c; done; [ -n \"$V\" ]";
    guest_shell(pick_target);
    if (wait_verdict(this, dump, 60, nullptr) != Verdict::Green) { fail("The prepared disk wasn't available to the installer."); return false; }

    set(ProvState::CopyingInstaller, 50, "Copying the installer", "This takes a few minutes");
    guest_shell(pick_target + " && A=$(ls -d \"$V\"/Applications/Install\\ macOS*.app 2>/dev/null | head -1); "
                "if [ -z \"$A\" ]; then L=\"${V}Applications\"; mkdir -p \"$V/Applications\"; ln -sfn \"$V/Applications\" \"$L\"; "
                "CM_BUILD=CM_BUILD installer -pkg /Volumes/Installer/InstallAssistant.pkg -target \"$V\"; rm -f \"$L\"; "
                "A=$(ls -d \"$V\"/Applications/Install\\ macOS*.app | head -1); fi; "
                "[ -f \"$A/Contents/SharedSupport/SharedSupport.dmg\" ] || { mkdir -p \"$A/Contents/SharedSupport\"; "
                "cp /Volumes/Installer/InstallAssistant.pkg \"$A/Contents/SharedSupport/SharedSupport.dmg\"; }; "
                "chmod -R 755 \"$A\" && [ -x \"$A/Contents/Resources/startosinstall\" ]");
    if (wait_verdict(this, dump, 1800, [this](int t) {
            std::lock_guard<std::mutex> l(mu_); snap_.percent = 50 + std::min(8.0, t / 60.0); }) != Verdict::Green) {
        fail("The macOS installer couldn't be copied to the disk."); return false;
    }

    // License acceptance was given explicitly by the user in the setup wizard (recorded in
    // runtime\config\license-acceptance.json) before begin() could be called.
    set(ProvState::Installing, 58, "Installing macOS", "Your PC can be used normally meanwhile");
    guest_shell(pick_target + " && A=$(ls -d \"$V\"/Applications/Install\\ macOS*.app | head -1) && "
                "\"$A/Contents/Resources/startosinstall\" --agreetolicense --volume \"$V\"");
    return true;
}

FirstBootTickResult evaluate_first_boot_tick(FirstBootWaitState& state,
                                             int64_t now_s,
                                             bool vm_up,
                                             uint64_t disk_bytes,
                                             double screen_lit_fraction,
                                             bool screen_checked) {
    constexpr uint64_t kQuietGrowthTolerance = 4ull * 1024 * 1024;
    constexpr uint64_t kMinInstallGrowthBytes = 6ull * 1024 * 1024 * 1024;
    constexpr int64_t kQuietSettleSeconds = 240;
    constexpr int64_t kBlackRestartSeconds = 300;

    if (!state.initialized) {
        state.start_bytes = disk_bytes;
        state.quiet_anchor_bytes = disk_bytes;
        state.quiet_since_s = now_s;
        state.initialized = true;
    }

    const uint64_t grown_bytes = disk_bytes > state.start_bytes ? disk_bytes - state.start_bytes : 0;
    const double grown = static_cast<double>(grown_bytes) / (14.0 * 1024 * 1024 * 1024);
    const double min_pct = std::min(92.0, 58.0 + grown * 34.0);

    if (!vm_up) {
        ++state.qmp_down_ticks;
        state.black_since_s = -1;
        if (state.qmp_down_ticks >= 2) {
            state.qmp_down_ticks = 0;
            state.quiet_anchor_bytes = disk_bytes;
            state.quiet_since_s = now_s;
            return {FirstBootAction::ForceRestartVm, min_pct};
        }
        return {FirstBootAction::StartVm, min_pct};
    }

    state.qmp_down_ticks = 0;
    if (disk_bytes < state.quiet_anchor_bytes || disk_bytes - state.quiet_anchor_bytes >= kQuietGrowthTolerance) {
        state.quiet_anchor_bytes = disk_bytes;
        state.quiet_since_s = now_s;
        state.black_since_s = -1;
    }

    const int64_t quiet_s = now_s - state.quiet_since_s;
    if (grown_bytes > kMinInstallGrowthBytes && quiet_s > kQuietSettleSeconds) {
        if (!screen_checked) {
            return {FirstBootAction::CheckScreen, min_pct};
        }
        if (screen_lit_fraction > 0.05) {
            return {FirstBootAction::Ready, min_pct};
        }
        if (state.black_since_s < 0) {
            state.black_since_s = now_s;
        } else if (now_s - state.black_since_s >= kBlackRestartSeconds) {
            state.black_since_s = -1;
            state.quiet_anchor_bytes = disk_bytes;
            state.quiet_since_s = now_s;
            return {FirstBootAction::ForceRestartVm, min_pct};
        }
    } else {
        state.black_since_s = -1;
    }

    return {FirstBootAction::Wait, min_pct};
}

FirstSignInTick evaluate_first_sign_in_tick(int64_t elapsed_s, int64_t last_button_s) {
    FirstSignInTick tick;
    if (elapsed_s >= kFirstSignInWaitSeconds) {
        tick.give_up = true;
        return tick;
    }
    tick.press_button = elapsed_s >= kFirstSignInButtonFirstSeconds &&
                        elapsed_s - last_button_s >= kFirstSignInButtonRepeatSeconds;
    return tick;
}

bool Provisioner::step_wait_first_boot() {
    // startosinstall prepares, then restarts into the installer, which restarts several more
    // times. Progress is tracked by the disk's growth; completion is the first macOS boot that
    // stays up with the disk quiet.
    const auto t0 = std::chrono::steady_clock::now();
    auto elapsed_s = [&] {
        return std::chrono::duration_cast<std::chrono::seconds>(std::chrono::steady_clock::now() - t0).count();
    };
    FirstBootWaitState st;
    evaluate_first_boot_tick(st, 0, true, disk_bytes(), -1.0, false);

    while (elapsed_s() < 4 * 3600) {
        Sleep(20000);
        const int64_t now_s = elapsed_s();
        const bool up = vm_running();
        const uint64_t now_bytes = disk_bytes();
        auto res = evaluate_first_boot_tick(st, now_s, up, now_bytes, -1.0, false);
        {
            std::lock_guard<std::mutex> l(mu_);
            snap_.percent = std::max(snap_.percent, res.min_percent);
        }

        if (res.action == FirstBootAction::StartVm) {
            log("runtime stopped during install; starting it again");
            if (reims("start " + vm_) == 0) {
                st.qmp_down_ticks = 0;
            } else {
                log("start failed while VM appears down; will force-restart if QMP stays unresponsive");
            }
            continue;
        }
        if (res.action == FirstBootAction::ForceRestartVm) {
            log("VM unresponsive during install; force-restarting " + vm_);
            if (!restart_vm()) log("force-restart failed; continuing to wait");
            continue;
        }
        if (res.action == FirstBootAction::CheckScreen) {
            double lit = screen_fraction_nonblack();
            if (lit >= 0.0 && lit <= 0.05) {
                // macOS Setup Assistant turns off the virtual display after a few minutes of idle.
                log("screen dark after disk settled (lit=" + std::to_string(lit) + "); sending wake key");
                wsm::core::QmpUnixClient(vm_dir_ + "\\qmp.sock").send_key_qcode("shift");
                Sleep(1500);
                lit = screen_fraction_nonblack();
            } else if (lit < 0.0) {
                log("screendump failed during first-boot check");
            }
            auto checked = evaluate_first_boot_tick(st, elapsed_s(), true, now_bytes, lit, true);
            if (checked.action == FirstBootAction::Ready) {
                log("first-boot UI detected (lit=" + std::to_string(lit) + ")");
                return true;
            }
            if (checked.action == FirstBootAction::ForceRestartVm) {
                log("screen stayed dark/unreadable after disk settled; force-restarting " + vm_);
                if (!restart_vm()) log("force-restart failed; continuing to wait");
            }
        }
    }
    fail("Installing macOS took longer than 4 hours and was stopped.");
    return false;
}

// ---------------------------------------------------------------- first-boot setup
//
// After the install, macOS would stop at Setup Assistant with no account WSM can use. The
// fix runs offline, from the installed disk's own Recovery (no installer image needed, so it
// also works after the installer was cleaned up):
//   payload folder on Windows -> QEMU virtual FAT USB stick "WSMPAYLOAD"
//   reboot holding Cmd+R (tapped: OpenCore's KeySupport forgets keys that don't repeat)
//   Terminal via Shift+Cmd+T -> sh wsm-offline-setup.sh -> green/red verdict
//   normal boot -> auto-login -> SSH with the new key proves it.

namespace {

int run_quiet(const std::string& cmdline, DWORD timeout_ms) {
    STARTUPINFOA si{}; si.cb = sizeof(si);
    si.dwFlags = STARTF_USESHOWWINDOW; si.wShowWindow = SW_HIDE;
    PROCESS_INFORMATION pi{};
    std::string cl = cmdline;
    if (!CreateProcessA(nullptr, cl.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi)) return -1;
    if (WaitForSingleObject(pi.hProcess, timeout_ms) != WAIT_OBJECT_0) TerminateProcess(pi.hProcess, 255);
    DWORD code = 255;
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
    return static_cast<int>(code);
}

std::string read_all(const std::string& path) {
    std::ifstream f(path, std::ios::binary);
    return std::string((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
}

// /etc/kcpassword: the auto-login password, NUL-terminated, padded to 12 bytes, XORed with
// Apple's fixed key.
std::string kcpassword(const std::string& pw) {
    static const unsigned char key[] = {0x7D, 0x89, 0x52, 0x23, 0xD2, 0xBC, 0xDD, 0xEA, 0xA3, 0xB9, 0x1F};
    std::string b = pw + '\0';
    while (b.size() % 12) b.push_back('\0');
    for (size_t i = 0; i < b.size(); ++i) b[i] = static_cast<char>(static_cast<unsigned char>(b[i]) ^ key[i % sizeof(key)]);
    return b;
}

} // namespace

std::wstring wide_path(const std::string& s) {
    const int n = MultiByteToWideChar(CP_UTF8, 0, s.c_str(), -1, nullptr, 0);
    if (n <= 1) return {};
    std::wstring w(static_cast<size_t>(n) - 1, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.c_str(), -1, w.data(), n);
    return w;
}

bool restrict_private_file_acl(const std::string& path) {
    // OpenSSH refuses a private key any other account can read, and granting by name is not
    // enough: on a PC whose name equals the account's (ELECTROUNDEAD here), `icacls
    // "ElectroUndead:F"` reads that as the machine's domain, resolves it to "ELECTROUNDEAD\"
    // and ends up with an EMPTY DACL - which means everyone has full control, the opposite of
    // what was asked. The account's SID cannot be misread.
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) return false;
    DWORD size = 0;
    GetTokenInformation(token, TokenUser, nullptr, 0, &size);
    std::vector<uint8_t> buf(size ? size : 1);
    const bool got = size != 0 && GetTokenInformation(token, TokenUser, buf.data(), size, &size);
    CloseHandle(token);
    if (!got) return false;
    auto* user = reinterpret_cast<TOKEN_USER*>(buf.data());

    EXPLICIT_ACCESS_W ea{};
    ea.grfAccessPermissions = GENERIC_ALL;
    ea.grfAccessMode = SET_ACCESS;
    ea.grfInheritance = NO_INHERITANCE;
    ea.Trustee.TrusteeForm = TRUSTEE_IS_SID;
    ea.Trustee.TrusteeType = TRUSTEE_IS_USER;
    ea.Trustee.ptstrName = reinterpret_cast<LPWSTR>(user->User.Sid);

    PACL acl = nullptr;
    if (SetEntriesInAclW(1, &ea, nullptr, &acl) != ERROR_SUCCESS) return false;
    std::wstring wpath = wide_path(path);
    // PROTECTED: drop inherited entries too, so a permissive parent folder can't widen it.
    const DWORD rc = SetNamedSecurityInfoW(wpath.data(), SE_FILE_OBJECT,
                                          DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                                          nullptr, nullptr, acl, nullptr);
    LocalFree(acl);
    if (rc != ERROR_SUCCESS) return false;
    // A drive that stores no ACLs (exFAT) reports success and keeps an empty one, so read the
    // result back instead of trusting the call.
    PACL stored = nullptr;
    PSECURITY_DESCRIPTOR sd = nullptr;
    if (GetNamedSecurityInfoW(wpath.data(), SE_FILE_OBJECT, DACL_SECURITY_INFORMATION,
                              nullptr, nullptr, &stored, nullptr, &sd) != ERROR_SUCCESS) return false;
    ACL_SIZE_INFORMATION si{};
    const bool ok = stored && GetAclInformation(stored, &si, sizeof(si), AclSizeInformation) &&
                    si.AceCount > 0;
    LocalFree(sd);
    return ok;
}

bool Provisioner::make_payload(std::string& dir, std::string& err) {
    const std::string guest = root_ + "\\runtime\\config\\guest";
    const std::string key = guest + "\\id_ed25519", pwfile = guest + "\\password";
    std::error_code ec;
    fs::create_directories(guest, ec);
    // The runtime's SSH key: made once, on this PC, never shipped.
    if (!fs::exists(key, ec)) {
        int rc = run_quiet("\"C:\\Windows\\System32\\OpenSSH\\ssh-keygen.exe\" -q -t ed25519 -N \"\" -C wsm-runtime -f \"" + key + "\"", 60000);
        if (rc != 0 || !fs::exists(key + ".pub", ec)) { err = "Windows' OpenSSH client (ssh-keygen) isn't available."; return false; }
    }
    // OpenSSH refuses a private key other accounts can read.
    if (!restrict_private_file_acl(key)) log("warning: couldn't restrict the SSH key's permissions");
    // The runtime account's password (only for auto-login; WSM itself logs in with the key).
    std::string pw = read_all(pwfile);
    while (!pw.empty() && (pw.back() == '\n' || pw.back() == '\r' || pw.back() == ' ')) pw.pop_back();
    if (pw.empty()) {
        static const char cs[] = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789";
        std::random_device rd;   // MSVC: rand_s, a CSPRNG
        for (int i = 0; i < 20; ++i) pw.push_back(cs[rd() % (sizeof(cs) - 1)]);
        std::ofstream(pwfile, std::ios::binary | std::ios::trunc) << pw;
    }
    restrict_private_file_acl(pwfile);   // the guest's password, same rule as the key
    dir = root_ + "\\cache\\tmp\\wsm-payload";
    fs::remove_all(dir, ec);
    fs::create_directories(dir, ec);
    std::ofstream(dir + "\\authorized_keys", std::ios::binary) << read_all(key + ".pub");
    std::ofstream(dir + "\\password", std::ios::binary) << pw;
    std::string kc = kcpassword(pw);
    std::ofstream(dir + "\\kcpassword", std::ios::binary).write(kc.data(), static_cast<std::streamsize>(kc.size()));
    fs::copy_file(root_ + "\\src\\wsm-guest\\provision\\wsm-offline-setup.sh", dir + "\\wsm-offline-setup.sh",
                  fs::copy_options::overwrite_existing, ec);
    if (ec) { err = "WSM's setup files are missing. Reinstall WSM."; return false; }
    return true;
}

// While setup drives the runtime, nothing else may start it (RuntimeHost checks this file).
Provisioner::SetupLock::SetupLock(const std::string& root) : path_(root + "\\runtime\\config\\setup-running") {
    std::error_code ec;
    fs::create_directories(fs::path(path_).parent_path(), ec);
    std::ofstream(path_) << "setup\n";
}
Provisioner::SetupLock::~SetupLock() { std::error_code ec; fs::remove(path_, ec); }

// Power off, wait until that QEMU is really gone (it holds the SSH port and the disk for a
// moment after the stop), then start; a start that fails is retried.
bool Provisioner::restart_vm() {
    reims("stop " + vm_ + " --force");
    for (int i = 0; i < 30 && vm_running(); ++i) Sleep(1000);
    Sleep(3000);
    for (int t = 0; t < 4; ++t) {
        if (reims("start " + vm_) == 0) return true;
        log("start failed, retrying");
        reims("stop " + vm_ + " --force");
        Sleep(5000);
    }
    return false;
}

bool Provisioner::boot_into_recovery() {
    wsm::core::QmpUnixClient q(vm_dir_ + "\\qmp.sock");
    auto key_events = [&](bool down, std::initializer_list<const char*> keys) {
        std::string ev;
        for (const char* k : keys)
            ev += std::string(ev.empty() ? "" : ",") + "{\"type\":\"key\",\"data\":{\"down\":" + (down ? "true" : "false") +
                  ",\"key\":{\"type\":\"qcode\",\"data\":\"" + k + "\"}}}";
        std::string r;
        q.execute("{\"execute\":\"input-send-event\",\"arguments\":{\"events\":[" + ev + "]}}", r, 1000);
    };
    auto dump = [this](std::vector<uint8_t>& p, int& w, int& h) { return screen_dump(p, w, h); };
    for (int attempt = 0; attempt < 4; ++attempt) {   // the Cmd+R tap misses about half the time
        if (!restart_vm()) return false;
        // QEMU's socket is up within a second; tap Cmd+R through OpenCore's start (25 s).
        for (int i = 0; i < 50; ++i) { std::string r; if (q.execute("{\"execute\":\"query-status\"}", r, 500)) break; Sleep(200); }
        auto t0 = std::chrono::steady_clock::now();
        while (std::chrono::steady_clock::now() - t0 < std::chrono::seconds(25)) {
            key_events(true, {"meta_l", "r"});
            Sleep(40);
            key_events(false, {"r"});
            Sleep(40);
        }
        key_events(false, {"meta_l"});
        // Recovery takes ~60-100 s. Wait until the screen is lit and has stopped changing (the
        // boot progress bar moves; Recovery's options window sits still), then open Terminal by
        // its shortcut. Nothing is typed until a window has visibly appeared, so keystrokes can
        // never land in Recovery's options window (Enter there would start a restore flow).
        auto signature = [&](uint64_t& sig) {
            std::vector<uint8_t> px; int w = 0, h = 0;
            if (!screen_dump(px, w, h)) return false;
            uint64_t s = 1469598103934665603ull; size_t lit = 0, n = 0;
            std::vector<bool> seen(4096, false);
            int colours = 0;
            for (int y = 0; y < h; y += 8)
                for (int x = 0; x < w; x += 8, ++n) {
                    const uint8_t* p = &px[(static_cast<size_t>(y) * w + x) * 3];
                    s = (s ^ (p[0] >> 3) ^ ((p[1] >> 3) << 5) ^ ((p[2] >> 3) << 10)) * 1099511628211ull;
                    if (p[0] + p[1] + p[2] > 60) ++lit;
                    int q = (p[0] >> 4) << 8 | (p[1] >> 4) << 4 | (p[2] >> 4);
                    if (!seen[q]) { seen[q] = true; ++colours; }
                }
            // 0 = not a UI yet: mostly black (Apple logo), or a plain screen (the firmware's grey
            // one right after the Cmd+R start). Recovery has a gradient, a window and icons.
            sig = (n && lit * 20 > n && colours >= 24) ? s : 0;
            return true;
        };
        uint64_t prev = 0;
        int settled = 0;
        bool opened = false;
        for (int t = 0; t < 300 && !opened; t += 5) {
            Sleep(5000);
            uint64_t sig = 0;
            bool got = signature(sig);
            log("recovery wait " + std::to_string(t) + " s: " + (!got ? "no screen" : sig == 0 ? "not a UI yet" : "UI") +
                ", still " + std::to_string(sig != 0 && sig == prev ? settled + 1 : 0));
            if (!got || sig == 0) { settled = 0; prev = 0; continue; }
            settled = (sig == prev) ? settled + 1 : 0;
            prev = sig;
            if (settled < 3) continue;                           // unchanged for 15 s
            for (int tries = 0; tries < 3 && !opened; ++tries) {
                uint64_t before = sig, after = 0;
                q.send_key_qcode("esc");
                Sleep(800);
                q.send_key_combo({"shift", "meta_l", "t"}, 100);
                Sleep(6000);
                signature(after);
                bool term = terminal_visible();
                log(std::string("terminal shortcut: screen ") + (after != before ? "changed" : "unchanged") + ", terminal " + (term ? "seen" : "not seen"));
                if (after != 0 && after != before && term) opened = true;
            }
            if (!opened) { settled = 0; prev = 0; }
        }
        if (opened) {
            Sleep(3000);   // let Terminal finish opening before typing
            // Only Recovery has the payload stick next to a writable Data volume; normal macOS
            // has no root Terminal here at all, so this can't succeed by accident.
            guest_shell("ls /Volumes/*/wsm-offline-setup.sh >/dev/null");
            if (wait_verdict(this, dump, 60, nullptr) == Verdict::Green) return true;
        }
        log("Recovery Terminal not confirmed (attempt " + std::to_string(attempt + 1) + ")");
    }
    return false;
}

std::string ssh_private_key_path(const std::string& root) {
    const std::string key = root + "\\runtime\\config\\guest\\id_ed25519";
    // OpenSSH silently ignores a private key anyone else can read (it only warns), so WSM's
    // sign-in would just fail. A drive without ACLs (exFAT, FAT32) reports success for the ACL
    // call and stores nothing, so prefer a copy on the profile volume, which is NTFS on every
    // Windows install, and refresh it on each call so it follows a key that setup re-made.
    char buf[MAX_PATH] = {};
    const DWORD n = GetEnvironmentVariableA("LOCALAPPDATA", buf, MAX_PATH);
    std::error_code ec;
    if (n == 0 || n >= MAX_PATH || !fs::exists(key, ec)) return key;
    const std::string dir = std::string(buf) + "\\WSM\\ssh";
    const std::string copy = dir + "\\id_ed25519";
    fs::create_directories(dir, ec);
    if (!CopyFileA(key.c_str(), copy.c_str(), FALSE)) return key;
    if (!restrict_private_file_acl(copy)) return key;   // nothing more this code can do
    return copy;
}

std::string Provisioner::ssh_key_path() const { return ssh_private_key_path(root_); }

bool Provisioner::ssh_ok(uint32_t timeout_ms) const {
    std::string cmd = "\"C:\\Windows\\System32\\OpenSSH\\ssh.exe\" -i \"" + ssh_key_path() + "\"" +
                      " -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=NUL -o LogLevel=ERROR"
                      " -o ConnectTimeout=8 -p " + std::to_string(ssh_port_) +
                      // sshd answers before anyone is signed in: ready means WSM's account owns the
                      // desktop (auto-login got past any first-run screen) and sudo needs no password.
                      " wsm@127.0.0.1 \"sudo -n true && [ \\\"$(stat -f %Su /dev/console)\\\" = wsm ]\"";
    return run_quiet(cmd, timeout_ms) == 0;
}

// Apple's first-run screens put their action ("Get Started", "Continue") in a filled blue
// button in the lower half. Click the centre of the largest such area, if there is one.
bool Provisioner::click_blue_button() {
    std::vector<uint8_t> px; int w = 0, h = 0;
    if (!screen_dump(px, w, h)) return false;
    long sx = 0, sy = 0, n = 0;
    for (int y = h / 2; y < h; y += 2)
        for (int x = w / 4; x < w * 3 / 4; x += 2) {
            const uint8_t* p = &px[(static_cast<size_t>(y) * w + x) * 3];
            if (p[2] > 190 && p[0] < 60 && p[1] > 90 && p[1] < 170) { sx += x; sy += y; ++n; }
        }
    if (n < 150) return false;   // nothing button-sized
    int cx = static_cast<int>(sx / n), cy = static_cast<int>(sy / n);
    log("clicking the blue button at " + std::to_string(cx) + "," + std::to_string(cy));
    wsm::core::QmpUnixClient(vm_dir_ + "\\qmp.sock").send_mouse_click(cx * 32767 / w, cy * 32767 / h);
    return true;
}

bool Provisioner::step_first_boot_setup() {
    set(ProvState::FirstBoot, 93, "Setting up macOS for WSM", "Creating the runtime's account");
    if (ssh_ok(30000)) { log("first-boot setup: already reachable"); return true; }
    std::string dir, err;
    if (!make_payload(dir, err)) { fail(err); return false; }

    // The payload as a read-only FAT stick, only for this boot.
    std::string fwd = dir;
    for (auto& c : fwd) if (c == '\\') c = '/';
    reims("stop " + vm_);
    reims("set " + vm_ + " --extra-args \"-drive if=none,id=wsmpayload,driver=vvfat,dir=" + fwd +
          ",fat-type=16,label=WSMPAYLOAD,read-only=on -device usb-storage,bus=xhci.0,drive=wsmpayload,removable=on\"");
    bool ok = boot_into_recovery();
    if (ok) {
        set(ProvState::FirstBoot, 95, "Setting up macOS for WSM", "Account, sign-in and remote access");
        auto dump = [this](std::vector<uint8_t>& p, int& w, int& h) { return screen_dump(p, w, h); };
        guest_shell("P=$(dirname \"$(ls /Volumes/*/wsm-offline-setup.sh | head -1)\") && sh \"$P/wsm-offline-setup.sh\" \"$P\"");
        ok = wait_verdict(this, dump, 300, nullptr) == Verdict::Green;
        if (!ok) err = "macOS couldn't be set up for WSM.";
    } else {
        err = "WSM couldn't start macOS's recovery system to finish the setup.";
    }
    // Shut Recovery down from the inside, so what the script wrote is on the disk (a forced
    // power-off right after it lost the new key and auto-login), then a normal start without
    // the stick (RuntimeHost adds WSM's own options later).
    if (ok) {
        // macOS's sync only queues the writes; give them time, then let QEMU flush its image
        // (stop) and exit cleanly (quit). Killing QEMU loses the qcow2 index entries it still
        // holds in memory, and with them everything the script wrote.
        guest_shell("sync; sync");
        Sleep(10000);
        wsm::core::QmpUnixClient q(vm_dir_ + "\\qmp.sock");
        std::string r;
        q.execute("{\"execute\":\"stop\"}", r, 30000);
        q.execute("{\"execute\":\"quit\"}", r, 30000);
        for (int i = 0; i < 60 && vm_running(); ++i) Sleep(1000);
    }
    reims("stop " + vm_ + " --force");   // only if it's somehow still there
    reims("set " + vm_ + " --extra-args \"\"");
    std::error_code ec;
    fs::remove_all(dir, ec);   // holds the password in clear text
    if (!ok) { fail(err); return false; }

    set(ProvState::FirstBoot, 96, "Starting macOS", "First sign-in");
    // sshd lives in the guest, and the only way in is QEMU's user-mode forward of
    // 127.0.0.1:<ssh_port> to the guest's port 22. That forward exists only while the runtime's
    // network is on, and the install deliberately runs with it off (`create --network false`),
    // so it has to come back before the wait below: otherwise every install timed out after
    // 20 minutes with "WSM couldn't sign in to it" while nothing was even listening.
    reims("set " + vm_ + " --network true");
    if (!restart_vm()) { fail("macOS didn't start after setup."); return false; }
    // Signed in when WSM's key works (and sudo needs no password). Apple's first-run screen may
    // still want one "Get Started" click; press it when it shows.
    int64_t last_button_s = -1000;
    for (int64_t t = 0;; t += 20) {
        if (ssh_ok(20000)) { log("first-boot setup: runtime reachable after " + std::to_string(t) + " s"); return true; }
        const FirstSignInTick tick = evaluate_first_sign_in_tick(t, last_button_s);
        if (tick.give_up) break;
        if (tick.press_button && click_blue_button()) last_button_s = t;
        Sleep(20000);
    }
    fail("macOS started, but WSM couldn't sign in to it.");
    return false;
}

bool Provisioner::repair_first_boot(const std::string& vm, int ssh_port, std::string& err) {
    if (running_.exchange(true)) { err = "Setup is already running."; return false; }
    vm_ = vm;
    ssh_port_ = ssh_port;
    vm_dir_ = root_ + "\\runtime\\reims-ctl\\vms\\" + vm;
    { std::lock_guard<std::mutex> l(mu_); snap_ = {}; }
    if (worker_.joinable()) worker_.join();
    worker_ = std::thread([this] {
        SetupLock lock(root_);
        if (step_first_boot_setup()) {
            // The main runtime, not yet marked ready (a reset or a just-installed macOS): finish
            // exactly like setup does.
            if (vm_ == "wsm-default" && !fs::exists(root_ + "\\runtime\\config\\runtime-ready.json")) step_finish();
            else set(ProvState::Ready, 100, "macOS is set up for WSM");
        }
        vm_ = "wsm-default";
        ssh_port_ = 2222;
        vm_dir_ = root_ + "\\runtime\\reims-ctl\\vms\\wsm-default";
        running_ = false;
    });
    return true;
}

bool Provisioner::step_finish() {
    set(ProvState::Finishing, 94, "Finishing up");
    reims("eject wsm-default");
    reims("set wsm-default --network true");
    // The install ran with macOS's screen in a window (REIMS_VGPU_WINDOW=1). From now on macOS is
    // never shown: no window at all, so no Apple logo or progress bar at boot.
    reims("set wsm-default --env REIMS_VGPU_WINDOW=0");
    fs::create_directories(root_ + "\\runtime\\config");
    std::ofstream(root_ + "\\runtime\\config\\runtime-ready.json") << "{\"runtime\":\"full\",\"vm\":\"wsm-default\"}\n";
    set(ProvState::Ready, 100, "macOS is ready");
    return true;
}

// ---------------------------------------------------------------- driver

bool Provisioner::begin(bool license_accepted, std::string& err) {
    if (!license_accepted) { err = "Apple's license must be accepted before macOS can be installed."; return false; }
    if (running_.exchange(true)) { err = "Setup is already running."; return false; }
    fs::create_directories(root_ + "\\runtime\\config");
    SYSTEMTIME st; GetLocalTime(&st);
    char ts[40]; snprintf(ts, sizeof(ts), "%04d-%02d-%02dT%02d:%02d:%02d", st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);
    std::ofstream(root_ + "\\runtime\\config\\license-acceptance.json")
        << "{\"license\":\"Apple macOS Software License Agreement\",\"accepted\":true,\"accepted_at\":\"" << ts
        << "\",\"accepted_via\":\"Install in WSM setup, with the license notice and link shown above it\"}\n";
    { std::lock_guard<std::mutex> l(mu_); snap_ = {}; }
    if (worker_.joinable()) worker_.join();
    worker_ = std::thread([this] { SetupLock lock(root_); run(); running_ = false; });
    return true;
}

void Provisioner::run() {
    set(ProvState::Preparing, 1, "Checking this PC");
    if (!fs::exists(reims_ctl_)) { fail("WSM's runtime components are missing. Reinstall WSM."); return; }
    const auto whpx = wsm::core::probe_whpx(true);
    if (!whpx.hypervisor_present || !whpx.partition_create_verified) {
        log("WHPX preflight failed: " + whpx.error_detail);
        fail("Windows Hypervisor Platform is not available. Turn it on in Windows Features and restart Windows. If the problem remains, check that hardware virtualization is enabled in BIOS/UEFI and the Windows hypervisor can start.");
        return;
    }
    if (!step_create_runtime()) return;
    if (!step_boot_recovery()) return;
    if (!step_install()) return;
    if (!step_wait_first_boot()) return;
    if (!step_first_boot_setup()) return;
    step_finish();
}

} // namespace wsm::runtime
