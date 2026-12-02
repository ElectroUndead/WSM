#pragma once
// WindowStreamer — puts each macOS app window on the Windows desktop as its own window.
//
// macOS runs as a hidden runtime. Nothing is compiled or installed inside it for this:
//   - Window list: one long-lived SSH session runs a small JXA script in the runtime that
//     reports on-screen app windows (CGWindowListCopyWindowInfo: bounds need no TCC grant).
//   - Pixels: the runtime's framebuffer is read over QMP (screendump) and each window's
//     rectangle is cropped out and presented in its own DirectComposition window.
//   - Input: Windows mouse/keyboard events on those windows are mapped back to runtime
//     screen coordinates and injected over QMP (input-send-event), so the app receives them
//     as normal HID input. Windows Ctrl is sent as Command, so Ctrl+C/V/S work as expected.
// Limits (honest): frame rate is bounded by screendump (~5-10 fps); windows that overlap
// inside the runtime show whatever is on top there; the macOS menu bar is not mirrored yet.
#include "wsm/compositor.hpp"
#include "wsm/protocol.hpp"

#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <functional>
#include <map>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace wsm::runtime {

class WindowStreamer {
public:
    WindowStreamer(compositor::RootlessCompositor& compositor, std::string wsm_root);
    ~WindowStreamer();

    void start();
    void stop();

    // Returns true when the event belonged to a streamed window (and was forwarded).
    bool on_mouse_move(const proto::InputMouseMoveEvent& ev);
    bool on_mouse_button(const proto::InputMouseButtonEvent& ev);
    bool on_scroll(const proto::InputScrollEvent& ev);
    bool on_key(const proto::InputKeyEvent& ev);
    void debug_key(const std::string& qcode);   // diagnostics: a key press through the real input path
    bool on_window_action(const proto::WindowActionEvent& ev);
    // Empty title-bar area (uniform pixels near the top) drags natively on Windows.
    int hit_caption(uint64_t window_id, int x, int y);

    // Opens an app inside the runtime by bundle identifier (falls back to a path/name).
    bool launch_app(const std::string& bundle_id_or_path, std::string& err);
    // Runs a shell command inside the runtime as the runtime user. Returns exit code.
    int guest_exec(const std::string& command, std::string* out = nullptr, uint32_t timeout_ms = 60000,
                   const std::function<void(const std::string&)>& on_line = {}) const;
    // Runs a short command over the persistent shell session (fast path). Returns exit code.
    int quick(const std::string& command, std::string* out = nullptr, uint32_t timeout_ms = 15000,
              bool counts_as_activity = true);
    // Copies a file into / out of the runtime user's home (remote paths relative to $HOME).
    bool copy_to_guest(const std::string& local, const std::string& remote_rel) const;
    bool copy_from_guest(const std::string& remote, const std::string& local) const;
    // Shared clipboard (text). on_guest_clipboard is called when a Mac app copies text;
    // set_guest_clipboard puts Windows' clipboard text on the Mac pasteboard.
    void set_on_guest_clipboard(std::function<void(const std::string&)> f) { on_guest_clipboard_ = std::move(f); }
    void set_guest_clipboard(const std::string& text);
    // The Windows drives in macOS at ~/Windows (WebDavServer's URL); mounted each time the runtime
    // comes up, unmounted when switched off. Safe to call any time.
    void set_share(const std::string& url, bool on);
    void mount_share();
    // Reconnects the window watcher now (after the runtime resumes).
    void kick();

    bool watching() const noexcept { return watching_.load(); }
    bool setup_active() const noexcept { return setup_active_.load(); }
    bool setup_needs_attention() const noexcept { return setup_needs_attention_.load(); }
    // Monotonic ms (steady_clock) of the last command, copy or input sent to the runtime.
    int64_t last_activity_ms() const noexcept { return last_activity_ms_.load(); }
    size_t window_count() const;
    std::string debug_json() const;   // runtime windows as the streamer sees them (diagnostics)
    bool debug_dump_frame(uint32_t wid, const std::string& path);  // last presented frame, .bmp
    uint64_t frames_presented() const noexcept { return frames_.load(); }

    static constexpr uint64_t kIdBase = 1ull << 40;
    // QEMU's VNC server for the runtime's screen (localhost only): -vnc 127.0.0.1:15
    static constexpr uint16_t kVncPort = 5915;
    bool vnc_live() const noexcept { return vnc_live_.load(); }

private:
    struct GuestWin {
        uint32_t wid = 0;
        uint32_t pid = 0;
        int layer = 0;
        int x = 0, y = 0, w = 0, h = 0;     // runtime screen points
        std::string owner, bundle;
        uint64_t last_hash = 0;
        int64_t changed_ms = 0;   // last geometry change in the runtime
        int z = 0;                // stacking order in the runtime (higher = in front)
        int min_x = 49, min_y = 26;   // macOS minimize ("yellow") button centre, client px
        int zoom_x = 72, zoom_y = 26; // zoom ("green") button centre
        bool created = false;
        int missing = 0;
        int covered_rects = -1;   // diagnostics: rects masked in its last rendered frame          // consecutive window lists without it (activation blips)
    };

    void watch_loop();
    void setup_assistant_loop();
    void capture_loop();
    void vnc_loop();
    void input_loop();
    void apply_window_list(const std::string& line);
    void sync_host_window(GuestWin& g);
    bool lookup(uint64_t host_id, GuestWin& out) const;
    void queue_events(const std::string& events_json);
    void queue_abs(int gx, int gy);
    std::string ssh_base() const;
    int scp(const std::string& from, const std::string& to, uint32_t timeout_ms) const;

    compositor::RootlessCompositor& compositor_;
    std::string root_;
    std::string ppm_path_;

    std::atomic<bool> running_{false};
    std::atomic<bool> watching_{false};
    std::atomic<bool> setup_active_{false};
    std::atomic<bool> setup_detection_known_{false};
    std::atomic<bool> setup_needs_attention_{false};
    std::atomic<uint64_t> frames_{0};
    std::atomic<int64_t> last_input_ms_{0};
    // Diagnostics (ms): last screendump's duration, and input -> first presented change.
    std::atomic<int64_t> diag_dump_ms_{0}, diag_lat_ms_{0}, diag_cycle_ms_{0};
    std::atomic<uint64_t> diag_caps_{0};          // screendumps taken (pipe or file)
    std::atomic<bool> pipe_used_{false};          // the last screendump went through a named pipe
    std::atomic<bool> diag_wait_{false};
public:
    std::string latency_json() const {
        return "{\"dump_ms\":" + std::to_string(diag_dump_ms_.load()) +
               ",\"input_to_frame_ms\":" + std::to_string(diag_lat_ms_.load()) +
               ",\"cycle_ms\":" + std::to_string(diag_cycle_ms_.load()) +
               ",\"captures\":" + std::to_string(diag_caps_.load()) +
               ",\"pipe\":" + (pipe_used_.load() ? "true" : "false") + "}";
    }
private:
    mutable std::atomic<int64_t> last_activity_ms_{0};

    mutable std::mutex mu_;
    std::map<uint32_t, GuestWin> wins_;
    std::map<uint32_t, std::pair<int, int>> pid_offset_;  // host = runtime + offset
    std::map<uint32_t, int64_t> pid_empty_since_;         // app lost its last window at
    std::atomic<bool> kick_watch_{false};
    std::atomic<int64_t> stack_changed_ms_{0};   // last change of which windows are where in the stack
    std::string stack_sig_;                       // (guarded by mu_)
    std::string trim_report_;   // last output of the runtime profile script
    // Once, after setup: macOS is up and answering, so the installer is no longer needed.
    // Deletes its leftovers inside macOS and the installer images on Windows (~19 GB).
    void post_setup_cleanup();
    // Instant start: recently used apps are read into macOS's memory, and the most recent one
    // is started hidden, so opening it only has to show a window that already exists.
    void prewarm_apps();
    void remember_recent(const std::string& bundle_id);
    std::mutex recent_mu_;
    std::string hidden_bundle_;        // started hidden by prewarm_apps; its windows stay
    int64_t hidden_until_ms_ = 0;      // off Windows until the user opens it (guarded by mu_)
    std::function<void(const std::string&)> on_guest_clipboard_;
    std::mutex share_mu_;
    std::string share_url_;
    bool share_on_ = false;
    std::mutex clip_mu_;
    std::string last_clip_;
    std::mutex sh_mu_;
    void* sh_proc_ = nullptr;   // persistent ssh + zsh -s
    void* sh_in_ = nullptr;
    void* sh_out_ = nullptr;
    std::atomic<int64_t> last_raise_ms_{0};
    std::atomic<uint32_t> last_raise_pid_{0};
    int screen_w_ = 1920, screen_h_ = 1080;               // runtime screen, points

    struct Frame { int w = 0, h = 0; std::vector<uint8_t> px; };
    std::mutex frame_mu_;
    std::map<uint32_t, Frame> frames_by_win_;   // last presented pixels (BGRA) per window

    // VNC framebuffer (BGRX) and the area changed since the capture loop last looked.
    std::atomic<bool> vnc_live_{false};
    uintptr_t vnc_sock_ = static_cast<uintptr_t>(~0ULL);
    std::mutex fb_mu_;
    // Writes to the VNC socket come from two threads (update requests, input pokes).
    std::mutex vnc_write_mu_;
    std::vector<uint8_t> fb_;
    int fb_w_ = 0, fb_h_ = 0;
    int dirty_x0_ = 0x7fffffff, dirty_y0_ = 0x7fffffff, dirty_x1_ = 0, dirty_y1_ = 0;
    std::thread vnc_thread_;

    std::mutex cap_mu_;
    std::condition_variable cap_cv_;
    std::atomic<bool> cap_kick_{false};

    std::mutex in_mu_;
    std::condition_variable in_cv_;
    std::deque<std::string> in_q_;

    void* watch_proc_ = nullptr;  // HANDLE of the ssh process
    std::thread watch_thread_, capture_thread_, input_thread_, setup_thread_;
};

} // namespace wsm::runtime
