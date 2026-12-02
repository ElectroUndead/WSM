#pragma once
#include <cstdint>
#include <string>
#include <utility>
#include <vector>

namespace wsm::core {

struct QmpKeySpec {
    bool shift = false;
    const char* qcode = nullptr;
};

// Maps a printable ASCII byte (plus '\n', '\t') to a QEMU QKeyCode and Shift requirement.
bool ascii_to_qmp_key(char c, QmpKeySpec& out);

// Builds an input-send-event QMP command from (qcode, down) pairs.
std::string build_input_key_event_cmd(const std::vector<std::pair<std::string, bool>>& events);

// A P6 PPM in memory (QEMU screendumps): pixels point into the buffer that was parsed.
struct PpmView {
    const uint8_t* pixels = nullptr;
    size_t pixel_bytes = 0;
    int width = 0, height = 0;
};

// Parses a binary P6 PPM header (tolerating '#' comments) and locates its pixels.
bool parse_ppm_p6(const uint8_t* data, size_t len, PpmView& out);
bool parse_ppm_p6(const std::vector<uint8_t>& buf, PpmView& out);

// Native Windows Winsock AF_UNIX QMP client for reims-ctl / QEMU unix: sockets.
// Enables headless screendump capture, input-send-event injection, and VM control
// directly inside WSM Manager without opening a separate Reims or QEMU window.
class QmpUnixClient {
public:
    // Empty = the default runtime's socket under the WSM root.
    explicit QmpUnixClient(std::string socket_path = {});

    bool execute(const std::string& json_cmd, std::string& response, uint32_t timeout_ms = 3000) const;
    bool capture_screendump_ppm(const std::string& out_ppm_path, std::string& err) const;
    bool send_mouse_click(int32_t abs_x_32k, int32_t abs_y_32k, const std::string& button = "left") const;
    bool send_key_qcode(const std::string& qcode) const;
    bool send_key_combo(const std::vector<std::string>& qcodes, uint32_t hold_ms = 30) const;
    bool type_ascii_text(const std::string& text, uint32_t hold_ms = 20, uint32_t gap_ms = 45) const;

private:
    std::string socket_path_;
};

// One QMP connection kept open for many commands (QmpUnixClient pays a connect, the greeting
// and qmp_capabilities on every command, which put that handshake into every keystroke and
// every frame). QEMU serves one client per QMP socket, so a session needs a socket of its own
// (RuntimeHost gives the runtime wsm-in.sock and wsm-cap.sock); when that socket isn't there
// it falls back to a per-command QmpUnixClient on the shared one. Thread-safe.
class QmpSession {
public:
    QmpSession(std::string own_socket, std::string fallback_socket = {});
    ~QmpSession();
    QmpSession(const QmpSession&) = delete;
    QmpSession& operator=(const QmpSession&) = delete;

    bool execute(const std::string& json_cmd, std::string& response, uint32_t timeout_ms = 3000);
    bool capture_screendump_ppm(const std::string& out_ppm_path, std::string& err);
    // Same screendump, but QEMU writes it into a Windows named pipe instead of a file: no disk
    // write, no fsync and no re-read, which took ~7 ms of every 1080p frame and ~18 ms of every
    // 3440x1440 one. `buf` receives the raw P6 PPM (reused across calls), so its pixel bytes can
    // be cropped straight from memory. Blocking; fails (and the caller falls back) if the runtime
    // cannot open the pipe, e.g. an old QEMU without pipe support.
    bool capture_screendump_pipe(std::vector<uint8_t>& buf, std::string& err, uint32_t timeout_ms = 5000);
    void close();

private:
    bool connect_locked(uint32_t timeout_ms);
    bool read_line_locked(std::string& line);
    std::string own_, fallback_;
    uintptr_t sock_ = ~static_cast<uintptr_t>(0);
    std::string buf_;
    int64_t retry_after_ms_ = 0;
    void* mu_ = nullptr;   // std::mutex, kept out of this header
};

// Converts a binary P6 PPM screendump into a 24-bit BMP buffer for zero-dependency HTTP streaming to WSM Manager
bool ppm_file_to_bmp_bytes(const std::string& ppm_path, std::vector<uint8_t>& out_bmp);

} // namespace wsm::core
