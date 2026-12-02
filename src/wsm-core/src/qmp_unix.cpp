#include "wsm/qmp_unix.hpp"
#include "wsm/paths.hpp"

#include <winsock2.h>
#include <afunix.h>
#include <windows.h>

#include <chrono>
#include <atomic>
#include <cstring>
#include <mutex>
#include <fstream>
#include <sstream>
#include <thread>

#pragma comment(lib, "ws2_32.lib")

namespace wsm::core {

namespace {

class QmpUnixConn {
public:
    QmpUnixConn() = default;
    ~QmpUnixConn() { close(); }
    QmpUnixConn(const QmpUnixConn&) = delete;
    QmpUnixConn& operator=(const QmpUnixConn&) = delete;

    bool open(const std::string& socket_path, uint32_t timeout_ms) {
        WSADATA wsa{};
        if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) return false;
        wsa_started_ = true;

        // SSH children inherit handles while these connections are open. An inherited socket
        // keeps QEMU's single-client monitor occupied even after this process closes it.
        sock_ = WSASocketW(AF_UNIX, SOCK_STREAM, 0, nullptr, 0,
                          WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT);
        if (sock_ == INVALID_SOCKET) {
            close();
            return false;
        }

        DWORD to = timeout_ms;
        setsockopt(sock_, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&to), sizeof(to));
        setsockopt(sock_, SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<const char*>(&to), sizeof(to));

        SOCKADDR_UN addr{};
        addr.sun_family = AF_UNIX;
        if (socket_path.size() >= sizeof(addr.sun_path)) {
            close();
            return false;
        }
        std::memcpy(addr.sun_path, socket_path.c_str(), socket_path.size() + 1);

        if (connect(sock_, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) {
            close();
            return false;
        }

        std::string line;
        if (!read_line(line)) { // QMP greeting
            close();
            return false;
        }

        std::string resp;
        if (!command("{\"execute\":\"qmp_capabilities\"}", resp)) {
            close();
            return false;
        }
        return true;
    }

    bool command(const std::string& json_cmd, std::string& response) {
        if (sock_ == INVALID_SOCKET) return false;
        std::string payload = json_cmd + "\n";
        if (send(sock_, payload.c_str(), static_cast<int>(payload.size()), 0) <= 0) return false;

        std::string line;
        for (int i = 0; i < 16; ++i) {
            if (!read_line(line)) return false;
            if (line.find("\"return\"") != std::string::npos || line.find("\"error\"") != std::string::npos) {
                response = line;
                return line.find("\"return\"") != std::string::npos;
            }
        }
        return false;
    }

    void close() {
        if (sock_ != INVALID_SOCKET) {
            closesocket(sock_);
            sock_ = INVALID_SOCKET;
        }
        if (wsa_started_) {
            WSACleanup();
            wsa_started_ = false;
        }
    }

private:
    bool read_line(std::string& line) {
        line.clear();
        char ch = 0;
        while (recv(sock_, &ch, 1, 0) == 1) {
            if (ch == '\n') return true;
            if (ch != '\r') line.push_back(ch);
            if (line.size() > 65536) break;
        }
        return !line.empty();
    }

    SOCKET sock_ = INVALID_SOCKET;
    bool wsa_started_ = false;
};

} // namespace

bool ascii_to_qmp_key(char c, QmpKeySpec& out) {
    static constexpr const char* kLetters[26] = {
        "a", "b", "c", "d", "e", "f", "g", "h", "i", "j", "k", "l", "m",
        "n", "o", "p", "q", "r", "s", "t", "u", "v", "w", "x", "y", "z"
    };
    static constexpr const char* kDigits[10] = {
        "0", "1", "2", "3", "4", "5", "6", "7", "8", "9"
    };
    if (c >= 'a' && c <= 'z') { out = {false, kLetters[c - 'a']}; return true; }
    if (c >= 'A' && c <= 'Z') { out = {true,  kLetters[c - 'A']}; return true; }
    if (c >= '0' && c <= '9') { out = {false, kDigits[c - '0']};  return true; }
    switch (c) {
        case ' ':  out = {false, "spc"}; return true;
        case '-':  out = {false, "minus"}; return true;
        case '_':  out = {true,  "minus"}; return true;
        case '=':  out = {false, "equal"}; return true;
        case '+':  out = {true,  "equal"}; return true;
        case '/':  out = {false, "slash"}; return true;
        case '?':  out = {true,  "slash"}; return true;
        case '\\': out = {false, "backslash"}; return true;
        case '|':  out = {true,  "backslash"}; return true;
        case '.':  out = {false, "dot"}; return true;
        case '>':  out = {true,  "dot"}; return true;
        case ',':  out = {false, "comma"}; return true;
        case '<':  out = {true,  "comma"}; return true;
        case ';':  out = {false, "semicolon"}; return true;
        case ':':  out = {true,  "semicolon"}; return true;
        case '\'': out = {false, "apostrophe"}; return true;
        case '"':  out = {true,  "apostrophe"}; return true;
        case '\n': out = {false, "ret"}; return true;
        case '\t': out = {false, "tab"}; return true;
        case '!':  out = {true,  "1"}; return true;
        case '@':  out = {true,  "2"}; return true;
        case '#':  out = {true,  "3"}; return true;
        case '$':  out = {true,  "4"}; return true;
        case '%':  out = {true,  "5"}; return true;
        case '^':  out = {true,  "6"}; return true;
        case '&':  out = {true,  "7"}; return true;
        case '*':  out = {true,  "8"}; return true;
        case '(':  out = {true,  "9"}; return true;
        case ')':  out = {true,  "0"}; return true;
        case '[':  out = {false, "bracket_left"}; return true;
        case '{':  out = {true,  "bracket_left"}; return true;
        case ']':  out = {false, "bracket_right"}; return true;
        case '}':  out = {true,  "bracket_right"}; return true;
        case '`':  out = {false, "grave_accent"}; return true;
        case '~':  out = {true,  "grave_accent"}; return true;
        default:   return false;
    }
}

std::string build_input_key_event_cmd(const std::vector<std::pair<std::string, bool>>& events) {
    std::string cmd = "{\"execute\":\"input-send-event\",\"arguments\":{\"events\":[";
    for (size_t i = 0; i < events.size(); ++i) {
        if (i > 0) cmd += ',';
        cmd += "{\"type\":\"key\",\"data\":{\"down\":";
        cmd += (events[i].second ? "true" : "false");
        cmd += ",\"key\":{\"type\":\"qcode\",\"data\":\"" + events[i].first + "\"}}}";
    }
    cmd += "]}}";
    return cmd;
}

QmpUnixClient::QmpUnixClient(std::string socket_path) : socket_path_(std::move(socket_path)) {
    if (socket_path_.empty()) {
        // WSM_QMP_SOCKET (dev aid): drive another VM, e.g. a test copy, with the same tools.
        char env[MAX_PATH] = {};
        DWORD n = GetEnvironmentVariableA("WSM_QMP_SOCKET", env, MAX_PATH);
        socket_path_ = (n > 0 && n < MAX_PATH) ? std::string(env, n)
                                               : resolve_wsm_root() + "\\runtime\\reims-ctl\\vms\\wsm-default\\qmp.sock";
    }
}

bool QmpUnixClient::execute(const std::string& json_cmd, std::string& response, uint32_t timeout_ms) const {
    QmpUnixConn conn;
    if (!conn.open(socket_path_, timeout_ms)) return false;
    return conn.command(json_cmd, response);
}

bool QmpUnixClient::capture_screendump_ppm(const std::string& out_ppm_path, std::string& err) const {
    std::string escaped;
    for (char c : out_ppm_path) {
        if (c == '\\') escaped += "/";
        else escaped.push_back(c);
    }
    std::string resp;
    std::string cmd = "{\"execute\":\"screendump\",\"arguments\":{\"filename\":\"" + escaped + "\",\"device\":\"gfx\",\"head\":0,\"format\":\"ppm\"}}";
    if (!execute(cmd, resp, 5000)) {
        err = resp.empty() ? "QMP AF_UNIX screendump failed" : resp;
        return false;
    }
    return true;
}

bool QmpUnixClient::send_mouse_click(int32_t abs_x_32k, int32_t abs_y_32k, const std::string& button) const {
    QmpUnixConn conn;
    if (!conn.open(socket_path_, 2000)) return false;
    std::string resp;
    // Nudge slightly before landing on the target so macOS WindowServer always sees a fresh
    // mouseMoved / hover event even when retrying a click at the exact same coordinates.
    const int32_t pre_x = abs_x_32k >= 64 ? abs_x_32k - 64 : abs_x_32k + 64;
    std::ostringstream pre_cmd, move_cmd;
    pre_cmd << "{\"execute\":\"input-send-event\",\"arguments\":{\"device\":\"gfx\",\"head\":0,\"events\":["
            << "{\"type\":\"abs\",\"data\":{\"axis\":\"x\",\"value\":" << pre_x << "}},"
            << "{\"type\":\"abs\",\"data\":{\"axis\":\"y\",\"value\":" << abs_y_32k << "}}"
            << "]}}";
    conn.command(pre_cmd.str(), resp);
    Sleep(30);
    move_cmd << "{\"execute\":\"input-send-event\",\"arguments\":{\"device\":\"gfx\",\"head\":0,\"events\":["
             << "{\"type\":\"abs\",\"data\":{\"axis\":\"x\",\"value\":" << abs_x_32k << "}},"
             << "{\"type\":\"abs\",\"data\":{\"axis\":\"y\",\"value\":" << abs_y_32k << "}}"
             << "]}}";
    if (!conn.command(move_cmd.str(), resp)) return false;
    // Give QEMU usb-tablet (10 ms HID poll) and macOS WindowServer time to settle pointer focus
    // before pressing the button, and hold long enough not to be dropped under first-login load.
    Sleep(80);

    std::string down = "{\"execute\":\"input-send-event\",\"arguments\":{\"events\":[{\"type\":\"btn\",\"data\":{\"down\":true,\"button\":\"" + button + "\"}}]}}";
    std::string up   = "{\"execute\":\"input-send-event\",\"arguments\":{\"events\":[{\"type\":\"btn\",\"data\":{\"down\":false,\"button\":\"" + button + "\"}}]}}";
    if (!conn.command(down, resp)) return false;
    Sleep(80);
    if (conn.command(up, resp)) return true;
    conn.command(up, resp); // best effort: avoid stuck mouse button
    return false;
}

bool QmpUnixClient::send_key_qcode(const std::string& qcode) const {
    return send_key_combo({qcode}, 30);
}

bool QmpUnixClient::send_key_combo(const std::vector<std::string>& qcodes, uint32_t hold_ms) const {
    if (qcodes.empty()) return true;
    QmpUnixConn conn;
    if (!conn.open(socket_path_, 2000)) return false;

    std::vector<std::pair<std::string, bool>> down_ev, up_ev;
    down_ev.reserve(qcodes.size());
    up_ev.reserve(qcodes.size());
    for (const auto& q : qcodes) down_ev.emplace_back(q, true);
    for (auto it = qcodes.rbegin(); it != qcodes.rend(); ++it) up_ev.emplace_back(*it, false);

    std::string resp;
    if (!conn.command(build_input_key_event_cmd(down_ev), resp)) {
        conn.command(build_input_key_event_cmd(up_ev), resp);
        return false;
    }
    if (hold_ms > 0) Sleep(hold_ms);
    if (conn.command(build_input_key_event_cmd(up_ev), resp)) return true;
    conn.command(build_input_key_event_cmd(up_ev), resp); // best effort: avoid stuck modifiers
    return false;
}

bool QmpUnixClient::type_ascii_text(const std::string& text, uint32_t hold_ms, uint32_t gap_ms) const {
    if (text.empty()) return true;
    QmpUnixConn conn;
    if (!conn.open(socket_path_, 2000)) return false;

    std::string resp;
    auto send_single = [&](const std::string& qcode, bool down) -> bool {
        return conn.command(build_input_key_event_cmd({{qcode, down}}), resp);
    };

    // Release any modifier left stuck by an earlier shortcut or failed typing attempt.
    if (!conn.command(build_input_key_event_cmd({
            {"shift", false}, {"shift_r", false},
            {"ctrl", false}, {"ctrl_r", false},
            {"meta_l", false}, {"meta_r", false}}), resp)) {
        return false;
    }
    if (hold_ms > 0) Sleep(15);

    // Use explicit input-send-event down/up over one connection (rather than send-key's
    // async hold-time timer) and pace below usb-kbd's 10 ms HID poll interval so its
    // 16-entry queue never overflows and drops key-up / shift-up events under WHPX jitter.
    bool shift_held = false;
    for (char c : text) {
        QmpKeySpec spec{};
        if (!ascii_to_qmp_key(c, spec)) {
            if (shift_held) send_single("shift", false);
            return false;
        }
        if (spec.shift != shift_held) {
            if (!send_single("shift", spec.shift)) {
                send_single("shift", false);
                return false;
            }
            shift_held = spec.shift;
            if (hold_ms > 0) Sleep(hold_ms);
        }
        if (!send_single(spec.qcode, true)) {
            send_single(spec.qcode, false);
            if (shift_held) send_single("shift", false);
            return false;
        }
        if (hold_ms > 0) Sleep(hold_ms);
        if (!send_single(spec.qcode, false)) {
            send_single(spec.qcode, false);
            if (shift_held) send_single("shift", false);
            return false;
        }
        if (gap_ms > 0) Sleep(gap_ms);
    }
    if (shift_held) {
        if (!send_single("shift", false)) { send_single("shift", false); return false; }
        if (gap_ms > 0) Sleep(gap_ms);
    }
    return true;
}

namespace {
// PPM header tokens are separated by any whitespace and may carry '#' comments.
size_t ppm_token(const uint8_t* data, size_t len, size_t p, long& value) {
    for (;;) {
        while (p < len && (data[p] == ' ' || data[p] == '\t' || data[p] == '\r' || data[p] == '\n')) ++p;
        if (p < len && data[p] == '#') {
            while (p < len && data[p] != '\n') ++p;
            continue;
        }
        break;
    }
    if (p >= len || data[p] < '0' || data[p] > '9') return p;
    long acc = 0;
    while (p < len && data[p] >= '0' && data[p] <= '9') {
        acc = acc * 10 + (data[p] - '0');
        if (acc > 100000) return p;   // not a resolution; stop before it overflows
        ++p;
    }
    value = acc;
    return p;
}
} // namespace

bool parse_ppm_p6(const uint8_t* data, size_t len, PpmView& out) {
    out = {};
    if (data == nullptr || len < 8) return false;
    if (data[0] != 'P' || data[1] != '6') return false;
    const uint8_t sep = data[2];
    if (sep != ' ' && sep != '\t' && sep != '\r' && sep != '\n') return false;
    size_t p = 3;
    long w = 0, h = 0, maxval = 0;
    p = ppm_token(data, len, p, w);
    p = ppm_token(data, len, p, h);
    p = ppm_token(data, len, p, maxval);
    if (w <= 0 || h <= 0 || maxval <= 0 || maxval > 255) return false;
    // Exactly one whitespace byte separates the header from the pixels (it can be 0x20/0x0a,
    // which is also a valid first pixel value, so only one is consumed).
    if (p >= len) return false;
    const uint8_t end = data[p];
    if (end != ' ' && end != '\t' && end != '\r' && end != '\n') return false;
    ++p;
    const size_t need = static_cast<size_t>(w) * static_cast<size_t>(h) * 3u;
    if (len - p < need) return false;
    out.pixels = data + p;
    out.pixel_bytes = need;
    out.width = static_cast<int>(w);
    out.height = static_cast<int>(h);
    return true;
}

bool parse_ppm_p6(const std::vector<uint8_t>& buf, PpmView& out) {
    return parse_ppm_p6(buf.data(), buf.size(), out);
}

bool ppm_file_to_bmp_bytes(const std::string& ppm_path, std::vector<uint8_t>& out_bmp) {    std::ifstream f(ppm_path, std::ios::binary);
    if (!f) return false;

    std::string magic;
    int width = 0, height = 0, maxval = 0;
    f >> magic >> width >> height >> maxval;
    if (magic != "P6" || width <= 0 || height <= 0 || width > 4096 || height > 4096 || maxval != 255) {
        return false;
    }
    f.get(); // consume single whitespace byte after maxval

    size_t rgb_size = static_cast<size_t>(width) * static_cast<size_t>(height) * 3u;
    std::vector<uint8_t> rgb(rgb_size);
    f.read(reinterpret_cast<char*>(rgb.data()), static_cast<std::streamsize>(rgb_size));
    if (!f) return false;

    // Downsample 2x if > 1280px wide for snappy embedded UI streaming over localhost
    int out_w = (width > 1280) ? width / 2 : width;
    int out_h = (width > 1280) ? height / 2 : height;
    int step = (width > 1280) ? 2 : 1;

    uint32_t row_stride = static_cast<uint32_t>((out_w * 3 + 3) & ~3);
    uint32_t img_size = row_stride * static_cast<uint32_t>(out_h);
    uint32_t file_size = 54u + img_size;

    out_bmp.assign(file_size, 0);
    out_bmp[0] = 'B'; out_bmp[1] = 'M';
    std::memcpy(&out_bmp[2], &file_size, 4);
    uint32_t off = 54;
    std::memcpy(&out_bmp[10], &off, 4);
    uint32_t hdr_sz = 40;
    std::memcpy(&out_bmp[14], &hdr_sz, 4);
    int32_t bw = out_w;
    int32_t bh = -out_h; // top-down BMP
    std::memcpy(&out_bmp[18], &bw, 4);
    std::memcpy(&out_bmp[22], &bh, 4);
    uint16_t planes = 1, bpp = 24;
    std::memcpy(&out_bmp[26], &planes, 2);
    std::memcpy(&out_bmp[28], &bpp, 2);
    std::memcpy(&out_bmp[34], &img_size, 4);

    for (int y = 0; y < out_h; ++y) {
        uint8_t* dst = &out_bmp[54u + static_cast<size_t>(y) * row_stride];
        const uint8_t* src_row = &rgb[static_cast<size_t>(y * step) * width * 3u];
        for (int x = 0; x < out_w; ++x) {
            const uint8_t* px = src_row + static_cast<size_t>(x * step) * 3u;
            dst[x * 3 + 0] = px[2]; // B
            dst[x * 3 + 1] = px[1]; // G
            dst[x * 3 + 2] = px[0]; // R
        }
    }
    return true;
}


// ---------------------------------------------------------------- QmpSession

namespace {
int64_t qmp_now_ms() {
    return std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now().time_since_epoch()).count();
}
std::once_flag g_wsa_once;
}

QmpSession::QmpSession(std::string own_socket, std::string fallback_socket)
    : own_(std::move(own_socket)), fallback_(std::move(fallback_socket)), mu_(new std::mutex) {
    std::call_once(g_wsa_once, [] { WSADATA w{}; WSAStartup(MAKEWORD(2, 2), &w); });
}

QmpSession::~QmpSession() {
    close();
    delete static_cast<std::mutex*>(mu_);
}

void QmpSession::close() {
    std::lock_guard<std::mutex> lk(*static_cast<std::mutex*>(mu_));
    if (sock_ != ~static_cast<uintptr_t>(0)) closesocket(static_cast<SOCKET>(sock_));
    sock_ = ~static_cast<uintptr_t>(0);
    buf_.clear();
}

bool QmpSession::read_line_locked(std::string& line) {
    for (;;) {
        size_t nl = buf_.find('\n');
        if (nl != std::string::npos) {
            line = buf_.substr(0, nl);
            if (!line.empty() && line.back() == '\r') line.pop_back();
            buf_.erase(0, nl + 1);
            return true;
        }
        char tmp[8192];
        int n = recv(static_cast<SOCKET>(sock_), tmp, sizeof(tmp), 0);
        if (n <= 0) return false;
        buf_.append(tmp, static_cast<size_t>(n));
        if (buf_.size() > (1u << 20)) return false;
    }
}

bool QmpSession::connect_locked(uint32_t timeout_ms) {
    if (sock_ != ~static_cast<uintptr_t>(0)) return true;
    if (own_.empty() || qmp_now_ms() < retry_after_ms_) return false;
    SOCKET s = WSASocketW(AF_UNIX, SOCK_STREAM, 0, nullptr, 0,
                         WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT);
    if (s == INVALID_SOCKET) return false;
    SOCKADDR_UN addr{};
    addr.sun_family = AF_UNIX;
    if (own_.size() >= sizeof(addr.sun_path)) { closesocket(s); return false; }
    std::memcpy(addr.sun_path, own_.c_str(), own_.size() + 1);
    DWORD to = timeout_ms;
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&to), sizeof(to));
    setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<const char*>(&to), sizeof(to));
    if (connect(s, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) {
        closesocket(s);
        retry_after_ms_ = qmp_now_ms() + 2000;   // not there (older runtime profile, or stopped)
        return false;
    }
    sock_ = static_cast<uintptr_t>(s);
    buf_.clear();
    std::string line;
    const char* caps = "{\"execute\":\"qmp_capabilities\"}\n";
    if (!read_line_locked(line) || send(s, caps, static_cast<int>(std::strlen(caps)), 0) <= 0) {
        closesocket(s); sock_ = ~static_cast<uintptr_t>(0); return false;
    }
    while (read_line_locked(line)) {
        if (line.find("\"return\"") != std::string::npos) return true;
        if (line.find("\"error\"") != std::string::npos) break;
    }
    closesocket(s);
    sock_ = ~static_cast<uintptr_t>(0);
    return false;
}

bool QmpSession::execute(const std::string& json_cmd, std::string& response, uint32_t timeout_ms) {
    {
        std::lock_guard<std::mutex> lk(*static_cast<std::mutex*>(mu_));
        for (int attempt = 0; attempt < 2; ++attempt) {
            if (!connect_locked(timeout_ms)) break;
            DWORD to = timeout_ms;
            setsockopt(static_cast<SOCKET>(sock_), SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&to), sizeof(to));
            std::string payload = json_cmd + "\n";
            bool sent = send(static_cast<SOCKET>(sock_), payload.c_str(), static_cast<int>(payload.size()), 0) > 0;
            std::string line;
            // Skip asynchronous events ({"event": ...}) until this command's reply.
            while (sent && read_line_locked(line)) {
                if (line.find("\"return\"") != std::string::npos || line.find("\"error\"") != std::string::npos) {
                    response = line;
                    return line.find("\"return\"") != std::string::npos;
                }
            }
            // Dropped (QEMU restarted, paused too long, timeout): reconnect once.
            closesocket(static_cast<SOCKET>(sock_));
            sock_ = ~static_cast<uintptr_t>(0);
            buf_.clear();
        }
    }
    return QmpUnixClient(fallback_).execute(json_cmd, response, timeout_ms);
}

bool QmpSession::capture_screendump_ppm(const std::string& out_ppm_path, std::string& err) {
    std::string escaped;
    for (char c : out_ppm_path) escaped.push_back(c == '\\' ? '/' : c);
    std::string resp;
    if (!execute("{\"execute\":\"screendump\",\"arguments\":{\"filename\":\"" + escaped +
                 "\",\"device\":\"gfx\",\"head\":0,\"format\":\"ppm\"}}", resp, 5000)) {
        err = resp.empty() ? "QMP screendump failed" : resp;
        return false;
    }
    return true;
}

bool QmpSession::capture_screendump_pipe(std::vector<uint8_t>& buf, std::string& err, uint32_t timeout_ms) {
    // A fresh pipe per frame: the instance must exist before QEMU opens it, and the name has to be
    // unused afterwards, since a writer that arrived late would otherwise hit a stale instance.
    static std::atomic<uint32_t> seq{0};
    const std::string name = "\\\\.\\pipe\\wsm-cap-" + std::to_string(GetCurrentProcessId()) + "-" +
                             std::to_string(seq.fetch_add(1));
    HANDLE h = CreateNamedPipeA(name.c_str(), PIPE_ACCESS_INBOUND,
                                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT, 1,
                                1u << 20, 1u << 20, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        err = "named pipe for the screendump could not be created";
        return false;
    }

    buf.clear();
    std::atomic<bool> done{false};
    // QEMU's write is bigger than the pipe buffer, so it blocks until this reader drains it: the
    // read has to happen while the QMP command is still running, not after it returns.
    std::thread reader([&] {
        ConnectNamedPipe(h, nullptr);   // returns once QEMU opens the pipe
        uint8_t tmp[1 << 16];
        for (;;) {
            DWORD got = 0;
            if (!ReadFile(h, tmp, sizeof(tmp), &got, nullptr) || got == 0) break;
            buf.insert(buf.end(), tmp, tmp + got);
        }
        done.store(true);
    });

    std::string escaped;
    for (char c : name) escaped.push_back(c == '\\' ? '/' : c);
    std::string resp;
    const bool sent = execute("{\"execute\":\"screendump\",\"arguments\":{\"filename\":\"" + escaped +
                              "\",\"device\":\"gfx\",\"head\":0,\"format\":\"ppm\"}}", resp, timeout_ms);
    for (uint32_t waited = 0; !done.load() && waited < timeout_ms; waited += 1) Sleep(1);

    if (!done.load()) {
        // QEMU never opened or never closed the pipe (an error path, usually): closing the handle
        // aborts the blocked read so the reader thread can finish instead of hanging.
        CloseHandle(h);
        h = INVALID_HANDLE_VALUE;
        reader.join();
        err = sent ? "screendump did not finish writing to the pipe" : "QMP screendump timed out";
        return false;
    }
    reader.join();
    CloseHandle(h);
    if (!sent) {
        err = resp.empty() ? "QMP screendump failed" : resp;
        return false;
    }
    if (buf.empty()) {
        err = "screendump wrote nothing to the pipe";
        return false;
    }
    return true;
}

} // namespace wsm::core
