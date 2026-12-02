#include "wsm/window_streamer.hpp"
#include "wsm/setup_assistant.hpp"
#include "wsm/ssh_private_key.hpp"
#include "wsm/qmp_unix.hpp"

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <tlhelp32.h>

#include <chrono>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <sstream>
#include <filesystem>
#include <algorithm>
#include <climits>
#include <tuple>
#include <cstdlib>
#include <cctype>
#include <set>

namespace wsm::runtime {

namespace {

std::string b64_decode(const std::string& in) {
    static int T[256]; static bool init = false;
    if (!init) {
        for (int& v : T) v = -1;
        const char* a = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        for (int i = 0; i < 64; ++i) T[static_cast<unsigned char>(a[i])] = i;
        init = true;
    }
    std::string out; int val = 0, bits = -8;
    for (unsigned char c : in) {
        if (T[c] < 0) continue;
        val = (val << 6) + T[c]; bits += 6;
        if (bits >= 0) { out.push_back(static_cast<char>((val >> bits) & 0xFF)); bits -= 8; }
    }
    return out;
}

std::string b64_encode(const std::string& in) {
    const char* a = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out; int val = 0, bits = -6;
    for (unsigned char c : in) {
        val = (val << 8) + c; bits += 8;
        while (bits >= 0) { out.push_back(a[(val >> bits) & 0x3F]); bits -= 6; }
    }
    if (bits > -6) out.push_back(a[((val << 8) >> (bits + 8)) & 0x3F]);
    while (out.size() % 4) out.push_back('=');
    return out;
}

const char* const kDisconnected = "\x01";  // apply_window_list: watcher lost the runtime

int64_t now_ms() {
    return std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now().time_since_epoch()).count();
}

// Runtime-side window reporter. Prints "S <w> <h>" once, then "W <list>" whenever the set of
// windows or their geometry changes ("K" as a keepalive otherwise). Entries are
// wid|pid|layer|x|y|w|h|owner|bundle, separated by ';'. Runs until the SSH session closes.
const char* kWindowScript = R"JXA(
ObjC.import('CoreGraphics'); ObjC.import('AppKit');
var so = $.NSFileHandle.fileHandleWithStandardOutput;
function out(s) { so.writeData($(s + "\n").dataUsingEncoding($.NSUTF8StringEncoding)); }
// The runtime's desktop is one flat colour. Nothing else is ever shown, and the host turns
// that colour transparent where it shows through a window's rounded corners.
try {
  var dir = "/Users/wsm/Library/Application Support/WSM", png = dir + "/backdrop.png";
  var fm = $.NSFileManager.defaultManager;
  fm.createDirectoryAtPathWithIntermediateDirectoriesAttributesError(dir, true, $(), null);
  if (!fm.fileExistsAtPath(png)) {
    var rep = $.NSBitmapImageRep.alloc.initWithBitmapDataPlanesPixelsWidePixelsHighBitsPerSampleSamplesPerPixelHasAlphaIsPlanarColorSpaceNameBytesPerRowBitsPerPixel(
      null, 8, 8, 8, 3, false, false, "NSDeviceRGBColorSpace", 0, 0);
    var c = $.NSColor.colorWithDeviceRedGreenBlueAlpha(18/255, 20/255, 22/255, 1);
    for (var y = 0; y < 8; y++) for (var x = 0; x < 8; x++) rep.setColorAtXY(c, x, y);
    rep.representationUsingTypeProperties(4 /* PNG */, $()).writeToFileAtomically(png, true);
  }
  var u = $.NSURL.fileURLWithPath(png), ws = $.NSWorkspace.sharedWorkspace, sc = $.NSScreen.mainScreen;
  var cur = ws.desktopImageURLForScreen(sc);
  if (!cur || cur.isNil() || ObjC.unwrap(cur.path) != png) ws.setDesktopImageURLForScreenOptionsError(u, sc, $(), null);
} catch (e) {}
var f = $.NSScreen.mainScreen.frame;
out("S " + Math.round(f.size.width) + " " + Math.round(f.size.height));
var skip = {"Window Server":1,"Dock":1,"SystemUIServer":1,"Control Center":1,"Spotlight":1,
  "Notification Center":1,"NotificationCenter":1,"WindowManager":1,"Wallpaper":1,"loginwindow":1,
  "TextInputMenuAgent":1,"TextInputSwitcher":1,"universalAccessAuthWarn":1,"CursorUIViewService":1,
  "Finder":1,"KeyboardSetupAssistant":1,"Installer Progress":1,"Setup Assistant":1,"SetupAssistantSpringboard":1};
var bundles = {};
function bid(pid) {
  if (bundles[pid] !== undefined) return bundles[pid];
  var a = $.NSRunningApplication.runningApplicationWithProcessIdentifier(pid);
  var b = (a && a.bundleIdentifier && !a.bundleIdentifier.isNil()) ? ObjC.unwrap(a.bundleIdentifier) : "";
  bundles[pid] = b; return b;
}
var last = "", n = 0, lastSetup = null;
var pb = $.NSPasteboard.generalPasteboard, pbCount = pb.changeCount;
while (true) {
  if (pb.changeCount != pbCount) {                // the app copied something: send it to Windows
    pbCount = pb.changeCount;
    var t = pb.stringForType("public.utf8-plain-text");
    if (t && !t.isNil() && t.length < 1000000)
      out("C " + ObjC.unwrap(t.dataUsingEncoding($.NSUTF8StringEncoding).base64EncodedStringWithOptions(0)));
  }
  var l = ObjC.deepUnwrap(ObjC.castRefToObject($.CGWindowListCopyWindowInfo(1 | 16, 0))) || [];
  var r = [], setup = false;
  for (var i = l.length - 1; i >= 0; i--) {   // back to front
    var w = l[i], L = w.kCGWindowLayer, o = w.kCGWindowOwnerName || "";
    if (L >= 0 && L < 500 && w.kCGWindowAlpha !== 0 &&
        (o === "Setup Assistant" || o === "SetupAssistantSpringboard")) setup = true;
    // App windows, panels and menus (up to 101); never macOS's own overlays above that (the
    // first-login "Installer Progress" Apple logo is at 993-996 and covers the whole screen).
    if (L < 0 || L >= 500 || L == 20 || L == 24 || L == 25) continue;
    if (skip[o] || w.kCGWindowAlpha === 0) continue;
    var b = w.kCGWindowBounds;
    if (b.Width < 24 || b.Height < 16) continue;
    if (b.Width > 2 * f.size.width || b.Height > 2 * f.size.height) continue;   // backdrops, not windows
    r.push([w.kCGWindowNumber, w.kCGWindowOwnerPID, L, Math.round(b.X), Math.round(b.Y),
            Math.round(b.Width), Math.round(b.Height), o.replace(/[|;]/g, " "), bid(w.kCGWindowOwnerPID)].join("|"));
  }
  if (setup !== lastSetup) { out("A " + (setup ? "1" : "0")); lastSetup = setup; }
  var s = r.join(";");
  if (s != last || ++n % 40 == 0) { out("W " + s); last = s; } else out("K");
  delay(0.1);
}
)JXA";

std::string vk_to_qcode(uint32_t vk) {
    if (vk >= 'A' && vk <= 'Z') return std::string(1, static_cast<char>(vk - 'A' + 'a'));
    if (vk >= '0' && vk <= '9') return std::string(1, static_cast<char>(vk));
    if (vk >= VK_F1 && vk <= VK_F12) return "f" + std::to_string(vk - VK_F1 + 1);
    if (vk >= VK_NUMPAD0 && vk <= VK_NUMPAD9) return "kp_" + std::to_string(vk - VK_NUMPAD0);
    switch (vk) {
        case VK_RETURN: return "ret";       case VK_TAB: return "tab";
        case VK_SPACE: return "spc";        case VK_BACK: return "backspace";
        case VK_ESCAPE: return "esc";       case VK_DELETE: return "delete";
        case VK_INSERT: return "insert";    case VK_HOME: return "home";
        case VK_END: return "end";          case VK_PRIOR: return "pgup";
        case VK_NEXT: return "pgdn";        case VK_LEFT: return "left";
        case VK_RIGHT: return "right";      case VK_UP: return "up";
        case VK_DOWN: return "down";        case VK_CAPITAL: return "caps_lock";
        // Windows Ctrl acts as Command and the Windows key as Control, so the usual
        // shortcuts (Ctrl+C, Ctrl+S, Ctrl+Z ...) do what a Windows user expects.
        case VK_CONTROL: case VK_LCONTROL: return "meta_l";
        case VK_RCONTROL: return "meta_r";
        case VK_LWIN: return "ctrl";        case VK_RWIN: return "ctrl_r";
        case VK_SHIFT: case VK_LSHIFT: return "shift";
        case VK_RSHIFT: return "shift_r";
        case VK_MENU: case VK_LMENU: return "alt";
        case VK_RMENU: return "alt_r";
        case VK_OEM_1: return "semicolon";  case VK_OEM_PLUS: return "equal";
        case VK_OEM_COMMA: return "comma";  case VK_OEM_MINUS: return "minus";
        case VK_OEM_PERIOD: return "dot";   case VK_OEM_2: return "slash";
        case VK_OEM_3: return "grave_accent"; case VK_OEM_4: return "bracket_left";
        case VK_OEM_5: return "backslash";  case VK_OEM_6: return "bracket_right";
        case VK_OEM_7: return "apostrophe"; case VK_OEM_102: return "less";
        case VK_MULTIPLY: return "kp_multiply"; case VK_ADD: return "kp_add";
        case VK_SUBTRACT: return "kp_subtract"; case VK_DECIMAL: return "kp_decimal";
        case VK_DIVIDE: return "kp_divide";
        default: return {};
    }
}

std::string quote_arg(const std::string& s) {
    std::string o = "\"";
    for (char c : s) {
        if (c == '"') o += "\\\"";
        else o += c;
    }
    return o + "\"";
}

struct Proc {
    HANDLE process = nullptr;
    HANDLE in_w = nullptr;   // our end of child's stdin
    HANDLE out_r = nullptr;  // our end of child's stdout
};

bool spawn(const std::string& cmdline, Proc& p) {
    SECURITY_ATTRIBUTES sa{sizeof(sa), nullptr, TRUE};
    HANDLE in_r = nullptr, out_w = nullptr;
    if (!CreatePipe(&in_r, &p.in_w, &sa, 0)) return false;
    if (!CreatePipe(&p.out_r, &out_w, &sa, 0)) return false;
    SetHandleInformation(p.in_w, HANDLE_FLAG_INHERIT, 0);
    SetHandleInformation(p.out_r, HANDLE_FLAG_INHERIT, 0);
    STARTUPINFOA si{};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES | STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;
    si.hStdInput = in_r;
    si.hStdOutput = out_w;
    si.hStdError = out_w;
    PROCESS_INFORMATION pi{};
    std::string cl = cmdline;
    BOOL ok = CreateProcessA(nullptr, cl.data(), nullptr, nullptr, TRUE, CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi);
    CloseHandle(in_r);
    CloseHandle(out_w);
    if (!ok) {
        CloseHandle(p.in_w); CloseHandle(p.out_r);
        p = {};
        return false;
    }
    CloseHandle(pi.hThread);
    p.process = pi.hProcess;
    return true;
}

void close_proc(Proc& p) {
    if (p.in_w) CloseHandle(p.in_w);
    if (p.out_r) CloseHandle(p.out_r);
    if (p.process) CloseHandle(p.process);
    p = {};
}

uint64_t fnv1a(const uint8_t* d, size_t n, uint64_t h = 1469598103934665603ull) {
    // Sampled hash: every 7th byte is enough to notice a changed frame and keeps it cheap.
    for (size_t i = 0; i < n; i += 7) { h ^= d[i]; h *= 1099511628211ull; }
    return h;
}

} // namespace

WindowStreamer::WindowStreamer(compositor::RootlessCompositor& compositor, std::string wsm_root)
    : compositor_(compositor), root_(std::move(wsm_root)) {
    // The per-frame screendump goes to %TEMP% (normally the system SSD), never to the drive
    // holding the runtime, so frame captures don't compete with macOS's own disk reads.
    char tmp[MAX_PATH] = {};
    DWORD n = GetTempPathA(MAX_PATH, tmp);
    ppm_path_ = (n > 0 && n < MAX_PATH ? std::string(tmp) : root_ + "\\cache\\tmp\\") + "wsm_stream_frame.ppm";
}

WindowStreamer::~WindowStreamer() { stop(); }

std::string WindowStreamer::ssh_base() const {
    return "C:\\Windows\\System32\\OpenSSH\\ssh.exe -i " + quote_arg(ssh_private_key_path(root_)) +
           " -p 2222 -o IdentitiesOnly=yes -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=NUL -o LogLevel=ERROR"
           " -o ConnectTimeout=10 -o ServerAliveInterval=10 -o ServerAliveCountMax=3 wsm@127.0.0.1 ";
}

int WindowStreamer::guest_exec(const std::string& command, std::string* out, uint32_t timeout_ms,
                               const std::function<void(const std::string&)>& on_line) const {
    last_activity_ms_.store(now_ms());
    struct Touch { std::atomic<int64_t>& t; ~Touch() { t.store(now_ms()); } } touch{last_activity_ms_};
    Proc p;
    if (!spawn(ssh_base() + quote_arg(command), p)) return -1;
    size_t fed = 0;
    auto feed = [&](std::string& b) {
        if (!on_line) return;
        size_t pos;
        while ((pos = b.find('\n', fed)) != std::string::npos) {
            std::string line = b.substr(fed, pos - fed);
            if (!line.empty() && line.back() == '\r') line.pop_back();
            on_line(line);
            fed = pos + 1;
        }
    };
    CloseHandle(p.in_w); p.in_w = nullptr;
    std::string buf;
    char tmp[4096];
    DWORD n = 0;
    int64_t deadline = now_ms() + timeout_ms;
    for (;;) {
        DWORD avail = 0;
        if (PeekNamedPipe(p.out_r, nullptr, 0, nullptr, &avail, nullptr) && avail > 0) {
            if (ReadFile(p.out_r, tmp, sizeof(tmp), &n, nullptr) && n > 0) { buf.append(tmp, n); feed(buf); }
            continue;
        }
        if (WaitForSingleObject(p.process, 30) == WAIT_OBJECT_0) {
            while (PeekNamedPipe(p.out_r, nullptr, 0, nullptr, &avail, nullptr) && avail > 0 &&
                   ReadFile(p.out_r, tmp, sizeof(tmp), &n, nullptr) && n > 0) buf.append(tmp, n);
            buf += "\n";
            feed(buf);
            buf.pop_back();
            break;
        }
        if (now_ms() > deadline) { TerminateProcess(p.process, 255); break; }
    }
    DWORD code = 255;
    GetExitCodeProcess(p.process, &code);
    close_proc(p);
    if (out) *out = buf;
    return static_cast<int>(code);
}

int WindowStreamer::scp(const std::string& from, const std::string& to, uint32_t timeout_ms) const {
    std::string cmd = "C:\\Windows\\System32\\OpenSSH\\scp.exe -q -i " +
                      quote_arg(ssh_private_key_path(root_)) +
                      " -P 2222 -o IdentitiesOnly=yes -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=NUL"
                      " -o LogLevel=ERROR -o ConnectTimeout=10 " + quote_arg(from) + " " + quote_arg(to);
    Proc p;
    if (!spawn(cmd, p)) return -1;
    CloseHandle(p.in_w); p.in_w = nullptr;
    char tmp[1024]; DWORD n = 0, avail = 0;
    int64_t deadline = now_ms() + timeout_ms;
    while (WaitForSingleObject(p.process, 50) != WAIT_OBJECT_0) {
        while (PeekNamedPipe(p.out_r, nullptr, 0, nullptr, &avail, nullptr) && avail > 0 &&
               ReadFile(p.out_r, tmp, sizeof(tmp), &n, nullptr) && n > 0) {}
        if (now_ms() > deadline) { TerminateProcess(p.process, 255); break; }
    }
    DWORD code = 255;
    GetExitCodeProcess(p.process, &code);
    close_proc(p);
    return static_cast<int>(code);
}

bool WindowStreamer::copy_to_guest(const std::string& local, const std::string& remote_rel) const {
    return scp(local, "wsm@127.0.0.1:" + remote_rel, 30 * 60 * 1000) == 0;
}

bool WindowStreamer::copy_from_guest(const std::string& remote, const std::string& local) const {
    return scp("wsm@127.0.0.1:" + remote, local, 120000) == 0;
}

void WindowStreamer::kick() {
    kick_watch_.store(true);
    if (watch_proc_) TerminateProcess(static_cast<HANDLE>(watch_proc_), 0);
}

// One SSH session kept open with a shell on the other end: commands run in milliseconds
// instead of paying for a new SSH connection (~1 s) each time.
int WindowStreamer::quick(const std::string& command, std::string* out, uint32_t timeout_ms, bool counts_as_activity) {
    if (counts_as_activity) last_activity_ms_.store(now_ms());
    std::lock_guard<std::mutex> lk(sh_mu_);
    for (int attempt = 0; attempt < 2; ++attempt) {
        if (!sh_proc_ || WaitForSingleObject(static_cast<HANDLE>(sh_proc_), 0) == WAIT_OBJECT_0) {
            if (sh_proc_) { CloseHandle(static_cast<HANDLE>(sh_in_)); CloseHandle(static_cast<HANDLE>(sh_out_)); CloseHandle(static_cast<HANDLE>(sh_proc_)); }
            sh_proc_ = sh_in_ = sh_out_ = nullptr;
            Proc p;
            if (!spawn(ssh_base() + quote_arg("exec /bin/zsh -s"), p)) return -1;
            sh_proc_ = p.process; sh_in_ = p.in_w; sh_out_ = p.out_r;
        }
        std::string line = command + " 2>&1; echo \"__WSM_RC__ $?\"\n";
        DWORD wr = 0;
        if (!WriteFile(static_cast<HANDLE>(sh_in_), line.data(), static_cast<DWORD>(line.size()), &wr, nullptr)) {
            TerminateProcess(static_cast<HANDLE>(sh_proc_), 0);
            continue;
        }
        std::string buf;
        char tmp[4096]; DWORD n = 0, avail = 0;
        int64_t deadline = now_ms() + timeout_ms;
        for (;;) {
            size_t m = buf.find("__WSM_RC__ ");
            if (m != std::string::npos && buf.find('\n', m) != std::string::npos) {
                int rc = std::atoi(buf.c_str() + m + 11);
                if (out) *out = buf.substr(0, m);
                if (counts_as_activity) last_activity_ms_.store(now_ms());
                return rc;
            }
            if (PeekNamedPipe(static_cast<HANDLE>(sh_out_), nullptr, 0, nullptr, &avail, nullptr) && avail > 0) {
                if (ReadFile(static_cast<HANDLE>(sh_out_), tmp, sizeof(tmp), &n, nullptr) && n > 0) buf.append(tmp, n);
                continue;
            }
            if (WaitForSingleObject(static_cast<HANDLE>(sh_proc_), 5) == WAIT_OBJECT_0) break;  // shell died
            if (now_ms() > deadline) {                                                   // stuck: start over
                TerminateProcess(static_cast<HANDLE>(sh_proc_), 0);
                return -1;
            }
        }
    }
    return -1;
}

void WindowStreamer::set_guest_clipboard(const std::string& text) {
    if (text.empty() || text.size() > 1000000 || !watching_.load()) return;
    {
        std::lock_guard<std::mutex> lk(clip_mu_);
        if (text == last_clip_) return;                            // came from the guest
        last_clip_ = text;
    }
    std::thread([this, text] {
        quick("printf %s '" + b64_encode(text) + "' | base64 -D | LANG=en_US.UTF-8 pbcopy", nullptr, 15000);
    }).detach();
}

bool WindowStreamer::launch_app(const std::string& app, std::string& err) {
    std::string cmd;
    if (app.find('/') != std::string::npos) cmd = "open " + quote_arg(app);
    else if (app.find('.') != std::string::npos) cmd = "open -b " + quote_arg(app);
    else cmd = "open -a " + quote_arg(app);
    {
        // The user asked for it: its windows may show now (also when it was started hidden).
        std::lock_guard<std::mutex> lk(mu_);
        if (hidden_bundle_ == app) hidden_bundle_.clear();
    }
    std::string out;
    int rc = quick(cmd, &out, 30000);
    if (rc != 0) { err = out.empty() ? ("exit " + std::to_string(rc)) : out; return false; }
    last_input_ms_.store(now_ms());
    if (app.find('/') == std::string::npos && app.find('.') != std::string::npos) remember_recent(app);
    return true;
}

void WindowStreamer::remember_recent(const std::string& id) {
    std::lock_guard<std::mutex> lk(recent_mu_);
    const std::string path = root_ + "\\runtime\\config\\recent-apps.txt";
    std::vector<std::string> ids{id};
    std::ifstream in(path);
    for (std::string l; std::getline(in, l) && ids.size() < 6;)
        if (!l.empty() && l != id) ids.push_back(l);
    in.close();
    std::ofstream o(path, std::ios::trunc);
    for (auto& x : ids) o << x << "\n";
}

void WindowStreamer::set_share(const std::string& url, bool on) {
    {
        std::lock_guard<std::mutex> lk(share_mu_);
        share_url_ = url;
        share_on_ = on;
    }
    if (watching_.load()) std::thread([this] { mount_share(); }).detach();
}

void WindowStreamer::mount_share() {
    std::string url;
    bool on;
    {
        std::lock_guard<std::mutex> lk(share_mu_);
        url = share_url_;
        on = share_on_;
    }
    if (url.empty()) return;
    for (char c : url) if (c == '\'' || c == '"' || c == '\\') return;
    // macOS's own WebDAV client; -S: never show a dialog. Read-write because the server speaks
    // WebDAV class 2 (locks).
    if (on)
        quick("mkdir -p ~/Windows; mount | grep -q \" on $HOME/Windows \" || /sbin/mount_webdav -S -v Windows '" + url +
              "' ~/Windows", nullptr, 30000);
    else
        quick("mount | grep -q \" on $HOME/Windows \" && umount ~/Windows; true", nullptr, 30000);
}

void WindowStreamer::prewarm_apps() {
    std::vector<std::string> ids;
    {
        std::lock_guard<std::mutex> lk(recent_mu_);
        std::ifstream in(root_ + "\\runtime\\config\\recent-apps.txt");
        for (std::string l; std::getline(in, l) && ids.size() < 3;) {
            bool ok = !l.empty() && l.size() < 200;
            for (char c : l) if (!(std::isalnum(static_cast<unsigned char>(c)) || c == '.' || c == '-' || c == '_')) ok = false;
            if (ok) ids.push_back(l);
        }
    }
    if (ids.empty()) return;
    // 1. The most recent app, started hidden and in the background (-g -j) unless it already
    //    runs (then it may have windows the user is looking at). Its windows are kept off the
    //    Windows desktop until the user opens it (see apply_window_list).
    std::string first = ids.front(), out;
    quick("(p=$(osascript -l JavaScript -e \"ObjC.import('AppKit'); $.NSWorkspace.sharedWorkspace.URLForApplicationWithBundleIdentifier('" +
          first + "').path.js\" 2>/dev/null); if [[ -z $p ]]; then echo MISSING; else "
          "pgrep -qf \"$p/Contents/MacOS/\" && echo RUNNING || open -g -j -b " + quote_arg(first) + "; fi)", &out, 20000);
    if (out.find("RUNNING") == std::string::npos && out.find("MISSING") == std::string::npos) {
        std::lock_guard<std::mutex> lk(mu_);
        hidden_bundle_ = first;
        hidden_until_ms_ = now_ms() + 10 * 60 * 1000;
    }
    // 2. Every recent app's files into memory, at background I/O priority, so a launch reads
    //    nothing from disk.
    std::string list;
    for (auto& id : ids) list += " " + id;
    std::thread([this, list] {
        // Own subshell, detached inside it: nothing is left running in the shared shell.
        quick("( ( for id in" + list + "; do "
              "p=$(osascript -l JavaScript -e \"ObjC.import('AppKit'); $.NSWorkspace.sharedWorkspace.URLForApplicationWithBundleIdentifier('$id').path.js\" 2>/dev/null); "
              "[[ -n $p ]] && taskpolicy -b find \"$p/\" -type f -size -96M -exec cat {} + >/dev/null 2>&1; "
              "done ) </dev/null &>/dev/null & )", nullptr, 15000);
    }).detach();
}

void WindowStreamer::start() {
    if (running_.exchange(true)) return;
    std::filesystem::create_directories(root_ + "\\cache\\tmp");
    watch_thread_ = std::thread(&WindowStreamer::watch_loop, this);
    capture_thread_ = std::thread(&WindowStreamer::capture_loop, this);
    vnc_thread_ = std::thread(&WindowStreamer::vnc_loop, this);
    input_thread_ = std::thread(&WindowStreamer::input_loop, this);
    setup_thread_ = std::thread(&WindowStreamer::setup_assistant_loop, this);
}

void WindowStreamer::stop() {
    if (!running_.exchange(false)) return;
    if (watch_proc_) TerminateProcess(static_cast<HANDLE>(watch_proc_), 0);
    in_cv_.notify_all();
    if (vnc_sock_ != static_cast<uintptr_t>(INVALID_SOCKET)) closesocket(static_cast<SOCKET>(vnc_sock_));
    if (sh_proc_) TerminateProcess(static_cast<HANDLE>(sh_proc_), 0);
    if (vnc_thread_.joinable()) vnc_thread_.join();
    if (watch_thread_.joinable()) watch_thread_.join();
    if (capture_thread_.joinable()) capture_thread_.join();
    if (input_thread_.joinable()) input_thread_.join();
    if (setup_thread_.joinable()) setup_thread_.join();
}

std::string WindowStreamer::debug_json() const {
    std::lock_guard<std::mutex> lk(mu_);
    std::ostringstream o;
    o << "[";
    bool first = true;
    for (auto& [wid, g] : wins_) {
        o << (first ? "" : ",") << "{\"wid\":" << wid << ",\"pid\":" << g.pid << ",\"layer\":" << g.layer << ",\"z\":" << g.z
          << ",\"x\":" << g.x << ",\"y\":" << g.y << ",\"w\":" << g.w << ",\"h\":" << g.h << ",\"missing\":" << g.missing << ",\"covered\":" << g.covered_rects << "}";
        first = false;
    }
    o << "]";
    return o.str();
}

bool WindowStreamer::debug_dump_frame(uint32_t wid, const std::string& path) {
    std::lock_guard<std::mutex> lk(frame_mu_);
    auto it = frames_by_win_.find(wid);
    if (it == frames_by_win_.end() || it->second.px.empty()) return false;
    const Frame& f = it->second;
    BITMAPFILEHEADER bf{}; BITMAPINFOHEADER bi{};
    bi.biSize = sizeof(bi); bi.biWidth = f.w; bi.biHeight = -f.h; bi.biPlanes = 1; bi.biBitCount = 32;
    bf.bfType = 0x4D42; bf.bfOffBits = sizeof(bf) + sizeof(bi);
    bf.bfSize = bf.bfOffBits + static_cast<DWORD>(f.px.size());
    std::ofstream o(path, std::ios::binary | std::ios::trunc);
    o.write(reinterpret_cast<const char*>(&bf), sizeof(bf));
    o.write(reinterpret_cast<const char*>(&bi), sizeof(bi));
    o.write(reinterpret_cast<const char*>(f.px.data()), static_cast<std::streamsize>(f.px.size()));
    return static_cast<bool>(o);
}

size_t WindowStreamer::window_count() const {
    std::lock_guard<std::mutex> lk(mu_);
    return wins_.size();
}

void WindowStreamer::watch_loop() {
    while (running_.load()) {
        setup_detection_known_.store(false);
        Proc p;
        if (!spawn(ssh_base() + quote_arg("osascript -l JavaScript -"), p)) { Sleep(2000); continue; }
        watch_proc_ = p.process;
        DWORD wr = 0;
        WriteFile(p.in_w, kWindowScript, static_cast<DWORD>(std::strlen(kWindowScript)), &wr, nullptr);
        CloseHandle(p.in_w); p.in_w = nullptr;

        std::string acc, last_list;
        char buf[8192];
        DWORD n = 0;
        while (running_.load() && ReadFile(p.out_r, buf, sizeof(buf), &n, nullptr) && n > 0) {
            acc.append(buf, n);
            size_t pos;
            while ((pos = acc.find('\n')) != std::string::npos) {
                std::string line = acc.substr(0, pos);
                acc.erase(0, pos + 1);
                if (!line.empty() && line.back() == '\r') line.pop_back();
                if (line.rfind("S ", 0) == 0) {
                    int w = 0, h = 0;
                    if (std::sscanf(line.c_str() + 2, "%d %d", &w, &h) == 2 && w > 0 && h > 0) {
                        std::lock_guard<std::mutex> lk(mu_);
                        screen_w_ = w; screen_h_ = h;
                    }
                    if (!watching_.exchange(true)) {
                        std::thread([this] {
                            // The first SSH response can arrive before Setup Assistant closes.
                            // Avoid prewarming an app or cleaning up while its overlay is active.
                            while (running_.load() && (!setup_detection_known_.load() || setup_active_.load())) Sleep(500);
                            if (!running_.load()) return;
                            // macOS turns its display off after a minute or so without input, and the
                            // HID events WSM sends through QEMU don't reset that timer: from then on
                            // every frame captured is black, at any resolution, until something else
                            // asserts user activity (measured: IODisplayWrangler at power state 1,
                            // frames all 0,0,0; caffeinate puts it back to 4 and the frames return).
                            // Hold the assertion for as long as the runtime lives: -w 1 waits for
                            // launchd, which never exits.
                            quick("pgrep -x caffeinate >/dev/null || (nohup caffeinate -d -i -w 1 >/dev/null 2>&1 &)", nullptr, 5000);
                            // scp doesn't create folders, and cache cleanup inside macOS can remove it.
                            quick("mkdir -p ~/Library/Caches/WSM/icons ~/Library/Caches/WSM/inbox", nullptr, 15000);
                            if (copy_to_guest(root_ + "\\src\\wsm-guest\\agent\\wsm-trim.sh", "Library/Caches/WSM/wsm-trim.sh")) {
                                std::string out;
                                int trc = guest_exec("zsh ~/Library/Caches/WSM/wsm-trim.sh", &out, 120000);
                                trim_report_ = out;
                                if (trc == 0) post_setup_cleanup();
                                prewarm_apps();
                                mount_share();
                            }
                        }).detach();
                    }
                } else if (line.rfind("C ", 0) == 0) {
                    std::string text = b64_decode(line.substr(2));
                    {
                        std::lock_guard<std::mutex> lk(clip_mu_);
                        if (text == last_clip_) continue;          // our own paste coming back
                        last_clip_ = text;
                    }
                    if (on_guest_clipboard_) on_guest_clipboard_(text);
                } else if (line == "A 1") {
                    setup_detection_known_.store(true);
                    if (!setup_active_.exchange(true)) apply_window_list(kDisconnected);
                } else if (line == "A 0") {
                    setup_detection_known_.store(true);
                    if (setup_active_.exchange(false) && !last_list.empty()) apply_window_list(last_list);
                } else if (line.rfind("W", 0) == 0) {
                    last_list = line.size() > 2 ? line.substr(2) : std::string();
                    if (!setup_active_) apply_window_list(last_list);
                } else if (line == "K") {
                    // Unchanged: apply it again so windows missing from it finish closing.
                    if (!setup_active_) apply_window_list(last_list);
                }
            }
        }
        watching_.store(false);
        setup_detection_known_.store(false);
        setup_active_.store(false);
        setup_needs_attention_.store(false);
        watch_proc_ = nullptr;
        TerminateProcess(p.process, 0);
        close_proc(p);
        // Runtime gone (paused/stopped/booting): drop its windows, retry shortly.
        apply_window_list(kDisconnected);  // disconnected: drop windows, quit nothing
        for (int i = 0; i < 30 && running_.load() && !kick_watch_.exchange(false); ++i) Sleep(100);
    }
}

void WindowStreamer::setup_assistant_loop() {
    SetupAssistantStep previous = SetupAssistantStep::Unknown;
    int matching_frames = 0;
    int64_t unknown_since = 0;
    const std::string ppm = root_ + "\\cache\\tmp\\wsm-setup-guard.ppm";
    wsm::core::QmpUnixClient q(root_ + "\\runtime\\reims-ctl\\vms\\wsm-default\\qmp.sock");
    while (running_.load()) {
        if (!watching_ || !setup_active_) {
            previous = SetupAssistantStep::Unknown; matching_frames = 0; unknown_since = 0;
            setup_needs_attention_.store(false); Sleep(500); continue;
        }
        if (!unknown_since) unknown_since = now_ms();
        if (now_ms() - unknown_since > 90000) setup_needs_attention_.store(true);
        std::string error;
        if (!q.capture_screendump_ppm(ppm, error)) { matching_frames = 0; Sleep(1000); continue; }
        std::ifstream f(ppm, std::ios::binary);
        std::string magic; int w = 0, h = 0, max = 0;
        f >> magic >> w >> h >> max; f.get();
        if (magic != "P6" || w < 160 || h < 90 || w > 8192 || h > 8192 || max != 255) { matching_frames = 0; Sleep(1000); continue; }
        std::vector<uint8_t> pixels(static_cast<size_t>(w) * h * 3);
        f.read(reinterpret_cast<char*>(pixels.data()), static_cast<std::streamsize>(pixels.size()));
        if (static_cast<size_t>(f.gcount()) != pixels.size()) { matching_frames = 0; Sleep(1000); continue; }
        const auto action = recognize_setup_assistant(pixels.data(), w, h);
        // The initial country screen is a detection marker, never an actionable button.
        // Apple Account is safe to handle: its template click is specifically "Other Sign-In
        // Options". The following AccountMenu template clicks only "Set Up Later". No
        // credential field or Continue button is ever guessed or submitted.
        if (!setup_action_clickable(action.step)) {
            previous = action.step; matching_frames = 0;
            Sleep(1000); continue;
        }
        unknown_since = 0; setup_needs_attention_.store(false);
        matching_frames = action.step == previous ? matching_frames + 1 : 1;
        previous = action.step;
        if (matching_frames >= 2 && setup_active_.load() && watching_.load()) {
            // Only these exact setup screens are handled. Unknown screens, including legal or
            // account-specific prompts, are left untouched; never guess at a blue button.
            q.send_mouse_click(action.x, action.y);
            previous = SetupAssistantStep::Unknown; matching_frames = 0;
            Sleep(2500);
        } else Sleep(1000);
    }
}

void WindowStreamer::post_setup_cleanup() {
    namespace fs = std::filesystem;
    std::error_code ec;
    const std::string cfg = root_ + "\\runtime\\config\\";
    if (!fs::exists(cfg + "runtime-ready.json", ec) || fs::exists(cfg + "setup-cleaned", ec)) return;
    // Confirmed working: we got here because macOS booted, logged in, answers over SSH and its
    // window watcher runs. Inside macOS: the installer's own 17 GB copy ("Previous Content").
    std::string out;
    if (!copy_to_guest(root_ + "\\src\\wsm-guest\\agent\\wsm-shrink.sh", "Library/Caches/WSM/wsm-shrink.sh") ||
        guest_exec("zsh ~/Library/Caches/WSM/wsm-shrink.sh --leftovers-only", &out, 15 * 60 * 1000) != 0)
        return;  // try again next start
    // On Windows: the downloaded installer / recovery images. Only finished ones: a .part is a
    // download in progress (deleting it killed one), and nothing while a download holds the lock.
    uint64_t freed = 0;
    const std::string inst = root_ + "\\runtime\\reims-ctl\\installers";
    {
        HANDLE lk = CreateFileA((inst + "\\.lock").c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, 0, nullptr);
        if (lk == INVALID_HANDLE_VALUE && GetLastError() == ERROR_SHARING_VIOLATION) return;   // try again next start
        if (lk != INVALID_HANDLE_VALUE) CloseHandle(lk);
        HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        bool downloading = false;
        PROCESSENTRY32W pe{}; pe.dwSize = sizeof(pe);
        if (snap != INVALID_HANDLE_VALUE && Process32FirstW(snap, &pe))
            do { downloading |= _wcsicmp(pe.szExeFile, L"reims-util.exe") == 0; } while (Process32NextW(snap, &pe));
        if (snap != INVALID_HANDLE_VALUE) CloseHandle(snap);
        if (downloading) return;                                   // try again next start
    }
    for (auto& e : fs::directory_iterator(inst, ec)) {
        auto ext = e.path().extension().string();
        for (auto& ch : ext) ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
        if (!e.is_regular_file(ec) || (ext != ".img" && ext != ".dmg" && ext != ".pkg")) continue;
        uint64_t sz = e.file_size(ec);
        if (fs::remove(e.path(), ec)) freed += sz;
    }
    std::ofstream(cfg + "setup-cleaned") << "installer images removed: " << (freed >> 20) << " MB\n" << out;
    // The disk image only gives the freed space back when it's rewritten offline; wsmd does
    // that the next time the runtime is idle.
    std::ofstream(cfg + "compact-pending") << "after setup\n";
}

void WindowStreamer::apply_window_list(const std::string& list) {
    std::map<uint32_t, GuestWin> seen;
    std::stringstream ss(list);
    std::string item;
    while (std::getline(ss, item, ';')) {
        std::vector<std::string> f;
        std::stringstream is(item);
        std::string part;
        while (std::getline(is, part, '|')) f.push_back(part);
        if (f.size() < 9) continue;
        GuestWin g;
        g.wid = static_cast<uint32_t>(std::stoul(f[0]));
        g.pid = static_cast<uint32_t>(std::stoul(f[1]));
        g.layer = std::stoi(f[2]);
        g.x = std::stoi(f[3]); g.y = std::stoi(f[4]);
        g.w = std::stoi(f[5]); g.h = std::stoi(f[6]);
        g.owner = f[7]; g.bundle = f[8];
        g.z = static_cast<int>(seen.size());   // list is back to front
        {
            // Started hidden by prewarm_apps and not opened yet: not on the Windows desktop.
            std::lock_guard<std::mutex> lk(mu_);
            if (!hidden_bundle_.empty() && g.bundle == hidden_bundle_ && now_ms() < hidden_until_ms_) continue;
        }
        seen[g.wid] = g;
    }

    std::vector<uint32_t> gone;
    std::lock_guard<std::mutex> lk(mu_);
    {
        // Stacking (and bounds) signature: while it just changed, the screen may already show
        // the new order while this list doesn't yet (see capture_loop's clean frames).
        std::string sig;
        for (auto& [wid, g] : seen)
            sig += std::to_string(wid) + ":" + std::to_string(g.z) + ":" + std::to_string(g.x) + "," + std::to_string(g.y) + "," +
                   std::to_string(g.w) + "," + std::to_string(g.h) + ";";
        if (sig != stack_sig_ && list != kDisconnected) { stack_sig_ = sig; stack_changed_ms_.store(now_ms()); }
    }
    // Windows behaviour: closing an app's last window quits the app. Only apps that had a
    // window streamed (so a launching app with no window yet is left alone), after a short grace.
    {
        std::map<uint32_t, int> now_count;
        for (auto& [wid, g] : seen) if (g.layer == 0) now_count[g.pid]++;
        int64_t t = now_ms();
        for (auto& [wid, g] : wins_)
            if (g.layer == 0 && !now_count.count(g.pid) && list != kDisconnected) pid_empty_since_.emplace(g.pid, t);
        for (auto it = pid_empty_since_.begin(); it != pid_empty_since_.end();) {
            if (now_count.count(it->first)) { it = pid_empty_since_.erase(it); continue; }
            if (t - it->second > 2500) {
                uint32_t pid = it->first;
                std::thread([this, pid] { quick("kill -TERM " + std::to_string(pid), nullptr, 15000); }).detach();
                pid_offset_.erase(pid);
                it = pid_empty_since_.erase(it);
                continue;
            }
            ++it;
        }
    }
    // While macOS switches the active app it can report no windows (or not all) for ~100 ms.
    // Closing on that blip destroyed and re-created every window on each app switch (flicker),
    // so a window is gone only after 3 lists in a row without it (~300 ms), or on disconnect.
    const bool disconnected = list == kDisconnected;
    for (auto& [wid, g] : wins_) {
        if (seen.count(wid)) { g.missing = 0; continue; }
        if (disconnected || ++g.missing >= 3) gone.push_back(wid);
    }
    for (uint32_t wid : gone) {
        compositor_.destroy_window(kIdBase | wid);
        wins_.erase(wid);
    }
    for (auto& [wid, s] : seen) {
        auto it = wins_.find(wid);
        if (it == wins_.end()) {
            wins_[wid] = s;
            sync_host_window(wins_[wid]);
        } else {
            GuestWin& g = it->second;
            bool moved = g.x != s.x || g.y != s.y || g.w != s.w || g.h != s.h;
            g.x = s.x; g.y = s.y; g.w = s.w; g.h = s.h; g.layer = s.layer; g.z = s.z;
            if (moved) { g.last_hash = 0; g.changed_ms = now_ms(); sync_host_window(g); }
        }
    }
}

// Caller holds mu_.
void WindowStreamer::sync_host_window(GuestWin& g) {
    auto off = pid_offset_.find(g.pid);
    if (off == pid_offset_.end()) {
        // First window of this app: place it where it is in the runtime, kept inside the
        // primary monitor's work area. Later windows of the app keep the same offset so menus
        // and sheets line up with their parent.
        RECT wa{};
        SystemParametersInfoW(SPI_GETWORKAREA, 0, &wa, 0);
        int ox = 0, oy = 0;
        if (g.x + g.w > wa.right) ox = wa.right - (g.x + g.w);
        if (g.y + g.h > wa.bottom) oy = wa.bottom - (g.y + g.h);
        if (g.x + ox < wa.left) ox = wa.left - g.x;
        if (g.y + oy < wa.top) oy = wa.top - g.y;
        off = pid_offset_.emplace(g.pid, std::make_pair(ox, oy)).first;
    }
    proto::WindowDescriptor d{};
    d.window_id = kIdBase | g.wid;
    d.pid = g.pid;
    d.style_flags = (1u << 3) | (g.layer != 0 ? (1u << 6) : 0u);
    d.bounds = {g.x + off->second.first, g.y + off->second.second, g.w, g.h};
    d.visible = 1;
    compositor_.create_or_update_window(d, g.owner);
    if (!g.created) {
        g.created = true;
        std::string bundle = g.bundle, owner = g.owner, icon = root_ + "\\runtime\\apps\\icons\\" + g.bundle + ".ico";
        uint64_t id = d.window_id;
        // The HWND is created asynchronously on the compositor thread.
        std::thread([this, id, bundle, icon] {
            for (int i = 0; i < 20; ++i) {
                Sleep(50);
                if (compositor_.set_window_identity(id, bundle.empty() ? "" : "WSM.App." + bundle,
                                                    std::filesystem::exists(icon) ? icon : "")) break;
            }
        }).detach();
    }
}

bool WindowStreamer::lookup(uint64_t host_id, GuestWin& out) const {
    if ((host_id & kIdBase) == 0) return false;
    std::lock_guard<std::mutex> lk(mu_);
    auto it = wins_.find(static_cast<uint32_t>(host_id & 0xFFFFFFFFu));
    if (it == wins_.end()) return false;
    out = it->second;
    return true;
}

namespace {

// Makes the runtime's flat desktop colour transparent inside a window's corner squares and
// un-blends the anti-aliased edge, so the window keeps macOS's exact rounded shape on Windows.
// Writes premultiplied BGRA (the swap chain is DXGI_ALPHA_MODE_PREMULTIPLIED).
void cut_corners(uint8_t* px, int w, int h, const uint8_t key[3]) {
    int R = std::min(40, std::min(w, h) / 3);
    if (R < 4) return;
    auto dist = [](const uint8_t* a, const uint8_t* k) {
        int d0 = std::abs(a[0] - k[0]), d1 = std::abs(a[1] - k[1]), d2 = std::abs(a[2] - k[2]);
        return std::max(d0, std::max(d1, d2));
    };
    const int cx[4] = {0, w - R, 0, w - R}, cy[4] = {0, 0, h - R, h - R};
    for (int c = 0; c < 4; ++c) {
        // Reference: the window's own colour just inside this corner.
        int rx = (c & 1) ? w - R - 1 : R, ry = (c & 2) ? h - R - 1 : R;
        const uint8_t* ref = px + (static_cast<size_t>(ry) * w + rx) * 4;
        int D = dist(ref, key);
        for (int y = cy[c]; y < cy[c] + R; ++y) {
            uint8_t* p = px + (static_cast<size_t>(y) * w + cx[c]) * 4;
            for (int x = 0; x < R; ++x, p += 4) {
                int d = dist(p, key);
                if (d >= D && D > 0) continue;               // window pixel
                if (D < 24) { if (d <= 3) { p[0] = p[1] = p[2] = p[3] = 0; } continue; }
                double a = static_cast<double>(d) / D;       // coverage of the window
                if (a < 0.02) { p[0] = p[1] = p[2] = p[3] = 0; continue; }
                for (int k = 0; k < 3; ++k) {
                    double v = p[k] - (1.0 - a) * key[k];
                    p[k] = static_cast<uint8_t>(v < 0 ? 0 : (v > 255 ? 255 : v));
                }
                p[3] = static_cast<uint8_t>(a * 255.0 + 0.5);
            }
        }
    }
}

} // namespace

namespace {

bool sock_read(SOCKET s, void* buf, size_t len) {
    auto* p = static_cast<char*>(buf);
    while (len) {
        int n = recv(s, p, static_cast<int>(len > (1 << 20) ? (1 << 20) : len), 0);
        if (n <= 0) return false;
        p += n; len -= static_cast<size_t>(n);
    }
    return true;
}
bool sock_write(SOCKET s, const void* buf, size_t len) {
    auto* p = static_cast<const char*>(buf);
    while (len) {
        int n = send(s, p, static_cast<int>(len), 0);
        if (n <= 0) return false;
        p += n; len -= static_cast<size_t>(n);
    }
    return true;
}
uint16_t be16(const uint8_t* p) { return static_cast<uint16_t>((p[0] << 8) | p[1]); }
uint32_t be32(const uint8_t* p) { return (uint32_t(p[0]) << 24) | (uint32_t(p[1]) << 16) | (uint32_t(p[2]) << 8) | p[3]; }

} // namespace

// Frames from QEMU's VNC server on 127.0.0.1 (the runtime is started with -vnc). QEMU tracks
// which parts of the screen changed and sends only those, so a blinking caret costs a few
// hundred bytes instead of a 6 MB screen capture. Pixels land straight in fb_ (BGRX).
void WindowStreamer::vnc_loop() {
    WSADATA wsa{};
    WSAStartup(MAKEWORD(2, 2), &wsa);
    while (running_.load()) {
        if (!watching_.load()) { vnc_live_.store(false); Sleep(500); continue; }
        // The streamer also launches SSH children with handle inheritance enabled. Keep the
        // VNC connection private to wsmd so a child cannot retain it after this loop closes it.
        SOCKET s = WSASocketW(AF_INET, SOCK_STREAM, IPPROTO_TCP, nullptr, 0,
                              WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT);
        sockaddr_in a{}; a.sin_family = AF_INET; a.sin_port = htons(kVncPort);
        inet_pton(AF_INET, "127.0.0.1", &a.sin_addr);
        if (s == INVALID_SOCKET || connect(s, reinterpret_cast<sockaddr*>(&a), sizeof(a)) != 0) {
            if (s != INVALID_SOCKET) closesocket(s);
            vnc_live_.store(false);
            for (int i = 0; i < 30 && running_.load(); ++i) Sleep(100);
            continue;
        }
        BOOL nd = TRUE;
        setsockopt(s, IPPROTO_TCP, TCP_NODELAY, reinterpret_cast<const char*>(&nd), sizeof(nd));
        int rcv = 8 << 20;
        setsockopt(s, SOL_SOCKET, SO_RCVBUF, reinterpret_cast<const char*>(&rcv), sizeof(rcv));
        vnc_sock_ = static_cast<uintptr_t>(s);

        bool ok = true;
        uint8_t b[64];
        // Handshake: RFB 3.8, no authentication (the server listens on localhost only).
        ok = ok && sock_read(s, b, 12) && std::memcmp(b, "RFB ", 4) == 0 && sock_write(s, "RFB 003.008\n", 12);
        uint8_t ntypes = 0;
        ok = ok && sock_read(s, &ntypes, 1) && ntypes > 0 && sock_read(s, b, ntypes);
        uint8_t none = 1;
        ok = ok && sock_write(s, &none, 1) && sock_read(s, b, 4) && be32(b) == 0;
        uint8_t shared = 1;
        ok = ok && sock_write(s, &shared, 1) && sock_read(s, b, 24);
        int w = ok ? be16(b) : 0, h = ok ? be16(b + 2) : 0;
        uint32_t name_len = ok ? be32(b + 20) : 0;
        std::vector<uint8_t> name(name_len);
        ok = ok && (name_len == 0 || sock_read(s, name.data(), name_len));
        // 32-bit little-endian true colour with red at bit 16: bytes arrive as B,G,R,X.
        const uint8_t setfmt[20] = {0, 0, 0, 0, 32, 24, 0, 1, 0, 255, 0, 255, 0, 255, 16, 8, 0, 0, 0, 0};
        ok = ok && sock_write(s, setfmt, sizeof(setfmt));
        const uint8_t setenc[12] = {2, 0, 0, 2, 0, 0, 0, 0 /*raw*/, 0xFF, 0xFF, 0xFF, 0x21 /*DesktopSize*/};
        ok = ok && sock_write(s, setenc, sizeof(setenc));
        auto request = [&](bool incremental) {
            uint8_t r[10] = {3, static_cast<uint8_t>(incremental ? 1 : 0), 0, 0, 0, 0,
                             static_cast<uint8_t>(w >> 8), static_cast<uint8_t>(w), static_cast<uint8_t>(h >> 8), static_cast<uint8_t>(h)};
            std::lock_guard<std::mutex> lw(vnc_write_mu_);
            return sock_write(s, r, sizeof(r));
        };
        if (ok) {
            std::lock_guard<std::mutex> lk(fb_mu_);
            fb_w_ = w; fb_h_ = h;
            fb_.assign(static_cast<size_t>(w) * h * 4, 0);
        }
        ok = ok && request(false);
        if (ok) vnc_live_.store(true);

        std::vector<uint8_t> row;
        DWORD rto = 3000;
        setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&rto), sizeof(rto));
        while (ok && running_.load()) {
            uint8_t type = 0;
            if (!watching_.load()) break;
            if (!sock_read(s, &type, 1)) {
                if (WSAGetLastError() == WSAETIMEDOUT && watching_.load()) continue;  // nothing changed
                break;
            }
            if (type == 0) {                                   // FramebufferUpdate
                if (!sock_read(s, b, 3)) break;
                int n = be16(b + 1);
                int dx0 = INT_MAX, dy0 = INT_MAX, dx1 = 0, dy1 = 0;
                for (int i = 0; i < n && ok; ++i) {
                    if (!sock_read(s, b, 12)) { ok = false; break; }
                    int rx = be16(b), ry = be16(b + 2), rw = be16(b + 4), rh = be16(b + 6);
                    int32_t enc = static_cast<int32_t>(be32(b + 8));
                    if (enc == 0) {
                        row.resize(static_cast<size_t>(rw) * 4);
                        for (int y = 0; y < rh; ++y) {
                            if (!sock_read(s, row.data(), row.size())) { ok = false; break; }
                            std::lock_guard<std::mutex> lk(fb_mu_);
                            if (ry + y < fb_h_ && rx + rw <= fb_w_)
                                std::memcpy(&fb_[(static_cast<size_t>(ry + y) * fb_w_ + rx) * 4], row.data(), row.size());
                        }
                        dx0 = std::min(dx0, rx); dy0 = std::min(dy0, ry);
                        dx1 = std::max(dx1, rx + rw); dy1 = std::max(dy1, ry + rh);
                    } else if (enc == -223) {                  // DesktopSize: the screen was resized
                        w = rw; h = rh;
                        std::lock_guard<std::mutex> lk(fb_mu_);
                        fb_w_ = w; fb_h_ = h;
                        fb_.assign(static_cast<size_t>(w) * h * 4, 0);
                        dx0 = 0; dy0 = 0; dx1 = w; dy1 = h;
                    } else { ok = false; }                     // never asked for anything else
                }
                if (!ok) break;
                if (dx1 > dx0) {
                    std::lock_guard<std::mutex> lk(fb_mu_);
                    dirty_x0_ = std::min(dirty_x0_, dx0); dirty_y0_ = std::min(dirty_y0_, dy0);
                    dirty_x1_ = std::max(dirty_x1_, dx1); dirty_y1_ = std::max(dirty_y1_, dy1);
                }
                cap_kick_.store(true);
                cap_cv_.notify_one();
                ok = request(true);
            } else if (type == 1) {                            // SetColourMapEntries (unused)
                if (!sock_read(s, b, 5)) break;
                std::vector<uint8_t> skip(static_cast<size_t>(be16(b + 3)) * 6);
                if (!sock_read(s, skip.data(), skip.size())) break;
            } else if (type == 2) {                            // Bell
            } else if (type == 3) {                            // ServerCutText
                if (!sock_read(s, b, 7)) break;
                std::vector<uint8_t> skip(be32(b + 3));
                if (!skip.empty() && !sock_read(s, skip.data(), skip.size())) break;
            } else break;
        }
        vnc_live_.store(false);
        vnc_sock_ = static_cast<uintptr_t>(INVALID_SOCKET);
        closesocket(s);
        for (int i = 0; i < 10 && running_.load(); ++i) Sleep(100);
    }
}

void WindowStreamer::capture_loop() {
    // Its own QMP connection, kept open (a new one per screendump cost a handshake per frame).
    const std::string vmd = root_ + "\\runtime\\reims-ctl\\vms\\wsm-default";
    wsm::core::QmpSession qmp(vmd + "\\wsm-cap.sock", vmd + "\\qmp.sock");
    std::vector<uint8_t> shot, crop, ppm_buf;        // screendump pixels (RGB) / crop target
    int64_t pipe_retry_ms = 0;                       // pipe screendumps are retried after a failure
    std::map<uint32_t, std::vector<uint8_t>> prev;   // last presented pixels per window
    std::map<uint32_t, std::tuple<int, int, int, int>> prev_geom;
    // Per window: pixels known to be its own (taken only while the stack was settled). Covered
    // parts are filled from here, so another app's pixels can never get stuck in a window.
    std::map<uint32_t, std::vector<uint8_t>> clean;
    std::set<uint32_t> redo;                          // shown while unsettled: render again once settled
    uint8_t key[3] = {22, 20, 18};                   // BGR of the backdrop colour
    int64_t last_full = 0;
    while (running_.load()) {
        std::vector<GuestWin> list;
        {
            std::lock_guard<std::mutex> lk(mu_);
            for (auto& [wid, g] : wins_) list.push_back(g);
        }
        auto alive = [&](uint32_t wid) { for (auto& g : list) if (g.wid == wid) return true; return false; };
        for (auto it = prev.begin(); it != prev.end();) it = alive(it->first) ? std::next(it) : prev.erase(it);
        for (auto it = prev_geom.begin(); it != prev_geom.end();) it = alive(it->first) ? std::next(it) : prev_geom.erase(it);
        for (auto it = clean.begin(); it != clean.end();) it = alive(it->first) ? std::next(it) : clean.erase(it);
        const bool settled = now_ms() - stack_changed_ms_.load() > 250;
        {
            std::lock_guard<std::mutex> lk(frame_mu_);
            for (auto it = frames_by_win_.begin(); it != frames_by_win_.end();)
                it = alive(it->first) ? std::next(it) : frames_by_win_.erase(it);
        }
        if (list.empty()) {
            std::unique_lock<std::mutex> lk(cap_mu_);
            cap_cv_.wait_for(lk, std::chrono::milliseconds(150));
            continue;
        }
        int64_t t0 = now_ms();
        // QEMU's VNC server checks the screen less often while it's quiet (up to seconds), so
        // right after input the frames come from screendumps, which are always fresh; changes
        // the app makes by itself (animations, new messages) come through VNC.
        const bool typing = now_ms() - last_input_ms_.load() < 1500;
        // (Tried: VNC only, with QEMU's refresh forced back to 30 ms after each input. Measured
        // slower than screendumps here: median 106 vs 68 ms key -> pixel in Safari.)
        const bool vnc = vnc_live_.load() && !typing;
        int bpp = 4;                                  // VNC: B,G,R,X   screendump: R,G,B

        // The frame to crop from: QEMU's VNC framebuffer (only what changed), or a screendump.
        std::unique_lock<std::mutex> fb_lock(fb_mu_, std::defer_lock);
        const uint8_t* src = nullptr;
        int fw = 0, fh = 0;
        int dx0 = 0, dy0 = 0, dx1 = 0, dy1 = 0;     // changed area this round
        if (vnc) {
            fb_lock.lock();
            src = fb_.data(); fw = fb_w_; fh = fb_h_;
            dx0 = dirty_x0_; dy0 = dirty_y0_; dx1 = dirty_x1_; dy1 = dirty_y1_;
            dirty_x0_ = dirty_y0_ = INT_MAX; dirty_x1_ = dirty_y1_ = 0;
            if (fw <= 0 || fh <= 0) { fb_lock.unlock(); Sleep(50); continue; }
            if (now_ms() - last_full > 2000) { dx0 = 0; dy0 = 0; dx1 = fw; dy1 = fh; last_full = now_ms(); }
        } else {
            std::string err;
            int64_t td = now_ms();
            bool have_shot = false;
            // QEMU writes the screendump into a named pipe (see capture_screendump_pipe): no file,
            // no fsync, no re-read, and the pixels are cropped straight out of memory. The file
            // path stays for runtimes that can't write to a pipe, and is retried after a failure
            // in case the runtime was restarted under an older profile.
            if (now_ms() >= pipe_retry_ms) {
                if (qmp.capture_screendump_pipe(ppm_buf, err)) {
                    wsm::core::PpmView view;
                    if (wsm::core::parse_ppm_p6(ppm_buf, view)) {
                        src = view.pixels;
                        fw = view.width;
                        fh = view.height;
                        bpp = 3;
                        have_shot = true;
                    }
                    pipe_used_.store(have_shot);
                } else {
                    pipe_used_.store(false);
                }
                // One failure (an old runtime, a pipe that a late writer left behind) must not cost
                // a 5 s stall on every frame: files for ten seconds, then try the pipe again.
                if (!have_shot) pipe_retry_ms = now_ms() + 10000;
            }
            if (!have_shot) {
                if (!qmp.capture_screendump_ppm(ppm_path_, err)) { Sleep(300); continue; }
                std::ifstream f(ppm_path_, std::ios::binary);
                if (!f) { Sleep(100); continue; }
                std::string magic; int maxv = 0;
                f >> magic >> fw >> fh >> maxv;
                f.get();
                if (magic != "P6" || fw <= 0 || fh <= 0) { Sleep(100); continue; }
                shot.resize(static_cast<size_t>(fw) * fh * 3);
                f.read(reinterpret_cast<char*>(shot.data()), static_cast<std::streamsize>(shot.size()));
                if (!f) { Sleep(50); continue; }
                src = shot.data();
                bpp = 3;
            }
            diag_dump_ms_.store(now_ms() - td);
            diag_caps_.fetch_add(1);
            dx0 = 0; dy0 = 0; dx1 = fw; dy1 = fh;
        }

        int sw, sh;
        { std::lock_guard<std::mutex> lk(mu_); sw = screen_w_; sh = screen_h_; }
        double sx = static_cast<double>(fw) / sw, sy = static_cast<double>(fh) / sh;

        // Desktop colour, read where no window is (screen corners below the menu bar).
        {
            const int pts[4][2] = {{4, 40}, {sw - 5, 40}, {4, sh - 5}, {sw - 5, sh - 5}};
            for (auto& pt : pts) {
                bool covered = false;
                for (auto& g : list)
                    covered |= pt[0] >= g.x && pt[0] < g.x + g.w && pt[1] >= g.y && pt[1] < g.y + g.h;
                if (covered) continue;
                const uint8_t* s = src + (static_cast<size_t>(pt[1] * sy) * fw + static_cast<size_t>(pt[0] * sx)) * bpp;
                if (bpp == 4) { key[0] = s[0]; key[1] = s[1]; key[2] = s[2]; }
                else { key[0] = s[2]; key[1] = s[1]; key[2] = s[0]; }
                break;
            }
        }

        struct Out { uint32_t wid; int pw, ph, y0, y1; bool full; std::vector<uint8_t> px; };
        std::vector<Out> outs;
        for (const GuestWin& g : list) {
            int px = static_cast<int>(g.x * sx), py = static_cast<int>(g.y * sy);
            int pw = static_cast<int>(g.w * sx), ph = static_cast<int>(g.h * sy);
            if (px < 0) { pw += px; px = 0; }
            if (py < 0) { ph += py; py = 0; }
            if (px + pw > fw) pw = fw - px;
            if (py + ph > fh) ph = fh - py;
            if (pw <= 0 || ph <= 0) continue;
            // While a window is moving inside the runtime, its reported bounds trail the pixels;
            // presenting then would show the wrong area (flicker). Wait until it settles.
            if (now_ms() - g.changed_ms < 120) continue;
            auto geom = std::make_tuple(px, py, pw, ph);
            bool geom_changed = prev_geom[g.wid] != geom;
            // Nothing changed inside this window: no work at all.
            const bool must_redo = settled && redo.count(g.wid);
            if (!must_redo && !geom_changed && prev.count(g.wid) && !(dx0 < px + pw && px < dx1 && dy0 < py + ph && py < dy1)) continue;
            if (settled) redo.erase(g.wid); else redo.insert(g.wid);
            // Parts covered by other windows inside the runtime (crop-relative pixel rects).
            // Those pixels belong to the other app; they're masked below.
            struct Rc { int x0, y0, x1, y1; };
            std::vector<Rc> cover;
            for (const GuestWin& w2 : list) {
                if (w2.wid == g.wid || w2.z <= g.z) continue;
                // The app's own dropdowns, popovers, sheets and menus: nothing foreign to hide
                // (their own Windows window covers that spot), and masking them froze the parent
                // around them, e.g. Safari's address bar above its Favorites dropdown.
                if (w2.pid == g.pid) continue;
                // Plus its shadow, which macOS draws outside the window's bounds (deeper below).
                const int sh_side = w2.layer == 0 ? 28 : 12, sh_below = w2.layer == 0 ? 44 : 16;
                int ox0 = static_cast<int>((w2.x - sh_side) * sx) - px, oy0 = static_cast<int>((w2.y - sh_side) * sy) - py;
                int ox1 = static_cast<int>((w2.x + w2.w + sh_side) * sx) - px, oy1 = static_cast<int>((w2.y + w2.h + sh_below) * sy) - py;
                ox0 = std::max(ox0, 0); oy0 = std::max(oy0, 0); ox1 = std::min(ox1, pw); oy1 = std::min(oy1, ph);
                if (ox0 < ox1 && oy0 < oy1) cover.push_back({ox0, oy0, ox1, oy1});
            }
            {
                std::lock_guard<std::mutex> lk(mu_);
                if (auto wi = wins_.find(g.wid); wi != wins_.end()) wi->second.covered_rects = static_cast<int>(cover.size());
            }
            Out o{g.wid, pw, ph, 0, ph - 1, true, {}};
            o.px.resize(static_cast<size_t>(pw) * ph * 4);
            const size_t stride = static_cast<size_t>(pw) * 4;
            for (int row = 0; row < ph; ++row) {
                const uint8_t* r = src + (static_cast<size_t>(py + row) * fw + px) * bpp;
                if (bpp == 4) { std::memcpy(&o.px[row * stride], r, stride); continue; }
                uint8_t* d = &o.px[row * stride];
                for (int c = 0; c < pw; ++c, r += 3, d += 4) { d[0] = r[2]; d[1] = r[1]; d[2] = r[0]; }
            }
            if (!cover.empty()) {
                // Keep this window's own last pixels there; never seen yet: its own background
                // (most common colour of a row through its uncovered content).
                auto pit = clean.find(g.wid);
                const bool have_prev = pit != clean.end() && pit->second.size() == o.px.size();
                uint8_t fill[4] = {236, 236, 236, 255};
                if (!have_prev) {
                    std::map<uint32_t, int> hist;
                    for (int row = std::min(ph - 1, 60); row < ph; row += std::max(1, ph / 16))
                        for (int c = 0; c < pw; c += 3) {
                            bool hid = false;
                            for (auto& rc : cover) hid |= c >= rc.x0 && c < rc.x1 && row >= rc.y0 && row < rc.y1;
                            if (hid) continue;
                            const uint8_t* q = &o.px[(static_cast<size_t>(row) * pw + c) * 4];
                            hist[q[0] | (q[1] << 8) | (q[2] << 16)]++;
                        }
                    int best = 0;
                    for (auto& [k, n] : hist)
                        if (n > best) { best = n; fill[0] = k & 255; fill[1] = (k >> 8) & 255; fill[2] = (k >> 16) & 255; }
                }
                for (auto& rc : cover)
                    for (int row = rc.y0; row < rc.y1; ++row) {
                        uint8_t* d = &o.px[(static_cast<size_t>(row) * pw + rc.x0) * 4];
                        const size_t n = static_cast<size_t>(rc.x1 - rc.x0) * 4;
                        if (have_prev) std::memcpy(d, &pit->second[(static_cast<size_t>(row) * pw + rc.x0) * 4], n);
                        else for (size_t i = 0; i < n; i += 4) std::memcpy(d + i, fill, 4);
                    }
            }
            if (settled) clean[g.wid] = o.px;     // the stack is settled: these pixels are its own
            else if (auto ci = clean.find(g.wid); ci != clean.end() && ci->second.size() != o.px.size()) clean.erase(ci);
            prev_geom[g.wid] = geom;
            outs.push_back(std::move(o));
        }
        if (fb_lock.owns_lock()) fb_lock.unlock();  // the VNC thread may write again

        for (Out& o : outs) {
            const size_t stride = static_cast<size_t>(o.pw) * 4;
            for (size_t i = 3; i < o.px.size(); i += 4) o.px[i] = 255;
            cut_corners(o.px.data(), o.pw, o.ph, key);
            // Only upload the rows that changed since the last frame of this window.
            auto& last = prev[o.wid];
            o.full = last.size() != o.px.size();
            if (!o.full) {
                while (o.y0 < o.ph && std::memcmp(&last[o.y0 * stride], &o.px[o.y0 * stride], stride) == 0) ++o.y0;
                if (o.y0 == o.ph) continue;  // unchanged
                while (o.y1 > o.y0 && std::memcmp(&last[o.y1 * stride], &o.px[o.y1 * stride], stride) == 0) --o.y1;
            }
            bool ok = o.full ? compositor_.present_bgra_frame(kIdBase | o.wid, o.pw, o.ph, o.pw * 4, o.px.data())
                             : compositor_.present_bgra_frame(kIdBase | o.wid, o.pw, o.ph, o.pw * 4, o.px.data(),
                                                              0, o.y0, o.pw, o.y1 - o.y0 + 1);
            if (!ok) continue;
            frames_.fetch_add(1);
            if (diag_wait_.exchange(false)) diag_lat_ms_.store(now_ms() - last_input_ms_.load());
            // Find the yellow/green title-bar buttons (BGRA) in the top-left corner.
            if (o.full || o.y0 < 56) {
                long yx = 0, yy = 0, yn = 0, gx = 0, gy = 0, gn = 0;
                for (int ry = 0; ry < std::min(o.ph, 56); ++ry)
                    for (int rx = 0; rx < std::min(o.pw, 110); ++rx) {
                        const uint8_t* q = &o.px[(static_cast<size_t>(ry) * o.pw + rx) * 4];
                        if (q[3] < 200) continue;
                        if (q[2] > 220 && q[1] > 150 && q[1] < 215 && q[0] < 110) { yx += rx; yy += ry; ++yn; }
                        else if (q[1] > 160 && q[2] < 130 && q[0] < 130) { gx += rx; gy += ry; ++gn; }
                    }
                std::lock_guard<std::mutex> lk2(mu_);
                auto w = wins_.find(o.wid);
                if (w != wins_.end()) {
                    if (yn > 30) { w->second.min_x = static_cast<int>(yx / yn); w->second.min_y = static_cast<int>(yy / yn); }
                    if (gn > 30) { w->second.zoom_x = static_cast<int>(gx / gn); w->second.zoom_y = static_cast<int>(gy / gn); }
                }
            }
            {
                std::lock_guard<std::mutex> lk(frame_mu_);
                Frame& fr = frames_by_win_[o.wid];
                fr.w = o.pw; fr.h = o.ph; fr.px = o.px;
            }
            last = std::move(o.px);
        }

        if (vnc) {
            // Event driven: wake when QEMU sends changed pixels or the window list changes.
            std::unique_lock<std::mutex> lk(cap_mu_);
            cap_cv_.wait_for(lk, std::chrono::milliseconds(250), [&] { return cap_kick_.exchange(false); });
        } else {
            // Screendumps: as fast as they come while the user types or clicks; ~30 fps when idle
            // on the pipe path (a screendump costs ~10 ms there), ~6 fps without VNC or the pipe.
            int64_t budget = typing ? 8 : (pipe_used_.load() ? 33 : 160);
            int64_t spent = now_ms() - t0;
            if (typing) diag_cycle_ms_.store(spent);
            if (spent < budget) {
                std::unique_lock<std::mutex> lk(cap_mu_);
                cap_cv_.wait_for(lk, std::chrono::milliseconds(budget - spent), [&] { return cap_kick_.exchange(false); });
            }
        }
    }
}

void WindowStreamer::queue_events(const std::string& events_json) {
    last_input_ms_.store(now_ms());
    diag_wait_.store(true);
    last_activity_ms_.store(now_ms());
    cap_kick_.store(true);
    cap_cv_.notify_one();
    {
        std::lock_guard<std::mutex> lk(in_mu_);
        in_q_.push_back(events_json);
    }
    in_cv_.notify_one();
}

void WindowStreamer::queue_abs(int gx, int gy) {
    int sw, sh;
    { std::lock_guard<std::mutex> lk(mu_); sw = screen_w_; sh = screen_h_; }
    if (gx < 0) gx = 0;
    if (gy < 0) gy = 0;
    if (gx >= sw) gx = sw - 1;
    if (gy >= sh) gy = sh - 1;
    long ax = static_cast<long>(gx) * 32767 / (sw - 1);
    long ay = static_cast<long>(gy) * 32767 / (sh - 1);
    queue_events("M{\"type\":\"abs\",\"data\":{\"axis\":\"x\",\"value\":" + std::to_string(ax) +
                 "}},{\"type\":\"abs\",\"data\":{\"axis\":\"y\",\"value\":" + std::to_string(ay) + "}}");
}

void WindowStreamer::input_loop() {
    // Its own QMP connection, kept open: every key and click paid a connect and handshake.
    const std::string vmd = root_ + "\\runtime\\reims-ctl\\vms\\wsm-default";
    wsm::core::QmpSession qmp(vmd + "\\wsm-in.sock", vmd + "\\qmp.sock");
    while (running_.load()) {
        std::deque<std::string> batch;
        {
            std::unique_lock<std::mutex> lk(in_mu_);
            in_cv_.wait_for(lk, std::chrono::milliseconds(200), [&] { return !in_q_.empty() || !running_.load(); });
            batch.swap(in_q_);
        }
        if (batch.empty()) continue;
        // Collapse runs of pointer moves (prefix 'M') to the last one; keep everything else in order.
        std::string events;
        for (size_t i = 0; i < batch.size(); ++i) {
            const std::string& e = batch[i];
            if (e[0] == 'M' && i + 1 < batch.size() && batch[i + 1][0] == 'M') continue;
            if (!events.empty()) events += ",";
            events += (e[0] == 'M' || e[0] == 'E') ? e.substr(1) : e;
        }
        std::string resp;
        qmp.execute("{\"execute\":\"input-send-event\",\"arguments\":{\"events\":[" + events + "]}}", resp, 1000);
    }
}

bool WindowStreamer::on_mouse_move(const proto::InputMouseMoveEvent& ev) {
    GuestWin g;
    if (!lookup(ev.window_id, g)) return false;
    queue_abs(g.x + ev.x, g.y + ev.y);
    return true;
}

bool WindowStreamer::on_mouse_button(const proto::InputMouseButtonEvent& ev) {
    GuestWin g;
    if (!lookup(ev.window_id, g)) return false;
    queue_abs(g.x + ev.x, g.y + ev.y);
    const char* b = ev.button == 1 ? "right" : ev.button == 2 ? "middle" : "left";
    queue_events(std::string("E{\"type\":\"btn\",\"data\":{\"down\":") + (ev.pressed ? "true" : "false") +
                 ",\"button\":\"" + b + "\"}}");
    return true;
}

bool WindowStreamer::on_scroll(const proto::InputScrollEvent& ev) {
    GuestWin g;
    if (!lookup(ev.window_id, g)) return false;
    int steps = static_cast<int>(ev.delta_y >= 0 ? ev.delta_y + 0.5f : -ev.delta_y + 0.5f);
    if (steps < 1) steps = 1;
    const char* b = ev.delta_y > 0 ? "wheel-up" : "wheel-down";
    for (int i = 0; i < steps * 3; ++i) {
        queue_events(std::string("E{\"type\":\"btn\",\"data\":{\"down\":true,\"button\":\"") + b +
                     "\"}},{\"type\":\"btn\",\"data\":{\"down\":false,\"button\":\"" + b + "\"}}");
    }
    return true;
}

bool WindowStreamer::on_key(const proto::InputKeyEvent& ev) {
    if ((ev.window_id & kIdBase) == 0) return false;
    std::string q = vk_to_qcode(ev.vk_code);
    if (q.empty()) return true;
    queue_events(std::string("E{\"type\":\"key\",\"data\":{\"down\":") + (ev.pressed ? "true" : "false") +
                 ",\"key\":{\"type\":\"qcode\",\"data\":\"" + q + "\"}}}");
    return true;
}

void WindowStreamer::debug_key(const std::string& q) {
    for (char c : q) if (!(std::isalnum(static_cast<unsigned char>(c)) || c == '_')) return;
    queue_events("E{\"type\":\"key\",\"data\":{\"down\":true,\"key\":{\"type\":\"qcode\",\"data\":\"" + q + "\"}}}");
    queue_events("E{\"type\":\"key\",\"data\":{\"down\":false,\"key\":{\"type\":\"qcode\",\"data\":\"" + q + "\"}}}");
}

int WindowStreamer::hit_caption(uint64_t window_id, int x, int y) {
    GuestWin g;
    if (!lookup(window_id, g) || g.layer != 0) return 0;
    // macOS's yellow button minimizes the Windows window (in the runtime it would hide the
    // window in the Dock, which nobody can see); green toggles host fullscreen without
    // creating a hidden macOS Space. Red goes to the app and closes its window properly.
    auto close_to = [&](int cx, int cy) { return (x - cx) * (x - cx) + (y - cy) * (y - cy) <= 81; };
    if (close_to(g.min_x, g.min_y)) return 8;    // HTMINBUTTON
    if (close_to(g.zoom_x, g.zoom_y)) return 9;  // HTMAXBUTTON: host fullscreen
    if (y < 0 || y >= 52 || x < 80) return 0;   // title band; traffic lights excluded
    std::lock_guard<std::mutex> lk(frame_mu_);
    auto it = frames_by_win_.find(g.wid);
    if (it == frames_by_win_.end()) return 0;
    const Frame& f = it->second;
    if (x >= f.w - 8 || y >= f.h) return 0;
    // The bar can be grabbed wherever nothing sharp is drawn: plain title bar, Safari's glass
    // toolbar with a gradient behind it, or the title text. A click there that doesn't move the
    // window is handed to the app (compositor), so buttons and fields on the bar still work.
    const uint8_t* c = &f.px[(static_cast<size_t>(y) * f.w + x) * 4];
    auto px_at = [&](int xx, int yy) { return &f.px[(static_cast<size_t>(yy) * f.w + xx) * 4]; };
    auto diff = [](const uint8_t* a, const uint8_t* b) {
        return std::max(std::abs(a[0] - b[0]), std::max(std::abs(a[1] - b[1]), std::abs(a[2] - b[2])));
    };
    // 1. Smooth: no edge between neighbouring pixels (icons, glyphs and outlines have edges).
    bool smooth = true;
    for (int dy = -5; dy <= 5 && smooth; ++dy) {
        int yy = y + dy;
        if (yy < 0 || yy + 1 >= f.h) continue;
        for (int dx = -7; dx <= 7; ++dx) {
            int xx = x + dx;
            if (xx < 0 || xx + 1 >= f.w) continue;
            const uint8_t* q = px_at(xx, yy);
            if (diff(q, px_at(xx + 1, yy)) > 8 || diff(q, px_at(xx, yy + 1)) > 8) { smooth = false; break; }
        }
    }
    if (smooth) return 2;  // HTCAPTION
    // 2. The window's title: grey anti-aliased text on mostly plain bar.
    int plain = 0, total = 0;
    for (int dy = -5; dy <= 5; ++dy) {
        int yy = y + dy;
        if (yy < 0 || yy >= f.h) continue;
        for (int dx = -7; dx <= 7; ++dx) {
            int xx = x + dx;
            if (xx < 0 || xx >= f.w) continue;
            const uint8_t* q = px_at(xx, yy);
            ++total;
            if (diff(q, c) <= 6) { ++plain; continue; }
            bool grey = std::abs(q[0] - q[1]) <= 10 && std::abs(q[1] - q[2]) <= 10;
            if (!grey) return 0;
        }
    }
    if (total == 0 || plain * 2 < total) return 0;   // mostly bar, at most some text
    return 2;  // HTCAPTION
}

bool WindowStreamer::on_window_action(const proto::WindowActionEvent& ev) {
    GuestWin g;
    if (!lookup(ev.window_id, g)) return (ev.window_id & kIdBase) != 0;
    if (ev.action == static_cast<uint32_t>(proto::WindowActionKind::Focus) && g.layer == 0 && !g.bundle.empty()) {
        // Bring the app to the front inside the runtime too, so its window is the live one.
        int64_t t = now_ms();
        if (t - last_raise_ms_.load() > 300 || last_raise_pid_.load() != g.pid) {
            last_raise_ms_.store(t);
            last_raise_pid_.store(g.pid);
            std::string b = g.bundle;
            std::thread([this, b] { quick("open -b " + quote_arg(b), nullptr, 15000); }).detach();
        }
        return true;
    }
    if (ev.action == static_cast<uint32_t>(proto::WindowActionKind::Move)) {
        // Moved natively on Windows: the runtime window stays put; remember the new offset
        // so later geometry updates from the runtime keep the Windows position.
        if (g.layer == 0) {
            std::lock_guard<std::mutex> lk(mu_);
            pid_offset_[g.pid] = {ev.arg1 - g.x, ev.arg2 - g.y};
        }
        return true;
    }
    if (ev.action == static_cast<uint32_t>(proto::WindowActionKind::Close)) {
        // Focus the window in the runtime (click its title bar), then Command+W.
        queue_abs(g.x + g.w / 2, g.y + 8);
        queue_events("E{\"type\":\"btn\",\"data\":{\"down\":true,\"button\":\"left\"}}");
        queue_events("E{\"type\":\"btn\",\"data\":{\"down\":false,\"button\":\"left\"}}");
        queue_events("E{\"type\":\"key\",\"data\":{\"down\":true,\"key\":{\"type\":\"qcode\",\"data\":\"meta_l\"}}}");
        queue_events("E{\"type\":\"key\",\"data\":{\"down\":true,\"key\":{\"type\":\"qcode\",\"data\":\"w\"}}}");
        queue_events("E{\"type\":\"key\",\"data\":{\"down\":false,\"key\":{\"type\":\"qcode\",\"data\":\"w\"}}}");
        queue_events("E{\"type\":\"key\",\"data\":{\"down\":false,\"key\":{\"type\":\"qcode\",\"data\":\"meta_l\"}}}");
    }
    return true;
}

} // namespace wsm::runtime
