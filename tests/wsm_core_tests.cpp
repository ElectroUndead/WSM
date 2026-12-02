#include "wsm/host_probe.hpp"
#include "wsm/protocol.hpp"
#include "wsm/compositor.hpp"
#include "wsm/services.hpp"
#include "wsm/app_registry.hpp"
#include "wsm/crop_settle.hpp"
#include "wsm/guest_bridge.hpp"
#include "wsm/shell_integration.hpp"
#include "wsm/qmp_unix.hpp"
#include "wsm/provisioner.hpp"
#include "wsm/rounded_corners.hpp"
#include "wsm/wheel_scroll.hpp"

#include <winsock2.h>
#include <afunix.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <aclapi.h>

#include <cassert>
#include <algorithm>
#include <cmath>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <map>
#include <thread>
#include <vector>

#pragma comment(lib, "ws2_32.lib")

#define WSM_CHECK(cond) do { \
    if (!(cond)) { \
        std::cerr << "CHECK FAILED at line " << __LINE__ << ": " #cond "\n"; \
        return 1; \
    } \
} while (0)

int main() {
    std::cout << std::unitbuf;
    std::cout << "[test] 1. Protocol header validation...\n";
    wsm::proto::FrameHeader hdr{};
    hdr.channel = static_cast<uint16_t>(wsm::proto::Channel::Window);
    hdr.type = static_cast<uint16_t>(wsm::proto::MsgType::WindowFrame);
    hdr.payload_size = 1024;
    WSM_CHECK(wsm::proto::validate_header(hdr));
    hdr.payload_size = wsm::proto::WSM_MAX_PAYLOAD_SIZE + 1;
    WSM_CHECK(!wsm::proto::validate_header(hdr));

    std::cout << "[test] 2. WHPX live partition verification...\n";
    auto whpx = wsm::core::probe_whpx(true);
    WSM_CHECK(whpx.dll_present);
    WSM_CHECK(whpx.hypervisor_present);
    WSM_CHECK(whpx.partition_create_verified);

    std::cout << "[test] 3. Vulkan & discrete GPU verification...\n";
    auto gpu = wsm::core::probe_primary_gpu();
    WSM_CHECK(gpu.vulkan_supported);
    WSM_CHECK(gpu.dedicated_vram_bytes > 0);
    std::cout << "       GPU=" << gpu.name
              << " Vulkan=" << gpu.vulkan_api_major << "." << gpu.vulkan_api_minor << "." << gpu.vulkan_api_patch
              << " Win32ExtMem=" << gpu.ext_external_memory_win32 << "\n";

    std::cout << "[test] 4. SharedFolderManager path traversal security...\n";
    wsm::services::SharedFolderManager sfm;
    std::string err;
    WSM_CHECK(!sfm.add_mapping({"bad", "C:\\", "/Volumes/C", false}, err)); // Must block C:\ root
    WSM_CHECK(sfm.add_mapping({"shared", "F:\\WSM\\runtime\\shared", "/Volumes/WSM-Shared", false}, err));
    std::string resolved;
    WSM_CHECK(sfm.resolve_safe_host_path("shared", "docs/readme.txt", resolved));
    WSM_CHECK(!sfm.resolve_safe_host_path("shared", "../../Windows/System32", resolved)); // Must block traversal

    std::cout << "[test] 5. Mach-O x86_64 & ARM64 & Universal header parser...\n";
    std::filesystem::create_directories("F:\\WSM\\cache\\tmp");
    auto write_u32s = [](const std::string& p, const std::vector<uint32_t>& words) {
        std::ofstream f(p, std::ios::binary | std::ios::trunc);
        f.write(reinterpret_cast<const char*>(words.data()), words.size() * sizeof(uint32_t));
    };
    write_u32s("F:\\WSM\\cache\\tmp\\test_x64.macho", {0xFEEDFACFu, 0x01000007u});
    write_u32s("F:\\WSM\\cache\\tmp\\test_arm64.macho", {0xFEEDFACFu, 0x0100000Cu});
    WSM_CHECK(wsm::runtime::inspect_macho_architecture("F:\\WSM\\cache\\tmp\\test_x64.macho") == wsm::runtime::BinaryArch::X86_64);
    WSM_CHECK(wsm::runtime::inspect_macho_architecture("F:\\WSM\\cache\\tmp\\test_arm64.macho") == wsm::runtime::BinaryArch::Arm64);

    std::cout << "[test] 6. VK -> macOS keycode translation...\n";
    WSM_CHECK(wsm::compositor::vk_to_mac_keycode('A') == 0x00);
    WSM_CHECK(wsm::compositor::vk_to_mac_keycode(VK_RETURN) == 0x24);
    WSM_CHECK(wsm::compositor::vk_to_mac_keycode(VK_LWIN) == 0x37);

    std::cout << "[test] 7. End-to-end GuestBridge -> DirectComposition TCP loopback...\n";
    {
        WSADATA wsa{};
        WSM_CHECK(WSAStartup(MAKEWORD(2, 2), &wsa) == 0);
        SOCKET srv = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        WSM_CHECK(srv != INVALID_SOCKET);
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_port = htons(17445);
        inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr);
        int opt = 1;
        setsockopt(srv, SOL_SOCKET, SO_REUSEADDR, reinterpret_cast<const char*>(&opt), sizeof(opt));
        WSM_CHECK(bind(srv, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0);
        WSM_CHECK(listen(srv, 1) == 0);

        wsm::compositor::RootlessCompositor comp;
        wsm::services::ClipboardBridge clip;
        wsm::services::WasapiAudioBridge audio;
        std::string comp_err;
        WSM_CHECK(comp.start({}, comp_err));

        wsm::runtime::GuestBridge bridge(comp, clip, audio);
        bridge.start("127.0.0.1", 17445);

        std::thread mock_guest([srv]() {
            SOCKET cli = accept(srv, nullptr, nullptr);
            if (cli == INVALID_SOCKET) return;

            const char* title = "Calculator (Loopback Test)";
            wsm::proto::WindowDescriptor desc{};
            desc.window_id = 4242;
            desc.pid = 777;
            desc.bounds = {100, 100, 320, 240};
            desc.visible = 1;
            desc.title_len = static_cast<uint16_t>(std::strlen(title));

            std::vector<uint8_t> wbuf(sizeof(desc) + desc.title_len);
            std::memcpy(wbuf.data(), &desc, sizeof(desc));
            std::memcpy(wbuf.data() + sizeof(desc), title, desc.title_len);

            wsm::proto::FrameHeader hdr{};
            hdr.channel = static_cast<uint16_t>(wsm::proto::Channel::Window);
            hdr.type = static_cast<uint16_t>(wsm::proto::MsgType::WindowCreated);
            hdr.payload_size = static_cast<uint32_t>(wbuf.size());
            send(cli, reinterpret_cast<const char*>(&hdr), sizeof(hdr), 0);
            send(cli, reinterpret_cast<const char*>(wbuf.data()), static_cast<int>(wbuf.size()), 0);

            Sleep(200);

            wsm::proto::WindowFrameHeader fh{};
            fh.window_id = 4242;
            fh.width = 320;
            fh.height = 240;
            fh.stride = 320 * 4;
            fh.pixel_format = 0;

            std::vector<uint8_t> fbuf(sizeof(fh) + fh.stride * fh.height, 0xCC);
            std::memcpy(fbuf.data(), &fh, sizeof(fh));

            hdr.type = static_cast<uint16_t>(wsm::proto::MsgType::WindowFrame);
            hdr.payload_size = static_cast<uint32_t>(fbuf.size());
            send(cli, reinterpret_cast<const char*>(&hdr), sizeof(hdr), 0);
            send(cli, reinterpret_cast<const char*>(fbuf.data()), static_cast<int>(fbuf.size()), 0);

            Sleep(300);
            closesocket(cli);
        });

        for (int i = 0; i < 60 && bridge.frames_received() < 2; ++i) Sleep(25);
        Sleep(150);
        auto wins = comp.list_windows();
        std::cout << "       frames_received=" << bridge.frames_received() << " wins=" << wins.size() << "\n";
        WSM_CHECK(wins.size() == 1);
        WSM_CHECK(wins[0].window_id == 4242);
        WSM_CHECK(wins[0].frames_presented >= 1);
        std::cout << "       Loopback window '" << wins[0].title << "' presented "
                  << wins[0].frames_presented << " hardware frame(s) over TCP!\n";

        bridge.stop();
        mock_guest.join();
        closesocket(srv);
        comp.destroy_window(4242);
        Sleep(50);
        comp.stop();
        WSACleanup();
    }

    std::cout << "[test] 8. Apple .icns -> Windows .ico converter...\n";
    {
        // Construct a minimal valid .icns containing an ic08 PNG chunk
        std::vector<uint8_t> icns = {
            'i','c','n','s', 0,0,0,32,
            'i','c','0','8', 0,0,0,24,
            0x89,'P','N','G',0x0D,0x0A,0x1A,0x0A,
            0,0,0,0, 0,0,0,0
        };
        std::ofstream f("F:\\WSM\\cache\\tmp\\test.icns", std::ios::binary | std::ios::trunc);
        f.write(reinterpret_cast<const char*>(icns.data()), icns.size());
        f.close();
        WSM_CHECK(wsm::runtime::convert_icns_to_ico("F:\\WSM\\cache\\tmp\\test.icns", "F:\\WSM\\cache\\tmp\\test.ico"));
        WSM_CHECK(std::filesystem::file_size("F:\\WSM\\cache\\tmp\\test.ico") == 22 + 16);
    }

    std::cout << "[test] 9. QmpUnixClient ASCII typing & input-send-event reliability...\n";
    {
        wsm::core::QmpKeySpec spec{};
        WSM_CHECK(wsm::core::ascii_to_qmp_key('a', spec) && !spec.shift && std::strcmp(spec.qcode, "a") == 0);
        WSM_CHECK(wsm::core::ascii_to_qmp_key('G', spec) && spec.shift && std::strcmp(spec.qcode, "g") == 0);
        WSM_CHECK(wsm::core::ascii_to_qmp_key('(', spec) && spec.shift && std::strcmp(spec.qcode, "9") == 0);
        WSM_CHECK(wsm::core::ascii_to_qmp_key(')', spec) && spec.shift && std::strcmp(spec.qcode, "0") == 0);
        WSM_CHECK(wsm::core::ascii_to_qmp_key(':', spec) && spec.shift && std::strcmp(spec.qcode, "semicolon") == 0);
        WSM_CHECK(wsm::core::ascii_to_qmp_key(';', spec) && !spec.shift && std::strcmp(spec.qcode, "semicolon") == 0);
        WSM_CHECK(wsm::core::ascii_to_qmp_key('\n', spec) && !spec.shift && std::strcmp(spec.qcode, "ret") == 0);
        WSM_CHECK(!wsm::core::ascii_to_qmp_key('\x01', spec));

        WSADATA wsa{};
        WSM_CHECK(WSAStartup(MAKEWORD(2, 2), &wsa) == 0);
        std::string sock_path = (std::filesystem::temp_directory_path() /
            ("wsm_qmp_test_" + std::to_string(GetCurrentProcessId()) + ".sock")).string();
        std::error_code ec;
        std::filesystem::remove(sock_path, ec);

        SOCKET srv = socket(AF_UNIX, SOCK_STREAM, 0);
        WSM_CHECK(srv != INVALID_SOCKET);
        SOCKADDR_UN addr{};
        addr.sun_family = AF_UNIX;
        WSM_CHECK(sock_path.size() < sizeof(addr.sun_path));
        std::memcpy(addr.sun_path, sock_path.c_str(), sock_path.size() + 1);
        WSM_CHECK(bind(srv, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0);
        WSM_CHECK(listen(srv, 4) == 0);

        std::vector<std::string> commands;
        std::thread mock_qmp([srv, &commands]() {
            auto read_line = [](SOCKET c, std::string& line) -> bool {
                line.clear();
                char ch = 0;
                while (recv(c, &ch, 1, 0) == 1) {
                    if (ch == '\n') return true;
                    if (ch != '\r') line.push_back(ch);
                }
                return false;
            };
            // Serve 2 connections: send_key_combo + type_ascii_text
            for (int conn_i = 0; conn_i < 2; ++conn_i) {
                SOCKET cli = accept(srv, nullptr, nullptr);
                if (cli == INVALID_SOCKET) break;
                const char* greet = "{\"QMP\":{\"version\":{\"qemu\":{\"micro\":0,\"minor\":2,\"major\":9}},\"capabilities\":[]}}\n";
                send(cli, greet, static_cast<int>(std::strlen(greet)), 0);
                std::string line;
                while (read_line(cli, line)) {
                    commands.push_back(line);
                    const char* ret = "{\"return\":{}}\n";
                    send(cli, ret, static_cast<int>(std::strlen(ret)), 0);
                }
                closesocket(cli);
            }
        });

        wsm::core::QmpUnixClient qmp(sock_path);
        WSM_CHECK(qmp.send_key_combo({"ctrl", "c"}, 0));

        const std::string disk_cmd =
            "if [ -d '/Volumes/Macintosh HD/Applications' ]; then true; else "
            "T=; for d in $(diskutil list internal physical | grep '^/dev/disk' | cut -d' ' -f1); do "
            "diskutil list $d | grep -qE 'OPENCORE|Installer|RECOVERY' || T=$d; done; "
            "[ -n \"$T\" ] && diskutil eraseDisk APFS 'Macintosh HD' GPT $T; fi\n";
        WSM_CHECK(qmp.type_ascii_text(disk_cmd, 0, 0));

        mock_qmp.join();
        closesocket(srv);
        std::filesystem::remove(sock_path, ec);
        WSACleanup();

        // Verify: only 2 qmp_capabilities handshakes (one for send_key_combo, one for whole type_ascii_text),
        // zero async send-key calls, and every key down has a matching up with shift left released.
        int caps_count = 0, send_key_count = 0;
        bool shift_down = false;
        std::map<std::string, int> key_balance;
        for (const auto& cmd : commands) {
            if (cmd.find("qmp_capabilities") != std::string::npos) ++caps_count;
            if (cmd.find("\"send-key\"") != std::string::npos) ++send_key_count;
            if (cmd.find("\"input-send-event\"") == std::string::npos) continue;
            // Ignore the initial all-modifiers release command (contains shift_r)
            if (cmd.find("\"shift_r\"") != std::string::npos) continue;
            size_t pos = 0;
            while ((pos = cmd.find("\"down\":", pos)) != std::string::npos) {
                bool down = (cmd.compare(pos + 7, 4, "true") == 0);
                size_t kpos = cmd.find("\"data\":\"", pos + 7);
                WSM_CHECK(kpos != std::string::npos);
                size_t kend = cmd.find('"', kpos + 8);
                std::string qcode = cmd.substr(kpos + 8, kend - (kpos + 8));
                key_balance[qcode] += (down ? 1 : -1);
                if (qcode == "shift") shift_down = down;
                WSM_CHECK(key_balance[qcode] >= 0 && key_balance[qcode] <= 1);
                pos = kend;
            }
        }
        WSM_CHECK(caps_count == 2);
        WSM_CHECK(send_key_count == 0);
        WSM_CHECK(!shift_down);
        for (const auto& kv : key_balance) {
            WSM_CHECK(kv.second == 0);
        }
    }

    std::cout << "[test] 10. Provisioner step_wait_first_boot recovery & quiet-disk tolerances...\n";
    {
        using wsm::runtime::FirstBootAction;
        using wsm::runtime::FirstBootWaitState;
        using wsm::runtime::evaluate_first_boot_tick;

        const uint64_t GB = 1024ull * 1024 * 1024;
        const uint64_t MB = 1024ull * 1024;
        const uint64_t base_disk = 35ull * GB;

        // 1) Wedged VM: first !vm_up asks to StartVm, second consecutive !vm_up triggers ForceRestartVm.
        {
            FirstBootWaitState st;
            WSM_CHECK(evaluate_first_boot_tick(st, 0, true, base_disk, -1.0, false).action == FirstBootAction::Wait);
            WSM_CHECK(evaluate_first_boot_tick(st, 20, false, base_disk, -1.0, false).action == FirstBootAction::StartVm);
            WSM_CHECK(evaluate_first_boot_tick(st, 40, false, base_disk, -1.0, false).action == FirstBootAction::ForceRestartVm);
            // Transient QMP hiccup resets once VM answers again.
            WSM_CHECK(evaluate_first_boot_tick(st, 60, false, base_disk, -1.0, false).action == FirstBootAction::StartVm);
            WSM_CHECK(evaluate_first_boot_tick(st, 80, true, base_disk, -1.0, false).action == FirstBootAction::Wait);
            WSM_CHECK(evaluate_first_boot_tick(st, 100, false, base_disk, -1.0, false).action == FirstBootAction::StartVm);
        }

        // 2) Small idle disk writes (< 4 MiB) do not reset quiet_since; large writes (>= 4 MiB) do.
        {
            FirstBootWaitState st;
            evaluate_first_boot_tick(st, 0, true, base_disk, -1.0, false);
            uint64_t installed = base_disk + 14ull * GB;
            // Large install write resets quiet_since to t=100.
            auto r1 = evaluate_first_boot_tick(st, 100, true, installed, -1.0, false);
            WSM_CHECK(r1.action == FirstBootAction::Wait);
            WSM_CHECK(r1.min_percent >= 91.9);

            // Simulate Setup Assistant idle writes (+192 KiB every 60s) for > 240s: must still ask CheckScreen.
            WSM_CHECK(evaluate_first_boot_tick(st, 160, true, installed + 192 * 1024, -1.0, false).action == FirstBootAction::Wait);
            WSM_CHECK(evaluate_first_boot_tick(st, 220, true, installed + 384 * 1024, -1.0, false).action == FirstBootAction::Wait);
            WSM_CHECK(evaluate_first_boot_tick(st, 350, true, installed + 576 * 1024, -1.0, false).action == FirstBootAction::CheckScreen);
            // Screen woke to Setup Assistant (0.96 nonblack) -> Ready.
            WSM_CHECK(evaluate_first_boot_tick(st, 351, true, installed + 576 * 1024, 0.96, true).action == FirstBootAction::Ready);

            // A >= 4 MiB write resets quiet_since.
            WSM_CHECK(evaluate_first_boot_tick(st, 360, true, installed + 5ull * MB, -1.0, false).action == FirstBootAction::Wait);
            WSM_CHECK(evaluate_first_boot_tick(st, 420, true, installed + 5ull * MB, -1.0, false).action == FirstBootAction::Wait);
        }

        // 3) Persistent black screen after disk settled triggers ForceRestartVm after 300s.
        {
            FirstBootWaitState st;
            evaluate_first_boot_tick(st, 0, true, base_disk, -1.0, false);
            uint64_t installed = base_disk + 10ull * GB;
            WSM_CHECK(evaluate_first_boot_tick(st, 20, true, installed, -1.0, false).action == FirstBootAction::Wait);
            // At t=261 (quiet > 240s): CheckScreen -> 0.0 -> Wait (starts black_since_s=261).
            WSM_CHECK(evaluate_first_boot_tick(st, 261, true, installed, -1.0, false).action == FirstBootAction::CheckScreen);
            WSM_CHECK(evaluate_first_boot_tick(st, 262, true, installed, 0.0, true).action == FirstBootAction::Wait);
            // Still black at t=500 (< 300s black) -> Wait.
            WSM_CHECK(evaluate_first_boot_tick(st, 500, true, installed, 0.0, true).action == FirstBootAction::Wait);
            // Still black at t=562 (>= 300s black) -> ForceRestartVm.
            WSM_CHECK(evaluate_first_boot_tick(st, 562, true, installed, 0.0, true).action == FirstBootAction::ForceRestartVm);
        }
    }

    std::cout << "[test] 11. Provisioner first-sign-in wait policy (button pacing, deadline)...\n";
    {
        using wsm::runtime::evaluate_first_sign_in_tick;

        int64_t last_button = -1000;   // nothing pressed yet
        // macOS is slow on TCG: no button press during the first two minutes, no early give-up.
        WSM_CHECK(!evaluate_first_sign_in_tick(0, last_button).press_button);
        WSM_CHECK(!evaluate_first_sign_in_tick(0, last_button).give_up);
        WSM_CHECK(!evaluate_first_sign_in_tick(100, last_button).press_button);
        WSM_CHECK(!evaluate_first_sign_in_tick(119, last_button).give_up);
        // From two minutes on the first-run button may be pressed once.
        auto first = evaluate_first_sign_in_tick(120, last_button);
        WSM_CHECK(first.press_button);
        WSM_CHECK(!first.give_up);
        last_button = 120;
        // Not again within the pacing window, and only after it has elapsed.
        WSM_CHECK(!evaluate_first_sign_in_tick(140, last_button).press_button);
        WSM_CHECK(!evaluate_first_sign_in_tick(179, last_button).press_button);
        WSM_CHECK(evaluate_first_sign_in_tick(180, last_button).press_button);
        last_button = 180;
        WSM_CHECK(!evaluate_first_sign_in_tick(181, last_button).press_button);
        // Still waiting just before the deadline, gave up at it, and never press while giving up.
        WSM_CHECK(!evaluate_first_sign_in_tick(1199, last_button).give_up);
        auto last = evaluate_first_sign_in_tick(1200, last_button);
        WSM_CHECK(last.give_up);
        WSM_CHECK(!last.press_button);
    }

    std::cout << "[test] 12. Provisioner private-file ACL for the runtime SSH key...\n";
    {
        using wsm::runtime::restrict_private_file_acl;
        const std::string f = "wsm_acl_test.txt";
        { std::ofstream(f, std::ios::binary) << "PRIVATE KEY"; }
        WSM_CHECK(restrict_private_file_acl(f));

        PACL acl = nullptr;
        PSECURITY_DESCRIPTOR sd = nullptr;
        std::wstring wf(f.begin(), f.end());
        WSM_CHECK(GetNamedSecurityInfoW(wf.c_str(), SE_FILE_OBJECT, DACL_SECURITY_INFORMATION,
                                        nullptr, nullptr, &acl, nullptr, &sd) == ERROR_SUCCESS);
        ACL_SIZE_INFORMATION si{};
        WSM_CHECK(GetAclInformation(acl, &si, sizeof(si), AclSizeInformation));
        // Exactly one entry: this account. No Everyone, no inherited Users/Administrators.
        WSM_CHECK(si.AceCount == 1);

        HANDLE token = nullptr;
        WSM_CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token) != 0);
        DWORD size = 0;
        GetTokenInformation(token, TokenUser, nullptr, 0, &size);
        std::vector<uint8_t> buf(size ? size : 1);
        WSM_CHECK(GetTokenInformation(token, TokenUser, buf.data(), size, &size) != 0);
        CloseHandle(token);
        auto* me = reinterpret_cast<TOKEN_USER*>(buf.data())->User.Sid;

        void* ace = nullptr;
        WSM_CHECK(GetAce(acl, 0, &ace));
        auto* allowed = static_cast<ACCESS_ALLOWED_ACE*>(ace);
        WSM_CHECK(allowed->Header.AceType == ACCESS_ALLOWED_ACE_TYPE);
        WSM_CHECK(EqualSid(reinterpret_cast<PSID>(&allowed->SidStart), me));
        // Full control, so WSM can rewrite the key file itself later. The ACL API maps the
        // generic right to its file-specific equivalent when it stores the entry.
        WSM_CHECK(allowed->Mask == GENERIC_ALL || allowed->Mask == FILE_ALL_ACCESS);
        LocalFree(sd);
        std::filesystem::remove(f);
    }

    std::cout << "[test] 13. Window crop settling (occlusion clean-copy gate)...\n";
    {
        // A crop is trusted only once its pixels have been identical for kQuietMs: the runtime
        // paints a restack before the window list reports it, and baking a crop from that gap
        // stores the app in front as this window's own pixels.
        wsm::runtime::CropSettle s;
        const uint8_t a[16] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};
        uint8_t b[16];
        std::memcpy(b, a, sizeof(b));

        WSM_CHECK(!s.observe(a, sizeof(a), 1000));                     // never trust the first sight
        WSM_CHECK(!s.observe(b, sizeof(b), 1100));                     // pixels already led the list
        WSM_CHECK(!s.observe(b, sizeof(b), 1000 + wsm::runtime::CropSettle::kQuietMs - 1));
        WSM_CHECK(s.observe(b, sizeof(b), 1000 + wsm::runtime::CropSettle::kQuietMs));  // quiet long enough
        WSM_CHECK(s.quiet(1000 + wsm::runtime::CropSettle::kQuietMs));

        b[7] ^= 0xff;                                                   // a single pixel moves
        WSM_CHECK(!s.observe(b, sizeof(b), 2000));                     // not trusted again
        WSM_CHECK(!s.observe(b, sizeof(b), 2100));
        WSM_CHECK(s.observe(b, sizeof(b), 2000 + wsm::runtime::CropSettle::kQuietMs));

        // A new geometry (different buffer size) is a different crop, not a change of pixels.
        const std::vector<uint8_t> wide(32, 7);
        WSM_CHECK(!s.observe(wide.data(), wide.size(), 3000));
        WSM_CHECK(s.observe(wide.data(), wide.size(), 3000 + wsm::runtime::CropSettle::kQuietMs));
    }

    std::cout << "[test] 14. Rounded corner mask (radius detection, antialiased edge, squared windows)...\n";
    {
        // A window of flat colour on a flat desktop, with all four corners rounded the way macOS
        // draws them.
        const int w = 160, h = 120;
        const uint8_t window[3] = {60, 70, 80};
        const uint8_t desktop[3] = {20, 30, 40};
        auto fill = [&](std::vector<uint8_t>& px, bool rounded) {
            px.assign(static_cast<size_t>(w) * h * 4, 0);
            const int r = 20;
            for (int y = 0; y < h; ++y) {
                for (int x = 0; x < w; ++x) {
                    // Distance from the nearest corner circle's centre.
                    double cover = 1.0;
                    if (rounded) {
                        for (int c = 0; c < 4; ++c) {
                            const int lx = (c & 1) ? w - 1 - x : x;
                            const int ly = (c & 2) ? h - 1 - y : y;
                            if (lx >= r || ly >= r) continue;
                            const double dx = lx + 0.5 - r, dy = ly + 0.5 - r;
                            const double d = std::sqrt(dx * dx + dy * dy);
                            cover = std::min(cover, std::clamp(r - d + 0.5, 0.0, 1.0));
                        }
                    }
                    uint8_t* p = px.data() + (static_cast<size_t>(y) * w + x) * 4;
                    for (int k = 0; k < 3; ++k) {
                        p[k] = static_cast<uint8_t>(window[k] * cover + desktop[k] * (1.0 - cover) + 0.5);
                    }
                    p[3] = 255;
                }
            }
        };

        std::vector<uint8_t> px;
        fill(px, true);
        const auto stats = wsm::image::apply_rounded_corners(px.data(), w, h);
        // Every corner measured, and they agree: one window is cut from one shape.
        for (int c = 0; c < 4; ++c) WSM_CHECK(stats.radius[c] >= 16 && stats.radius[c] <= 24);
        WSM_CHECK(stats.radius[0] == stats.radius[1] && stats.radius[1] == stats.radius[2] &&
                  stats.radius[2] == stats.radius[3]);
        WSM_CHECK(stats.cleared > 0);
        WSM_CHECK(stats.blended > 0);
        auto alpha_at = [&](int x, int y) { return px[(static_cast<size_t>(y) * w + x) * 4 + 3]; };
        // The rounded corner is cut out, the desktop behind it is gone.
        WSM_CHECK(alpha_at(0, 0) == 0);
        WSM_CHECK(alpha_at(2, 2) == 0);
        WSM_CHECK(alpha_at(0, 10) == 0);
        WSM_CHECK(alpha_at(w - 1, h - 1) == 0);
        // The edge is a gradient, not a staircase: somewhere along the diagonal the alpha is partial.
        bool partial = false;
        for (int t = 0; t < 24; ++t) partial |= alpha_at(t, t) > 8 && alpha_at(t, t) < 248;
        WSM_CHECK(partial);
        // Every pixel on the edge is the window's own colour, premultiplied: no desktop grey is left
        // mixed in anywhere along the arc.
        int edge_pixels = 0;
        for (int y = 0; y < 24; ++y)
            for (int x = 0; x < 24; ++x) {
                const uint8_t* p = px.data() + (static_cast<size_t>(y) * w + x) * 4;
                if (p[3] == 0 || p[3] == 255) continue;
                ++edge_pixels;
                for (int k = 0; k < 3; ++k) {
                    WSM_CHECK(std::abs(static_cast<int>(p[k]) - static_cast<int>(window[k] * p[3] / 255.0)) <= 3);
                }
            }
        WSM_CHECK(edge_pixels > 8);
        // Deep inside nothing changed: still opaque window.
        WSM_CHECK(alpha_at(w / 2, h / 2) == 255);

        // A window with no rounding at all, and no contrast against what is behind it, is left
        // exactly as it came in: there is no edge to read and nothing worth cutting.
        std::vector<uint8_t> square;
        fill(square, false);
        const std::vector<uint8_t> before = square;
        const auto square_stats = wsm::image::apply_rounded_corners(square.data(), w, h);
        WSM_CHECK(square_stats.radius[0] == 0 && square_stats.radius[3] == 0);
        WSM_CHECK(square == before);

        // A corner that sits over another window of the same colour can't be read on its own, but
        // it is still this window's corner: the radius the other corners measured gets used there.
        std::vector<uint8_t> blocked;
        fill(blocked, true);
        for (int y = h - 26; y < h; ++y)
            for (int x = w - 26; x < w; ++x) {
                uint8_t* p = blocked.data() + (static_cast<size_t>(y) * w + x) * 4;
                p[0] = window[0];
                p[1] = window[1];
                p[2] = window[2];
            }
        const auto blocked_stats = wsm::image::apply_rounded_corners(blocked.data(), w, h);
        WSM_CHECK(blocked_stats.radius[3] >= 16 && blocked_stats.radius[3] <= 24);
        WSM_CHECK(blocked_stats.radius[3] == blocked_stats.radius[0]);
        WSM_CHECK(blocked[(static_cast<size_t>(h - 1) * w + w - 1) * 4 + 3] == 0);
    }

    std::cout << "[test] 15. Wheel detents add up instead of every event becoming a notch...\n";
    {
        // A whole detent is one notch, both ways: the old path sent three, which overshot.
        float rem = 0.0f;
        WSM_CHECK(wsm::input::take_wheel_notches(rem, 1.0f) == 1);
        WSM_CHECK(rem == 0.0f);
        WSM_CHECK(wsm::input::take_wheel_notches(rem, -1.0f) == -1);
        WSM_CHECK(rem == 0.0f);
        // Fractions add up instead of each becoming a notch of its own.
        WSM_CHECK(wsm::input::take_wheel_notches(rem, 0.25f) == 0);
        WSM_CHECK(wsm::input::take_wheel_notches(rem, 0.25f) == 0);
        WSM_CHECK(wsm::input::take_wheel_notches(rem, 0.25f) == 0);
        WSM_CHECK(std::abs(rem - 0.75f) < 1e-4f);
        WSM_CHECK(wsm::input::take_wheel_notches(rem, 0.25f) == 1);
        WSM_CHECK(std::abs(rem) < 1e-4f);
        // Backwards too, and a spin that turns a lot in one event keeps the count.
        WSM_CHECK(wsm::input::take_wheel_notches(rem, -0.4f) == 0);
        WSM_CHECK(wsm::input::take_wheel_notches(rem, -0.4f) == 0);
        WSM_CHECK(wsm::input::take_wheel_notches(rem, -0.4f) == -1);
        rem = 0.0f;
        WSM_CHECK(wsm::input::take_wheel_notches(rem, -3.0f) == -3);
        WSM_CHECK(std::abs(rem) < 1e-4f);
        // Long spins never leave a remainder behind.
        for (int i = 0; i < 100; ++i) wsm::input::take_wheel_notches(rem, 0.1f);
        WSM_CHECK(std::abs(rem) < 1e-3f);
    }

    std::cout << "[test] 16. P6 PPM screendump parser (pipe path)...\n";
    {
        // QEMU's exact header for a 3x2 screendump, body bytes chosen to include whitespace
        // values (0x20, 0x0a) so an over-eager header parser would eat the first pixels.
        const std::string ppm_hdr = "P6\n3 2\n255\n";
        std::vector<uint8_t> buf(ppm_hdr.begin(), ppm_hdr.end());
        const uint8_t body[18] = {0x20, 0x0a, 0x09, 0xff, 0x00, 0x0d,
                                  0x10, 0x20, 0x30, 0x40, 0x50, 0x60,
                                  0x70, 0x80, 0x90, 0xa0, 0xb0, 0xc0};
        buf.insert(buf.end(), body, body + sizeof(body));
        wsm::core::PpmView v{};
        WSM_CHECK(wsm::core::parse_ppm_p6(buf, v));
        WSM_CHECK(v.width == 3 && v.height == 2 && v.pixel_bytes == 18);
        WSM_CHECK(v.pixels == buf.data() + ppm_hdr.size());
        WSM_CHECK(std::memcmp(v.pixels, body, sizeof(body)) == 0);

        // A comment line is legal in PPM and must be skipped.
        const std::string commented = std::string("P6\n# written by qemu\n2 1\n255\n") +
                                      std::string("\x01\x02\x03\x04\x05\x06");
        std::vector<uint8_t> cbuf(commented.begin(), commented.end());
        WSM_CHECK(wsm::core::parse_ppm_p6(cbuf, v));
        WSM_CHECK(v.width == 2 && v.height == 1 && v.pixels[0] == 0x01 && v.pixels[5] == 0x06);

        // Truncated body, wrong magic, and a non-P6 colour map are all rejected rather than
        // cropped from whatever happens to follow in memory.
        std::vector<uint8_t> short_buf(buf.begin(), buf.end() - 1);
        WSM_CHECK(!wsm::core::parse_ppm_p6(short_buf, v));
        std::vector<uint8_t> p3(buf);
        p3[1] = '3';
        WSM_CHECK(!wsm::core::parse_ppm_p6(p3, v));
        std::vector<uint8_t> badmax(buf);
        badmax[ppm_hdr.size() - 4] = '6';   // 255 -> 655, more than a byte per sample
        WSM_CHECK(!wsm::core::parse_ppm_p6(badmax, v));
        WSM_CHECK(!wsm::core::parse_ppm_p6(nullptr, 0, v));
        WSM_CHECK(!wsm::core::parse_ppm_p6(std::vector<uint8_t>{'P', '6', '\n'}, v));
    }

    std::cout << "[test] 17. Guest display plan (host monitor -> reims-vgpu mode)...\n";
    {
        using wsm::core::HostDisplayInfo;
        using wsm::core::plan_guest_display;
        // This PC: 3440x1440 at 100% scaling, 164 Hz. The guest gets exactly that, through a window
        // (the headless device is fixed at 1920x1080@60 and ignores [display] resolution).
        HostDisplayInfo ultrawide{};
        ultrawide.valid = true;
        ultrawide.width_px = ultrawide.width_points = 3440;
        ultrawide.height_px = ultrawide.height_points = 1440;
        ultrawide.refresh_hz = 164;
        auto p = plan_guest_display(ultrawide);
        WSM_CHECK(p.windowed && p.width == 3440 && p.height == 1440 && p.host_refresh_hz == 164);

        // A smaller monitor keeps today's headless 1920x1080@60 rather than shrinking the guest.
        HostDisplayInfo laptop{};
        laptop.valid = true;
        laptop.width_px = laptop.width_points = 1440;
        laptop.height_px = laptop.height_points = 900;
        laptop.refresh_hz = 60;
        p = plan_guest_display(laptop);
        WSM_CHECK(!p.windowed && p.width == 1920 && p.height == 1080 && p.host_refresh_hz == 60);
        // Taller but narrower (a portrait screen) is not a bigger mode either.
        HostDisplayInfo portrait{};
        portrait.valid = true;
        portrait.width_px = portrait.width_points = 1200;
        portrait.height_px = portrait.height_points = 1920;
        p = plan_guest_display(portrait);
        WSM_CHECK(!p.windowed && p.width == 1920 && p.height == 1080);
        // Exactly the fixed mode at 60 Hz: nothing to gain from a window.
        HostDisplayInfo same = ultrawide;
        same.width_px = same.width_points = 1920;
        same.height_px = same.height_points = 1080;
        same.refresh_hz = 60;
        p = plan_guest_display(same);
        WSM_CHECK(!p.windowed && p.width == 1920 && p.height == 1080);
        // ...but 1080p at 144 Hz is, because the fixed mode is 60 Hz.
        same.refresh_hz = 144;
        p = plan_guest_display(same);
        WSM_CHECK(p.windowed && p.width == 1920 && p.height == 1080 && p.host_refresh_hz == 144);
        // 1080p at 150% scaling is 1280x720 points: a window would shrink the guest, so headless.
        HostDisplayInfo scaled{};
        scaled.valid = true;
        scaled.width_px = 1920; scaled.height_px = 1080;
        scaled.width_points = 1280; scaled.height_points = 720;
        scaled.dpi = 144;
        p = plan_guest_display(scaled);
        WSM_CHECK(!p.windowed && p.width == 1920 && p.height == 1080);
        // 4K at 100% is served at its own size, with an even height for the mode.
        HostDisplayInfo uhd{};
        uhd.valid = true;
        uhd.width_px = uhd.width_points = 3840;
        uhd.height_px = uhd.height_points = 2161;
        uhd.refresh_hz = 120;
        p = plan_guest_display(uhd);
        WSM_CHECK(p.windowed && p.width == 3840 && p.height == 2160 && p.host_refresh_hz == 120);
        // No display at all (a session without a monitor) and absurd reports stay headless.
        p = plan_guest_display(HostDisplayInfo{});
        WSM_CHECK(!p.windowed && p.width == 1920 && p.height == 1080);
        HostDisplayInfo bogus{};
        bogus.valid = true;
        bogus.width_px = bogus.width_points = 20000;
        bogus.height_px = bogus.height_points = 12000;
        p = plan_guest_display(bogus);
        WSM_CHECK(!p.windowed && p.width == 1920 && p.height == 1080);
        // The probe itself must agree with the machine it runs on about being usable at all.
        const auto host = wsm::core::probe_primary_display();
        WSM_CHECK(host.valid && host.width_px >= 1024 && host.height_px >= 720);
        WSM_CHECK(host.dpi >= 96 && host.refresh_hz >= 24);
        WSM_CHECK(host.width_points <= host.width_px && host.height_points <= host.height_px);
        std::cout << "  host display " << host.width_px << "x" << host.height_px << " px, "
                  << host.width_points << "x" << host.height_points << " points, " << host.refresh_hz
                  << " Hz, " << host.dpi << " dpi -> guest " << plan_guest_display(host).width << "x"
                  << plan_guest_display(host).height
                  << (plan_guest_display(host).windowed ? " windowed" : " headless") << "\n";
    }

    std::cout << "[test] ALL 17 CORE & INTEGRATION TESTS PASSED!\n";
    return 0;
}
