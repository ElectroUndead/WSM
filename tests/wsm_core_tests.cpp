#include "wsm/host_probe.hpp"
#include "wsm/protocol.hpp"
#include "wsm/compositor.hpp"
#include "wsm/services.hpp"
#include "wsm/app_registry.hpp"
#include "wsm/guest_bridge.hpp"
#include "wsm/rounded_corners.hpp"
#include "wsm/wheel_scroll.hpp"
#include "wsm/shell_integration.hpp"

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>

#include <cassert>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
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

    std::cout << "[test] 9. Rounded corner mask (radius detection, antialiased edge, squared windows)...\n";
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

    std::cout << "[test] 10. Wheel detents add up instead of every event becoming a notch...\n";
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

    std::cout << "[test] ALL 10 CORE & INTEGRATION TESTS PASSED!\n";
    return 0;
}
