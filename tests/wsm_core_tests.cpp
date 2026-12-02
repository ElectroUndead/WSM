#include "wsm/host_probe.hpp"
#include "wsm/protocol.hpp"
#include "wsm/compositor.hpp"
#include "wsm/services.hpp"
#include "wsm/app_registry.hpp"
#include "wsm/guest_bridge.hpp"
#include "wsm/qmp_unix.hpp"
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

    std::cout << "[test] 9. P6 PPM screendump parser (pipe path)...\n";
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

    std::cout << "[test] 10. Guest display plan (host monitor -> reims-vgpu mode)...\n";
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

    std::cout << "[test] ALL 10 CORE & INTEGRATION TESTS PASSED!\n";
    return 0;
}
