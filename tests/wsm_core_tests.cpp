#include "wsm/host_probe.hpp"
#include "wsm/protocol.hpp"
#include "wsm/compositor.hpp"
#include "wsm/services.hpp"
#include "wsm/app_registry.hpp"
#include "wsm/crop_settle.hpp"
#include "wsm/guest_bridge.hpp"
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

    std::cout << "[test] 9. Window crop settling (occlusion clean-copy gate)...\n";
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

    std::cout << "[test] ALL 9 CORE & INTEGRATION TESTS PASSED!\n";
    return 0;
}
