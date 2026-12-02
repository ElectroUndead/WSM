#pragma once
// Pixel settling for the window streamer's "clean" copy.
//
// The runtime paints faster than it reports: the guest JXA script polls its window list at
// 10 Hz over SSH, so a window that was just raised, opened or moved is already drawn on top
// while the list still carries the previous stacking order. A crop taken in that gap shows
// the other app's pixels in areas the occlusion mask does not consider covered yet. Storing
// such a crop as the window's own pixels put another app's content inside that window for as
// long as it stayed covered (its "clean" copy is only ever refreshed from a crop, and a baked
// crop is baked). A crop is therefore only trusted once its pixels have been identical for
// longer than that gap.
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <vector>

namespace wsm::runtime {

struct CropSettle {
    // How long a crop must be unchanged before it can be trusted as the window's own pixels:
    // the guest's 100 ms poll plus SSH and scheduling jitter, with margin.
    static constexpr int64_t kQuietMs = 400;

    std::vector<uint8_t> last;   // previous crop
    int64_t changed_ms = 0;      // when the crop last differed

    // Feeds the current crop for one window. Returns true when it has been unchanged for
    // quiet_ms (a brand-new or changed crop is never trusted on its first sight).
    bool observe(const uint8_t* px, size_t n, int64_t now, int64_t quiet_ms = kQuietMs) {
        if (last.size() != n || (n != 0 && std::memcmp(last.data(), px, n) != 0)) {
            last.assign(px, px + n);
            changed_ms = now;
        }
        return now - changed_ms >= quiet_ms;
    }

    bool quiet(int64_t now, int64_t quiet_ms = kQuietMs) const { return now - changed_ms >= quiet_ms; }
};

}  // namespace wsm::runtime
