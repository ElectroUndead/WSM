#pragma once

#include <algorithm>
#include <cmath>
#include <cstddef>
#include <cstdint>

// Cuts the desktop pixels out of a streamed window's corners and gives the rounded shape an
// antialiased edge. The frame is premultiplied BGRA, the way the swap chain wants it.
//
// Everything here is pure: give it pixels, get pixels back. The corner radius is measured from
// the window itself, so macOS raising its radius (Tahoe) needs no constant here, and a window
// with square corners is left alone.
namespace wsm::image {

// Corner squares are never examined further in than this, in captured pixels.
inline constexpr int kMaxCornerRadius = 48;
// How close a pixel has to be to the window's own colour to count as "inside the window".
inline constexpr int kInsideTolerance = 24;
// Subpixel samples per axis when measuring how much of a pixel the rounded shape covers.
inline constexpr int kSamples = 8;

struct CornerStats {
    int radius[4] = {0, 0, 0, 0};  // clockwise from the top left; 0 = square, left untouched
    long cleared = 0;              // pixels outside the shape, now fully transparent
    long blended = 0;              // pixels on the edge, now partially transparent
};

namespace detail {

// Corner order: 0 top left, 1 top right, 2 bottom left, 3 bottom right.
inline int host_x(int corner, int w, int x) { return (corner & 1) ? w - 1 - x : x; }
inline int host_y(int corner, int h, int y) { return (corner & 2) ? h - 1 - y : y; }

inline std::uint8_t* at(std::uint8_t* px, int w, int h, int corner, int x, int y) {
    return px + (static_cast<std::size_t>(host_y(corner, h, y)) * w + host_x(corner, w, x)) * 4;
}
inline const std::uint8_t* at(const std::uint8_t* px, int w, int h, int corner, int x, int y) {
    return px + (static_cast<std::size_t>(host_y(corner, h, y)) * w + host_x(corner, w, x)) * 4;
}

// Largest per-channel difference; flat backgrounds make this a good "is this the window" test.
inline int colour_distance(const std::uint8_t* a, const std::uint8_t* b) {
    const int d0 = std::abs(static_cast<int>(a[0]) - static_cast<int>(b[0]));
    const int d1 = std::abs(static_cast<int>(a[1]) - static_cast<int>(b[1]));
    const int d2 = std::abs(static_cast<int>(a[2]) - static_cast<int>(b[2]));
    return std::max(d0, std::max(d1, d2));
}

// A rounded window's very corner pixel belongs to the desktop, and its shape is a quarter circle
// whose edge crosses the diagonal R*(1 - 1/sqrt(2)) from the corner. So the desktop colour comes
// from the corner itself, the diagonal says where the window starts, and the arc is checked
// afterwards. Nothing here assumes what the desktop looks like, so a photo for wallpaper can't
// skew the shape, and a window that is square (or too odd to read) is left alone.
inline int estimate_radius(const std::uint8_t* px, int w, int h, int corner, int max_radius) {
    const std::uint8_t* corner_px = at(px, w, h, corner, 0, 0);
    const std::uint8_t outside[3] = {corner_px[0], corner_px[1], corner_px[2]};
    auto is_outside = [&](int x, int y) {
        return colour_distance(at(px, w, h, corner, x, y), outside) <= kInsideTolerance;
    };
    int run = 0;
    int first = -1;
    for (int t = 1; t <= max_radius * 2 && t < w && t < h; ++t) {
        if (is_outside(t, t)) {
            run = 0;
        } else if (++run >= 3) {
            first = t - 2;
            break;
        }
    }
    if (first < 3) return 0;  // no edge along the diagonal: a square corner, or nothing to read
    const double diag = first / (1.0 - 1.0 / std::sqrt(2.0));
    const int r = std::clamp(static_cast<int>(std::lround(diag)), 4, max_radius);
    // Fit check: sample the arc just inside and just outside the radius. A square corner, or a
    // window whose content merely changed near the corner, fails most of these.
    int good = 0, total = 0;
    for (int k = 1; k <= 4; ++k) {
        const double a = k * 3.14159265358979 / 10.0;  // 18, 36, 54, 72 degrees
        for (double scale : {0.85, 1.08}) {
            const int x = static_cast<int>(std::lround(r - r * scale * std::cos(a)));
            const int y = static_cast<int>(std::lround(r - r * scale * std::sin(a)));
            if (x < 0 || y < 0 || x > r || y > r) continue;
            const bool outside_expected = scale > 1.0;
            ++total;
            if (is_outside(x, y) == outside_expected) ++good;
        }
    }
    return total > 0 && good * 5 >= total * 4 ? r : 0;
}

}  // namespace detail

// Replaces each rounded corner square with the window's own colour over transparency, sampling
// the shape's coverage per pixel. Pixels fully inside the shape are not touched.
inline CornerStats apply_rounded_corners(std::uint8_t* px, int w, int h) {
    CornerStats stats;
    if (!px || w < 8 || h < 8) return stats;
    const int max_radius = std::min({kMaxCornerRadius, w / 3, h / 3});
    const double samples = kSamples * kSamples;
    // Measure every corner first and give all four the same radius, since a window is cut from one
    // shape: measuring a corner that sits over another window can be a couple of pixels out, and
    // the median of the corners that read cleanly is more accurate than any single one.
    int estimate[4] = {0, 0, 0, 0};
    int radii[4] = {0, 0, 0, 0};
    int count = 0;
    for (int c = 0; c < 4; ++c) {
        estimate[c] = detail::estimate_radius(px, w, h, c, max_radius);
        if (estimate[c] > 0) radii[count++] = estimate[c];
    }
    std::sort(radii, radii + count);
    const int shared = count > 0 ? radii[count / 2] : 0;
    for (int c = 0; c < 4; ++c) {
        // A corner that couldn't be read (it sat over another window, or over a background the same
        // colour as the window) is still the same window's corner, so it gets the window's radius.
        // Only a window nothing could be read from at all is left alone.
        const int r = shared;
        stats.radius[c] = r;
        if (r < 4) continue;  // square: its pixels are all window, nothing to cut
        const double centre = r;  // the corner circle's centre, in corner-local coordinates
        for (int y = 0; y < r; ++y) {
            for (int x = 0; x < r; ++x) {
                int hits = 0;
                for (int sy = 0; sy < kSamples; ++sy) {
                    for (int sx = 0; sx < kSamples; ++sx) {
                        const double fx = x + (sx + 0.5) / kSamples - centre;
                        const double fy = y + (sy + 0.5) / kSamples - centre;
                        if (fx * fx + fy * fy <= static_cast<double>(r) * r) ++hits;
                    }
                }
                if (hits == static_cast<int>(samples)) continue;  // fully covered: already its pixels
                // The colour the window has under this pixel: follow the radius inwards, which
                // always lands on a pixel the shape covers (and one this pass has not rewritten
                // yet, since it is closer to the corner circle's centre).
                const double vx = (x + 0.5) - centre, vy = (y + 0.5) - centre;
                const double len = std::sqrt(vx * vx + vy * vy);
                const double inward = len > 0.0 ? (r - 1.5) / len : 0.0;
                const int ix = std::clamp(static_cast<int>(centre + vx * inward), 0, r - 1);
                const int iy = std::clamp(static_cast<int>(centre + vy * inward), 0, r - 1);
                const std::uint8_t* src = detail::at(px, w, h, c, ix, iy);
                const std::uint8_t colour[3] = {src[0], src[1], src[2]};
                std::uint8_t* dst = detail::at(px, w, h, c, x, y);
                if (hits == 0) {
                    dst[0] = dst[1] = dst[2] = dst[3] = 0;
                    ++stats.cleared;
                    continue;
                }
                const double a = hits / samples;
                for (int k = 0; k < 3; ++k) {
                    dst[k] = static_cast<std::uint8_t>(colour[k] * a + 0.5);
                }
                dst[3] = static_cast<std::uint8_t>(a * 255.0 + 0.5);
                ++stats.blended;
            }
        }
    }
    return stats;
}

}  // namespace wsm::image
