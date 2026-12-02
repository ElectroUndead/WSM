#pragma once

#include <cmath>

// Windows reports wheel movement in whole notches (WHEEL_DELTA, 120), but high-resolution
// wheels and touchpads send fractions of one. Rounding every event on its own inflates those
// fractions to a full notch each, which is what makes slow spins jump; carrying the remainder
// over lets a notch go out only once the user has actually turned that far.
namespace wsm::input {

// Adds one event's movement (in notches) to `remainder` and returns the whole notches that are
// now due, out of the same call. Positive is up/right, negative down/left.
inline int take_wheel_notches(float& remainder, float notches) {
    if (!std::isfinite(notches)) return 0;
    remainder += notches;
    const int whole = static_cast<int>(remainder);  // truncates towards zero: no phantom notch
    if (whole != 0) remainder -= static_cast<float>(whole);
    // A stale remainder would make the next notch late; a long spin never leaves one anyway.
    if (remainder > 1.0f) remainder = 1.0f;
    if (remainder < -1.0f) remainder = -1.0f;
    return whole;
}

// How many guest notches one Windows detent is worth. The guest's tablet turns every notch into a
// scroll step of its own, and macOS accelerates a stream of them the way it accelerates a real
// wheel: on a Tahoe guest three notches 8 ms apart move about 54 px, one native notch, while a
// single lonely notch moves a single pixel. The count only works when the notches are spread out,
// which is the streamer's job.
inline constexpr int kNotchesPerDetent = 3;

}  // namespace wsm::input
