/**
 * Whether a rotated token is still inside the reuse grace window.
 *
 * A grace of 0 is disabled, so a retry in the same second is reuse.
 * The comparison uses the stored `rotatedAt` and does not move that timestamp.
 * A `rotatedAt` ahead of `nowSec` is inside the window when grace is enabled.
 *
 * @param rotatedAt - Unix seconds when the token was rotated.
 * @param nowSec - Current time as Unix seconds.
 * @param graceSeconds - Configured window. 0 disables it.
 * @returns `true` when the window is enabled and `nowSec - rotatedAt` is at most `graceSeconds`.
 */
export const isWithinReuseGrace = (
  rotatedAt: number,
  nowSec: number,
  graceSeconds: number,
): boolean => {
  if (graceSeconds <= 0) {
    return false;
  }
  return nowSec - rotatedAt <= graceSeconds;
};
