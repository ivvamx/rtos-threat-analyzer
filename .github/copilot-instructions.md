# Repository Instructions

## Build and device workflow

- This is a PlatformIO Arduino firmware project for the `nodemcuv2` environment (ESP8266 / ESP-12E).
- Use PlatformIO from the repository root:
  - Build: `pio run -e nodemcuv2`
  - Upload: `pio run -e nodemcuv2 -t upload`
  - Serial monitor: `pio device monitor -b 115200`
  - Clean build output: `pio run -e nodemcuv2 -t clean`
- `platformio.ini` sets a 115200 baud monitor, 460800 baud upload, and the ESP8266 exception decoder.
- The PlatformIO VS Code extension also provides the configured build/upload/debug tasks. Debug configuration uses `projectEnvName = nodemcuv2`.
- There is no configured automated test suite or lint task. `test/` is currently only the PlatformIO placeholder. If tests are added, run the environment with `pio test -e nodemcuv2 -f test_<name>` for one test directory; use `pio test -e nodemcuv2` for the full suite.

## Architecture

- `platformio.ini` is the build/environment source of truth. It selects the ESP8266 platform, NodeMCu board, Arduino framework, U8g2 library, and serial settings.
- `src/main.cpp` is the complete firmware entry point:
  - `setup()` initializes the button and LED, starts Serial/Wi-Fi radio state, scans I2C, initializes the OLED, and pulses the status LED.
  - `loop()` performs non-blocking polling for the button and LED, then refreshes OLED diagnostics at a configured interval.
- `include/config.h` centralizes hardware pins, display selection, button timing, and UI refresh timing.
- The firmware is currently a milestone 1 bring-up application: it reports the Wi-Fi MAC and free heap, scans for an I2C OLED, and displays button and status counters.
- The runtime keeps Wi-Fi in station mode but explicitly disconnects and disables Wi-Fi persistence; it does not currently join a network or perform threat analysis.
- Hardware display support is selected at compile time between SSD1306 and SH1106 via `OLED_USE_SH1106`.
- I2C address discovery prefers addresses `0x3C` or `0x3D` when found and otherwise falls back to `0x3C`.

## Hardware and code conventions

- Keep board mappings and timing constants in `include/config.h` rather than duplicating them in `src/main.cpp`.
- Display classes use U8g2's hardware-I2C constructors and a full 128x64 buffer. Preserve the 400 kHz I2C clock initialization in both the Wire setup and immediately after `u8g2.begin()`.
- U8g2 I2C addresses are 8-bit, while scan results are 7-bit: use `targetAddr << 1` when calling `setI2CAddress()`.
- The FLASH button is active-low with `INPUT_PULLUP`. Treat raw-to-stable edge transitions as debounced state changes with `millis()` and preserve separate short-tap and long-hold counters.
- The built-in blue LED is active-low. LED and button behavior is time-based (`millis()`), not `delay()`-based.
- Use `F()` for constant Serial strings where flash memory pressure is relevant, and preserve the existing bracketed serial tags such as `[I2C]`, `[BTN]`, and `[WIFI]`.
- Generated PlatformIO and IDE artifacts under `.pio/` and `.vscode/` browse/build files are not source. Do not edit `.pio/build/` or `.pio/libdeps/` directly.
