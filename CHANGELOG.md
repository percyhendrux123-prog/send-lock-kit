# Changelog

## send-lock 2.0.1

- `text_to_speech` passes with text only. It used to pass with any arguments, including an output path.
- The start-up canary counts only send-lock's own refusal. Newer Hermes names the plugin in its crash and time-out messages, and the canary took those for a working lock.
- The plugin's text no longer says the wall stopped 14 of the 46 test cases. The harness could not classify those 14.
- The test variables for a real Hermes are now `SEND_LOCK_HERMES_*`.
- CI runs on Linux and macOS, Python 3.11 to 3.13.

## send-lock 2.0.0

- First public version.
