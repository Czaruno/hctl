# Samsung The Frame — LAN test checklist

This service talks to a 2022+ Frame (Tizen) on the home LAN. The cloud VM cannot reach the TV, so verify on the Mac mini / house network.

Example values below are **docs/tests only**. Put the real host and MAC in config, never hardcode them in source.

- Example host: `10.10.10.252`
- Example MAC: `f0:70:4f:54:ee:06`
- Model under test: `QN55LS03BDFXZA`

## Pair

1. TV on, same LAN as the Mac. Settings → General → External Device Manager → Device Connection Manager: Access Notification = First Time Only (or Always).
2. `./bin/build` then `./dist/hctl frame login --host <tv-ip> --mac <tv-mac> --name "Frame"`
3. When the TV shows **Allow**, accept it.
4. Confirm `~/.config/hctl/frame.json` is mode `0600` and contains `host`, `mac`, and `token`.
5. `hctl inventory --json` lists a `frame` object with the TV host (token omitted).

## Status, wake, power

6. `hctl frame status --json` — expect `power`, `art_mode`, `content_id`, and `device.model_name`.
7. Let the TV sleep until it drops off the LAN (or power-cycle). `hctl frame status` should report unreachable.
8. `hctl frame wake` — sends Wake-on-LAN, then waits until `http://<host>:8001/api/v2/` answers.
9. `hctl frame power off` then `hctl frame power on`. If keys only toggle Art Mode, use `wake` to turn the panel on and `art mode off` / a short power key as needed. Frame power keys vary by firmware.

## Art Mode

10. `hctl frame art list --json` and `hctl frame art current --json`
11. `hctl frame art select <content_id>`
12. `hctl frame art mode on` / `off`
13. `hctl frame art brightness` then `hctl frame art brightness 5`
14. `hctl frame art matte <content_id> none`
15. `hctl frame art upload ./photo.jpg --matte none --show` — prints before/after content ids. Confirm the new image is on the TV.
16. `hctl frame art delete anything` must fail. There is no delete path.

## macOS

17. On the Mac mini: `./dist/hctl-darwin-arm64 frame status --json` (or copy that binary to `~/.local/bin/hctl`).
