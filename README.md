# SPRX Menu PS5 — GTA V Online Mod Menu

Mod menu for **GTA V PS5 Enhanced Edition** (PPSA03420 v01.011.001).  
Injected via PLK Payload Manager + ps5debug-NG on jailbroken PS5 (firmware 14.42).

## Features

- **Player**: God mode, heal, invisible, super jump/run/swim, ragdoll, night/thermal vision
- **Vehicle**: God mode, repair, full tuning (colors, neon, wheels, spoiler, bumper, exhaust), bulletproof tires, turbo, auto-repair, seatbelt
- **Weapons**: All guns, infinite/freeze ammo, explosive/fire bullets, custom weapons (vehicle/ped/teleport gun)
- **Wanted Level**: Set/clear/freeze/never, police ignore, disable dispatch
- **Teleport**: Waypoint (70-frame freeze), objective, 13 landmarks
- **Vehicle Spawn**: 65+ vehicles across categories
- **World**: Time, weather control, freeze time
- **NPCs**: Density, ignore, chaos mode
- **Online Tools**: Session management (stubs — network natives need RVA hunting)
- **Misc**: Explode all cars, first person, speedometer, coordinates HUD
- **Bodyguards**: Spawn armed NPCs

## Requirements

- PS5 on firmware 14.42 (jailbroken)
- [ps5-payload-dev](https://github.com/john-tornblom/ps5-payload-dev) SDK
- [ps5debug-NG](https://github.com/ctn123/ps5debug) running on the console
- [PLK Payload Manager](https://github.com/logic-68/Payload-Manager-v0.6.6) v0.6.6+
- Clang/LLVM 16+

## Build

```bash
export PS5_PAYLOAD_SDK=/path/to/ps5-payload-dev
mkdir -p build
bash build.sh
```

Output: `build/sprx_injector.elf`

## Usage

1. Run jailbreak chain (kstuff + etaHEN)
2. Load ps5debug-NG payload
3. Launch GTA V (PPSA03420 v01.011.001)
4. Load `sprx_injector.elf` through PLK (`http://<PS5 IP>:8084`)
5. Watch for PS5 notifications confirming injection
6. **R1 + R2** to open/close the menu

### Alternative: PC-side injection

```bash
python3 scripts/inject.py <PS5_IP>
```

## Controls

| Button | Action |
|--------|--------|
| R1 + R2 | Toggle menu |
| D-pad Up/Down | Scroll items |
| D-pad Left/Right | Cycle values |
| X | Activate / Enter submenu |
| O | Back |

## Architecture

- **blob.cpp** — Freestanding C++ mod menu (zero relocations, zero imports, position independent)
- **injector.cpp** — PLK ELF payload, connects to ps5debug-NG on localhost, injects blob into GTA V
- **inject.py** — PC-side backup injector over network
- Hooks `scrThread::Run` at RVA `0x0305B8E0` with 14-byte absolute indirect jump
- Calls natives via direct RVA resolution (120 natives mapped for this build)
- TLS active-thread slot at `fs:[0] - 0x140` for script context

## Credits

- Native RVAs from [tuffuserofpython/GTA-V-MOD-MENU-PS5-JAILBROKEN](https://github.com/tuffuserofpython/GTA-V-MOD-MENU-PS5-JAILBROKEN) (GPL-3.0)
- ps5-payload-dev SDK by john-tornblom
- ps5debug-NG by ctn123

## License

GPL-3.0 (derivative of GPL-3.0 licensed native RVA data)
