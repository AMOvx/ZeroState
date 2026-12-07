# ZeroState Brand Assets

Generated procedurally from analytical geometry via `python tools/make_logo.py`:

* `logo.svg` — Resolution-independent vector mark ("The Zero Horizon": three concentric architectural Zero arches framing an incoming signal wave collapsing into a floating center zero-point and dead-flat horizon line on a `#000000` rounded tile).
* `logo.png` — 512×512 anti-aliased RGBA raster icon embedded into WPF windows.
* `zerostate.ico` — Multi-resolution Windows icon (`16, 24, 32, 48, 64, 128, 256 px`) embedded into `ZeroState.exe`, shortcuts, and loaded natively by `ZeroStateCore.exe tray`.

To regenerate after tweaking geometry in `tools/make_logo.py`:
```powershell
python tools\make_logo.py
```
