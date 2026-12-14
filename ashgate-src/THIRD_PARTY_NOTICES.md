# Third-party notices

Ashgate is MIT licensed (see `LICENSE`). The Windows package (Setup.exe and
`ashgate-*-windows-amd64.zip`) ships the full license texts of the components
below in the `LICENSES` folder.

## Bundled license texts

- `LICENSES/WinDivert-LGPL-3.0.txt` — WinDivert 2.2.2 (LGPL-3.0 or GPL-2.0)
- `LICENSES/Xray-core-MPL-2.0.txt` — Xray-core (MPL-2.0)
- `LICENSES/WebView2Loader-LICENSE.txt` — Microsoft WebView2Loader (BSD-3-Clause)
- `LICENSES/Inter-OFL-1.1.txt` — Inter (SIL OFL 1.1)
- `LICENSES/JetBrainsMono-OFL-1.1.txt` — JetBrains Mono (SIL OFL 1.1)

## WinDivert 2.2.2

- Project: https://github.com/basil00/WinDivert
- Release used at package time: https://github.com/basil00/WinDivert/releases/download/v2.2.2/WinDivert-2.2.2-A.zip
- Files embedded in the Windows executable and included alongside it in installer packages: `WinDivert.dll`, `WinDivert64.sys`
- License: GNU Lesser General Public License 3.0 **or** GNU General Public License 2.0
- License text: `LICENSES/WinDivert-LGPL-3.0.txt` (the upstream `LICENSE`, which
  contains the complete LGPL-3.0, GPL-3.0 and GPL-2.0 texts), also at
  https://github.com/basil00/WinDivert/blob/v2.2.2/LICENSE

Ashgate embeds the unmodified pair as data and loads the DLL dynamically. The signed driver is the upstream build (variant A by default;
variants B and C differ by signature, not by code). Do not replace
`WinDivert64.sys` with a locally built driver: an unsigned driver will not load
on a normal Windows 10/11 installation.

Distribute `WinDivert.dll` and `WinDivert64.sys` together with their license
when you redistribute a build of Ashgate.

## Xray-core

- Module: https://github.com/XTLS/Xray-core
- Version linked into `ashgate.exe`: v26.10.31 (Go module v1.260327.1-0.20261031132019-a4a3dff5b20c)
- License: Mozilla Public License 2.0
- License text: `LICENSES/Xray-core-MPL-2.0.txt`, also at
  https://github.com/XTLS/Xray-core/blob/v26.10.31/LICENSE

Ashgate links this module as a library. It is not a separate executable.
MPL-2.0 covers the Xray-core source; Ashgate's own code stays MIT. Source for
this version is the module above.

## WebView2 host

- Module: https://github.com/jchv/go-webview2
- License: MIT
- Ashgate links this package into `ashgate.exe`. The Microsoft Edge WebView2
  runtime is not bundled; Windows 10/11 normally already has it.
- Ashgate builds a patched copy in `third_party/go-webview2` (see its
  `PATCHES.md`); its embedded `WebView2Loader.dll` is Microsoft's, licensed
  under BSD-3-Clause, with the license text in
  `LICENSES/WebView2Loader-LICENSE.txt`.

## Fonts embedded in the window

The window ships two font families as WOFF2 files under `internal/gui/ui/fonts`.
Both are licensed under the SIL Open Font License 1.1
(https://openfontlicense.org). The license does not allow selling the fonts by
themselves.

- Inter, weights 400/500/600, Latin and Cyrillic subsets.
  Copyright (c) The Inter Project Authors. https://github.com/rsms/inter
  License text: `LICENSES/Inter-OFL-1.1.txt`.
- JetBrains Mono, weight 400, Latin subset, used for addresses and timestamps.
  Copyright (c) The JetBrains Mono Project Authors. https://www.jetbrains.com/lp/mono/
  License text: `LICENSES/JetBrainsMono-OFL-1.1.txt`.
