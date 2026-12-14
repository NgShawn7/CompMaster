# Accessibility Statement

CompMaster (`local-computer-use`) is committed to making its user-facing interfaces, CLI workflows, and documentation accessible to as many people as possible, including users who rely on assistive technologies, keyboard-only navigation, or reduced-motion visual settings.

---

## Accessibility Commitment

CompMaster interacts directly with accessibility infrastructure (**Windows UI Automation UIA3/UIA2** and **Chrome ARIA trees**) and aims to uphold accessibility best practices across its own user interfaces:

* **Local Control Center (`http://127.0.0.1:38452/`):** Designed for keyboard navigation, clear color-and-text status indicators (not color alone) for safety modes (`strict` / `turbo` / `unrestricted` / `KILL_SWITCH`), readable contrast, and concise controls.
* **Command-Line Interface (`cu` / `python -m cu_mcp`):** Provides full text-based parity for setup, diagnostics (`python -m cu_mcp doctor`), safety control, and skill export/import so users do not need a pointing device or GUI to operate CompMaster.
* **System Tray (`CuTray.exe`):** Standard Windows native WinForms context menu with explicit text labels alongside color-coded tray states.
* **Screen Aura Overlay (`AuraOverlay.cs`):** Visual activity indicator (Ocean-Blue active glow, Amber pause, Red kill flash) that is click-through, excluded from screen capture (`WDA_EXCLUDEFROMCAPTURE`), hidden from UIA trees so it does not clutter screen readers, and **can be toggled off at any time** from the `CuTray.exe` menu for users with light/motion sensitivity.
* **Emergency Stop (`CuWatchdog.exe`):** Multiple input paths to trigger emergency stop, including keyboard shortcuts (`Win+Alt+K`, `Ctrl+Alt+Pause`, triple-`Esc`) and mouse panic corner, accommodating different motor preferences.

---

## Supported Environments

CompMaster is developed and tested on:

* **Operating System:** Windows 10 and Windows 11 (x64)
* **Web Browsers (for Control Center & MV3 extension):** Google Chrome and Chromium-based browsers (e.g., Microsoft Edge)
* **Terminals:** Windows Terminal, PowerShell 5.1 / 7+, and standard screen-reader-compatible command prompts

---

## Known Limitations

We are aware of the following current limitations and welcome improvements:

1. **Windows-only native UI:** Native desktop automation, `CuTray.exe`, and `AuraOverlay.cs` currently support Windows 10/11 only.
2. **Third-party application UIA gaps:** Some third-party canvas, Electron, or custom-rendered apps do not expose complete Windows UI Automation trees; CompMaster falls back to local WinRT OCR or opt-in vision grounding for those surfaces.
3. **Bilingual UI strings:** Some Control Center and System Tray labels currently mix Vietnamese and English; we plan to standardize localization and ARIA labels across all views.
4. **Formal WCAG audit:** CompMaster has not yet undergone a formal third-party WCAG 2.1 AA audit for the Control Center web dashboard.

---

## Reporting Accessibility Barriers

If you encounter an accessibility barrier in the Control Center web UI, System Tray, Aura overlay, CLI output, or documentation, please let us know:

* **Open a GitHub Issue:** [https://github.com/unhuconlon-afk/CompMaster/issues/new/choose](https://github.com/unhuconlon-afk/CompMaster/issues/new/choose) (mention `accessibility` in the title or description)
* **Direct Contact:** **unhuconlon@gmail.com**

When reporting an issue, please include:

* The affected surface (Control Center, `CuTray.exe`, `AuraOverlay`, CLI, or docs)
* Your Windows version, browser, and assistive technology (if applicable, e.g., NVDA, Narrator, JAWS, high-contrast mode)
* A brief description of the barrier and expected behavior

We review accessibility reports with priority and work to address them in upcoming releases.
