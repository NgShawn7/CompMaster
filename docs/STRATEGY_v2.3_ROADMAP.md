---
commit: 95588a0
updated: 2026-12-17
---

# CompMaster — Chiến Thuật Phát Triển & Phân Phối (v2.3.0+)

> **Ngày lập:** 2026-12-14  
> **Trạng thái:** `ACTIVE STRATEGY`  
> **Mục tiêu cốt lõi:** Khóa chặt lợi thế độc tôn **0-Token Skill Replay**, hạ rào cản UX cho người dùng phổ thông, lấp điểm mù UIA trên app đóng/canvas, và tối ưu tin cậy phân phối trên Windows.

---

## 1. Đóng gói chuẩn v2.3.0 & Chứng minh đòn bẩy "0-Token Replay" (Ngắn hạn — 1 tuần)

### 1.1 Chốt số liệu & đồng bộ version `2.3.0`
- [x] Đồng bộ version `"2.3.0"` đồng nhất tại:
  - `pyproject.toml`
  - `plugin.json`
  - `cu_mcp/__init__.py`
  - `browser-extension/manifest.json`
  - Thêm `test_version_parity_across_all_manifests` & cập nhật `scripts/package_plugin.py` gộp SHA-256 của cả 2 gói zip vào `SHA256SUMS.txt`.
- [ ] Chạy lại lượt E2E A/B (`benchmarks/waa_local`) trên Windows 11 để xác nhận trực tiếp 3 bản vá (chờ chạy với API key hợp lệ):
  - Fix `WAA-01`
  - Fix `WAA-10`
  - Bỏ `bounds` mặc định trong UIA (`include_bounds=false`) để cắt token
  - **Mục tiêu:** nâng từ `10/12 (83.3%)` lên `11/12 – 12/12` pass.

### 1.2 Benchmark "Chi phí tích lũy theo N lần chạy" (`N = 1..10` / `N = 20`)
- WAA-Local hiện mới đo 1 lần chạy đơn lẻ (`n = 1`).
- Lợi thế quyết định của CompMaster so với agent thuần VLM: **Lần 1–2** agent tự tìm đường (`>= 2` traces để suy luận `$arg_0..$arg_N`) → compile thành skill → **Lần 3..20** chạy bằng `cu_skill` mất `<100 ms/step` và **0 token**.
- [x] Bổ sung bài đo thực chạy lặp `N = 10` lần bằng `cu_skill` (`benchmarks/bench_replay_scaling.py`: `10/10` pass, `167.42 ms/run`, `55.81 ms/step`, `0` token; mô hình 2-trace đạt **`85.0%`** tiết kiệm token tại `N=10` và **`92.5%`** tại `N=20`) và dựng bảng + biểu đồ SVG (`assets/bench_replay_scaling.svg`) tích hợp vào `benchmarks/results/report.md` & `README.md`.

---

## 2. Hạ rào cản cho Compiled Skill Replay (Trung hạn — 2–4 tuần)

Hiện `daemon/skill_compiler/` đã có đủ `trace_recorder`, `compiler`, `self_healer`, `replay_engine` và `SkillStore` ký HMAC, nhưng vẫn thiên về CLI.

### 2.1 Record & Compile 1-click trên Control Center (`127.0.0.1:38452`) / `CuTray`
- [x] Gắn giao diện **Skill Studio** ngay trên Control Center (`cu_mcp/control_center.py`) + lối tắt `Mở Skill Studio` trên `CuTray.exe`:
  - **Đợt 1 (DONE — tái dụng 100% `trace_recorder.py`):** Bấm `Bắt đầu ghi` → cho agent chạy 2 lần → bấm `Biên dịch 1-Click` ngay trên web UI (kèm 9 endpoint `/api/skills/*` có cookie + CSRF + WORM audit và vá 4 lỗi lệch method ở `WindowsDesktopBackend.skill`).
  - **Đợt 2 (mở rộng sau):** Ghi thao tác người dùng tự bấm chuột/phím thật (cần bổ sung input hook + UIA element-under-cursor ở tầng `CuEngine.exe`).

### 2.2 Chia sẻ Workflow Pack an toàn (`.cuskill.json`)
- [x] **Export (`daemon/skill_compiler/pack.py`, `cu skill export`, `GET /api/skills/export`):** Xuất skill ra file `.cuskill.json` trung lập (`schemaVersion: cuskill/1.0`, gỡ sạch `skillHmac` / `compiledFromTraces` / `stats`, giữ durable locators, postconditions và `$arg_0..$arg_N`).
- [x] **Import an toàn (`daemon/skill_compiler/pack.py`, `cu skill import`, Control Center Modal):**
  1. Chạy **static policy scan** ở chuẩn strict (`force_strict=True`, bất chấp Turbo/Unrestricted), chặn L3 hard-deny và tự tính lại `L2`/`requiresApproval` không tin file ngoài.
  2. Hiển thị bản preview từng bước kèm khóa chống TOCTOU `previewHash` trên Control Center.
  3. Yêu cầu **L2 confirm** rõ ràng (hoặc `--approved` qua `pre_tool_guard.py` `force_ask`) trước khi ký lại bằng `session.key` cục bộ và ghi WORM audit.

---

## 3. Lấp "điểm mù UIA" bằng Auto-Fallback Vision & Local VLM tùy chọn (Trung hạn)

Khắc phục điểm yếu tự nhiên của semantic-first trên app Electron tắt accessibility, canvas, game, Remote Desktop/Citrix.

### 3.1 Auto-Escalate trong `cu_state`
- [x] Khi quét UIA thấy cây quá thưa (`kept <= 3` hoặc `interactive < 3`) hay `Pane`/`Custom`/`Document` rỗng `> 40%` (`EMPTY_CANVAS_CONTAINER`) hay `visionCount == 0`, `analyze_uia_blindspot` (`daemon/tier2_vision/router.py`) tự gắn `escalation_hint` + `focus_rect` + gợi ý `cu_state(vision=true, som=true)` / `cu_crop` / `ground` ngay trong `cu_state` và `capture_post_action_state` (0 token thừa cho cửa sổ UIA bình thường).

### 3.2 Tùy chọn cắm Local Grounding VLM (Opt-in)
- [x] Hỗ trợ cấu hình endpoint OpenAI-compatible cục bộ (`CU_GROUNDING_URL`, `CU_GROUNDING_MODEL`, `CU_GROUNDING_API_KEY`, `CU_GROUNDING_COORD_MODE`) qua `daemon/tier2_vision/grounding_vlm.py` bằng `urllib.request` chuẩn (**0 thư viện ngoài**), hỗ trợ UI-TARS (`<point>`, `start_box`), Qwen2.5-VL (`bbox_2d`, `point`), JSON/pixel, khóa loopback mặc định (`REMOTE_ENDPOINT_BLOCKED`) và chặn L3 trước khi chụp.
- [x] Chuỗi fallback nghiêm ngặt trong `cu_state(ground=...)`:  
  `Compiled Skill → Tier 0 (CLI/FS) → Tier 1 (UIA/DOM) → Tier 2 (WinRT OCR) → Local Grounding VLM (10% ca bó tay)`.

---

## 4. Tối ưu phân phối trên Windows & Truyền thông GitHub

Giải quyết rào cản SmartScreen / Windows Defender và cảm giác cài đặt phức tạp của repo Windows native (`CuWatchdog.exe`, `CuEngine.exe`, `CuTray.exe`).

### 4.1 GitHub Actions CI/CD trên `windows-latest`
- [x] Tạo workflow `.github/workflows/windows-ci-release.yml` chạy trên `windows-latest`:
  - Build `.NET 9` (`net9.0-windows`) Release binaries (`CuEngine`, `CuTray`, `CuWatchdog`).
  - Chạy toàn bộ 12 suite `unittest` (80 tests, 0 skipped).
  - Tự động đóng gói `local-computer-use-v<version>.zip`, `local-computer-use-mcp-v<version>.zip` + `SHA256SUMS.txt` đính kèm GitHub Releases khi push tag `v*`.
- [x] Ghi rõ trong `README.md` cách tự verify `SHA256SUMS.txt` và tự build từ source; (cân nhắc đăng ký **SignPath.io Foundation** khi đẩy mạnh phân phối).

### 4.2 Video/GIF Demo 45–60 giây ngay đầu `README.md`
- [x] Thêm cờ opt-in `CU_AURA_ALLOW_CAPTURE=1` trong `engine/CuTray/AuraOverlay.cs` (mặc định vẫn bật `WDA_EXCLUDEFROMCAPTURE` khi chạy thường) và tạo `scripts/record_demo.py` (dùng `ffmpeg ddagrab` DXGI) quay thực tế 3 khoảnh khắc signature xuất ra `assets/demo.gif` (<3 MB) & `dist/compmaster-demo-v2.5.0.mp4`:
  1. **Ocean-Blue 4-Edge Aura:** Agent tự thao tác desktop với viền xanh dương bao quanh màn hình.
  2. **OS-Level Emergency Kill (`Win+Alt+K`):** Dừng khẩn cấp tức thì (~184 ms) + Red Kill-Switch Flash 600 ms.
  3. **0-Token Compiled Skill Replay:** Chạy lại đúng tác vụ đó trong chớp mắt với **0 token**.
- [x] Nhúng `assets/demo.gif`, badges trạng thái CI/`v2.5.0`, và hướng dẫn cài **Prebuilt Release Zip (không cần .NET SDK)** ngay đầu `README.md`.

*(Ghi chú mở rộng: Ý tưởng Live PiP Floating Preview được lưu riêng tại `docs/IDEAS.md` cho các phiên bản v2.4+.)*
