import React from "react";
import { AbsoluteFill, useCurrentFrame } from "remotion";
import { CaptionBanner } from "../components/Shared";

const ROWS = [
  { id: "EMP-1041", name: "Nguyen Van A", sal: "$4,850.00", tax: "TAX-882" },
  { id: "EMP-1042", name: "Tran Thi B", sal: "$5,120.00", tax: "TAX-883" },
  { id: "EMP-1043", name: "Le Minh C", sal: "$6,400.00", tax: "TAX-884" },
  { id: "EMP-1044", name: "Pham Quoc D", sal: "$4,200.00", tax: "TAX-885" },
  { id: "EMP-1045", name: "Hoang Lan E", sal: "$5,950.00", tax: "TAX-886" },
];

const STEPS = [
  { label: "Copy Excel Row", shortcut: "Ctrl + C", side: "left" },
  { label: "Switch App", shortcut: "Alt + Tab", side: "mid" },
  { label: "Paste ERP Form", shortcut: "Ctrl + V", side: "right" },
  { label: "Save Record", shortcut: "Ctrl + S", side: "right" },
];

export const Scene3Repetition: React.FC = () => {
  const frame = useCurrentFrame();

  // Accelerate match-cut pace: 0.4s (12f) -> 0.27s (8f)
  const stepDur = frame < 130 ? 12 : 8;
  const stepIdx = Math.floor(frame / stepDur) % 4;
  const cycleNum = Math.floor(frame / (stepDur * 4)) + 1;
  const activeRowIdx = (cycleNum - 1) % ROWS.length;
  const activeRow = ROWS[activeRowIdx];
  const current = STEPS[stepIdx];

  return (
    <AbsoluteFill
      style={{
        background: "linear-gradient(180deg, #E2E8F0 0%, #CBD5E1 100%)",
        color: "#0F172A",
        padding: "44px 64px",
        filter: "saturate(0.55) contrast(1.03)",
      }}
    >
      {/* Top Bar: Security warning + NON-OVERLAPPING rhythm shortcut pill + Loop counter */}
      <div
        style={{
          display: "flex",
          justifyContent: "space-between",
          alignItems: "center",
          marginBottom: 24,
        }}
      >
        <div
          style={{
            background: "#0F172A",
            color: "#F8FAFC",
            padding: "10px 20px",
            borderRadius: 10,
            fontSize: 19,
            fontWeight: 700,
            display: "flex",
            alignItems: "center",
            gap: 10,
          }}
        >
          <span style={{ color: "#F87171" }}>🔒</span>
          SENSITIVE DATA — NO CLOUD SCREENSHOTS
        </div>

        {/* Dedicated Center Shortcut Indicator (ZERO overlap with Excel or ERP!) */}
        <div
          style={{
            background: "#0F172A",
            border: "2px solid #0284C7",
            color: "#F8FAFC",
            padding: "10px 28px",
            borderRadius: 12,
            display: "flex",
            alignItems: "center",
            gap: 16,
            boxShadow: "0 8px 24px rgba(15,23,42,0.22)",
          }}
        >
          <span
            style={{
              fontFamily: "monospace",
              fontSize: 26,
              fontWeight: 900,
              color: "#38BDF8",
            }}
          >
            {current.shortcut}
          </span>
          <span style={{ color: "#475569" }}>|</span>
          <span style={{ fontSize: 22, fontWeight: 700 }}>{current.label}</span>
        </div>

        <div
          style={{
            fontSize: 22,
            fontWeight: 800,
            fontFamily: "monospace",
            color: "#334155",
            background: "#FFFFFF",
            border: "1.5px solid #94A3B8",
            padding: "8px 18px",
            borderRadius: 10,
          }}
        >
          ⏱ ROW #{cycleNum} / 200
        </div>
      </div>

      {/* Match-Cut Dual Workspace */}
      <div style={{ display: "flex", gap: 36, height: 675 }}>
        {/* Left: Excel Sheet */}
        <div
          style={{
            flex: 1,
            background: "#FFFFFF",
            border: stepIdx === 0 ? "4px solid #0D9488" : "2px solid #94A3B8",
            borderRadius: 16,
            padding: 28,
            boxShadow:
              stepIdx === 0
                ? "0 0 0 6px rgba(13,148,136,0.18), 0 16px 36px rgba(15,23,42,0.14)"
                : "0 12px 30px rgba(15,23,42,0.1)",
            display: "flex",
            flexDirection: "column",
            justifyContent: "space-between",
          }}
        >
          <div>
            <div
              style={{
                display: "flex",
                justifyContent: "space-between",
                alignItems: "center",
                marginBottom: 18,
              }}
            >
              <div style={{ fontSize: 24, fontWeight: 800, color: "#0F766E" }}>
                📊 Payroll_Q4_CONFIDENTIAL.xlsx
              </div>
              <span style={{ fontSize: 15, fontFamily: "monospace", color: "#64748B" }}>
                LOCAL ONLY
              </span>
            </div>

            {/* Table Header */}
            <div
              style={{
                display: "grid",
                gridTemplateColumns: "1.1fr 1.6fr 1.2fr 1fr",
                padding: "10px 16px",
                fontSize: 15,
                fontWeight: 800,
                color: "#64748B",
                borderBottom: "2px solid #E2E8F0",
                marginBottom: 10,
              }}
            >
              <span>EMP ID</span>
              <span>EMPLOYEE</span>
              <span>GROSS PAY</span>
              <span>TAX CODE</span>
            </div>

            {ROWS.map((row, i) => {
              const active = i === activeRowIdx;
              return (
                <div
                  key={row.id}
                  style={{
                    display: "grid",
                    gridTemplateColumns: "1.1fr 1.6fr 1.2fr 1fr",
                    padding: "15px 16px",
                    background: active ? "#CCFBF1" : i % 2 === 0 ? "#F8FAFC" : "#FFFFFF",
                    border: active ? "2.5px solid #0F766E" : "1px solid #E2E8F0",
                    fontFamily: "monospace",
                    fontSize: 19,
                    marginBottom: 10,
                    borderRadius: 8,
                    fontWeight: active ? 700 : 400,
                  }}
                >
                  <span>{row.id}</span>
                  <span>{row.name}</span>
                  <strong>{row.sal}</strong>
                  <span>{row.tax}</span>
                </div>
              );
            })}
          </div>

          <div
            style={{
              background: "#F1F5F9",
              borderRadius: 10,
              padding: "12px 16px",
              fontSize: 16,
              color: "#475569",
              fontFamily: "monospace",
              display: "flex",
              justifyContent: "space-between",
            }}
          >
            <span>Progress: {cycleNum} / 200 payroll records</span>
            <span style={{ color: "#DC2626", fontWeight: 700 }}>~47 min remaining</span>
          </div>
        </div>

        {/* Right: Internal ERP Entry Form */}
        <div
          style={{
            flex: 1,
            background: "#FFFFFF",
            border: stepIdx >= 2 ? "4px solid #0284C7" : "2px solid #94A3B8",
            borderRadius: 16,
            padding: 28,
            boxShadow:
              stepIdx >= 2
                ? "0 0 0 6px rgba(2,132,199,0.18), 0 16px 36px rgba(15,23,42,0.14)"
                : "0 12px 30px rgba(15,23,42,0.1)",
            display: "flex",
            flexDirection: "column",
            justifyContent: "space-between",
          }}
        >
          <div>
            <div style={{ fontSize: 24, fontWeight: 800, color: "#1E293B", marginBottom: 18 }}>
              🏢 Internal Accounting ERP — Entry Form
            </div>

            {[
              { lbl: "Employee ID", val: activeRow.id },
              { lbl: "Full Name", val: activeRow.name },
              { lbl: "Gross Salary", val: activeRow.sal },
              { lbl: "Tax Code", val: activeRow.tax },
            ].map((f) => (
              <div key={f.lbl} style={{ marginBottom: 16 }}>
                <div style={{ fontSize: 16, fontWeight: 700, color: "#475569", marginBottom: 6 }}>
                  {f.lbl}
                </div>
                <div
                  style={{
                    background: stepIdx >= 2 ? "#F0F9FF" : "#F1F5F9",
                    border: stepIdx >= 2 ? "1.5px solid #0284C7" : "1.5px solid #CBD5E1",
                    borderRadius: 8,
                    padding: "12px 16px",
                    fontFamily: "monospace",
                    fontSize: 20,
                    color: stepIdx >= 2 ? "#0F172A" : "#94A3B8",
                    fontWeight: stepIdx >= 2 ? 700 : 400,
                  }}
                >
                  {stepIdx >= 2 ? f.val : "Waiting for manual paste..."}
                </div>
              </div>
            ))}
          </div>

          <div
            style={{
              background: stepIdx === 3 ? "#0F766E" : "#475569",
              color: "#FFFFFF",
              textAlign: "center",
              padding: "15px",
              borderRadius: 10,
              fontSize: 22,
              fontWeight: 800,
            }}
          >
            {stepIdx === 3 ? "✓ SAVING RECORD..." : "Save Entry (Ctrl + S)"}
          </div>
        </div>
      </div>

      <CaptionBanner
        text="High-security work. Endless repetition."
        subtext="You can't send screenshots of sensitive data to the cloud."
        accent="#38BDF8"
      />
    </AbsoluteFill>
  );
};
