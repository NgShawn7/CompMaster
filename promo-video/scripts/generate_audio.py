import math
import os
import random
import struct
import subprocess
import wave

SAMPLE_RATE = 44100
DURATION = 55.0
NUM_SAMPLES = int(SAMPLE_RATE * DURATION)

buf_l = [0.0] * NUM_SAMPLES
buf_r = [0.0] * NUM_SAMPLES


def add_sine(
    start_s,
    dur_s,
    f0,
    f1=None,
    amp=0.12,
    attack=0.015,
    release=0.08,
    pan=0.0,
    warmth=0.0,
):
    """Band-limited warm sine tone (optional soft 2nd harmonic warmth, zero harsh aliasing)."""
    if f1 is None:
        f1 = f0
    s0 = max(0, int(start_s * SAMPLE_RATE))
    n = int(dur_s * SAMPLE_RATE)
    s1 = min(NUM_SAMPLES, s0 + n)
    phase = 0.0
    gl = math.sqrt(0.5 * (1.0 - pan))
    gr = math.sqrt(0.5 * (1.0 + pan))
    for i in range(s0, s1):
        t = (i - s0) / SAMPLE_RATE
        frac = (i - s0) / max(1, n)
        # Smooth exponential-like pitch glide
        freq = f0 + (f1 - f0) * frac
        phase += 2.0 * math.pi * freq / SAMPLE_RATE

        val = math.sin(phase)
        if warmth > 0.0:
            val = (val + warmth * math.sin(2.0 * phase) + (warmth * 0.35) * math.sin(3.0 * phase)) / (
                1.0 + warmth * 1.35
            )

        # Smooth raised-cosine attack/release (zero click)
        env = 1.0
        if attack > 0 and t < attack:
            env = 0.5 - 0.5 * math.cos(math.pi * t / attack)
        rem = dur_s - t
        if release > 0 and rem < release:
            env = min(env, 0.5 - 0.5 * math.cos(math.pi * max(0.0, rem) / release))

        v = val * amp * env
        buf_l[i] += v * gl
        buf_r[i] += v * gr


def add_filtered_noise(start_s, dur_s, amp=0.06, cutoff_hz=1200.0, attack=0.02, release=0.06, pan=0.0):
    """Smooth one-pole low-pass filtered air/whoosh noise (never harsh white static)."""
    s0 = max(0, int(start_s * SAMPLE_RATE))
    n = int(dur_s * SAMPLE_RATE)
    s1 = min(NUM_SAMPLES, s0 + n)
    rc = 1.0 / (2.0 * math.pi * max(50.0, cutoff_hz))
    dt = 1.0 / SAMPLE_RATE
    alpha = dt / (rc + dt)
    lp1 = 0.0
    lp2 = 0.0
    gl = math.sqrt(0.5 * (1.0 - pan))
    gr = math.sqrt(0.5 * (1.0 + pan))
    for i in range(s0, s1):
        t = (i - s0) / SAMPLE_RATE
        r = random.uniform(-1.0, 1.0)
        # Two-pole smooth LP filter (12 dB/oct)
        lp1 += alpha * (r - lp1)
        lp2 += alpha * (lp1 - lp2)
        env = 1.0
        if attack > 0 and t < attack:
            env = 0.5 - 0.5 * math.cos(math.pi * t / attack)
        rem = dur_s - t
        if release > 0 and rem < release:
            env = min(env, 0.5 - 0.5 * math.cos(math.pi * max(0.0, rem) / release))
        v = lp2 * amp * 2.8 * env
        buf_l[i] += v * gl
        buf_r[i] += v * gr


def add_soft_key(start_s, amp=0.075, pan=0.0):
    """Lubed mechanical keyboard thock: warm low-mid body, soft damped transient."""
    p = random.uniform(210, 290)
    add_sine(start_s, 0.032, p, p * 0.55, amp=amp, attack=0.002, release=0.025, pan=pan)
    add_filtered_noise(start_s, 0.016, amp=amp * 0.45, cutoff_hz=1800, attack=0.001, release=0.013, pan=pan)


def add_mouse_click(start_s, amp=0.10, pan=0.0):
    """Crisp, gentle UI mouse click (low-mid tactile tap)."""
    add_sine(start_s, 0.024, 520, 190, amp=amp, attack=0.002, release=0.02, pan=pan)
    add_filtered_noise(start_s, 0.014, amp=amp * 0.4, cutoff_hz=2200, attack=0.001, release=0.011, pan=pan)


def add_kick(start_s, amp=0.22, f0=108.0, f1=44.0):
    """Warm modern electronic sub-kick."""
    add_sine(start_s, 0.18, f0, f1, amp=amp, attack=0.004, release=0.15, warmth=0.08)


def add_pad_chord(start_s, dur_s, freqs, amp=0.055, attack=0.6, release=0.9):
    """Lush detuned stereo warm pad."""
    for idx, f in enumerate(freqs):
        pan = -0.35 + (0.7 * idx / max(1, len(freqs) - 1))
        add_sine(start_s, dur_s, f, f, amp=amp, attack=attack, release=release, pan=pan, warmth=0.12)
        add_sine(start_s, dur_s, f * 1.003, f * 1.003, amp=amp * 0.55, attack=attack, release=release, pan=-pan * 0.7)


def add_lock_thud(start_s, amp=0.26, pan=0.0):
    """Cinematic heavy vault latch: deep sub impact + warm damped metallic body (zero harsh buzz)."""
    add_sine(start_s, 0.28, 130, 44, amp=amp, attack=0.004, release=0.24, pan=pan, warmth=0.15)
    add_sine(start_s, 0.14, 340, 260, amp=amp * 0.42, attack=0.003, release=0.12, pan=pan)
    add_sine(start_s + 0.015, 0.12, 510, 440, amp=amp * 0.22, attack=0.004, release=0.10, pan=-pan * 0.4)
    add_filtered_noise(start_s, 0.045, amp=amp * 0.35, cutoff_hz=1100, attack=0.002, release=0.04, pan=pan)


def add_soft_whoosh(start_s, dur_s=0.22, amp=0.09, f0=220, f1=520, pan=0.2):
    """Silky modern UI air-whoosh."""
    add_filtered_noise(start_s, dur_s, amp=amp, cutoff_hz=1400, attack=dur_s * 0.35, release=dur_s * 0.55, pan=pan)
    add_sine(start_s, dur_s, f0, f1, amp=amp * 0.42, attack=dur_s * 0.3, release=dur_s * 0.55, pan=pan)


def add_glass_bell(start_s, freqs, amp=0.10, dur_s=0.9):
    """Pleasant warm Rhodes/glass notification chime (never shrill)."""
    for idx, f in enumerate(freqs):
        pan = -0.2 + 0.4 * (idx / max(1, len(freqs) - 1))
        add_sine(start_s + idx * 0.035, dur_s, f, f, amp=amp, attack=0.01, release=dur_s * 0.85, pan=pan, warmth=0.08)


def main():
    random.seed(108)

    # =========================================================================
    # SCENE 1 (0:00 - 0:11): Subtle tense dark ambient + gentle tactile UI
    # =========================================================================
    # Smooth, warm low tension pad (NO raw sawtooth, NO loud drone!)
    add_pad_chord(0.0, 10.8, [65.41, 98.00, 155.56], amp=0.055, attack=0.9, release=0.6)
    # Soft heartbeat sub-pulse every 1.0s
    for sec in range(1, 10):
        add_kick(float(sec), amp=0.11, f0=78.0, f1=42.0)

    # Soft mechanical typing (0.4s - 3.0s)
    t = 0.45
    while t < 3.0:
        add_soft_key(t, amp=0.065, pan=-0.3)
        t += random.uniform(0.08, 0.14)

    # Gentle UI clicks + typing on Mock Bank (4.06s, 5.93s, 7.55s)
    add_mouse_click(4.06, amp=0.11, pan=0.3)
    for k in range(7):
        add_soft_key(4.28 + k * 0.16, amp=0.055, pan=0.3)
    add_mouse_click(5.93, amp=0.11, pan=0.3)
    for k in range(4):
        add_soft_key(6.12 + k * 0.16, amp=0.055, pan=0.3)
    add_mouse_click(7.55, amp=0.13, pan=0.3)

    # Chilling but smooth glass bank transfer chime at 7.60s (D5 + A5, warm!)
    add_glass_bell(7.60, [587.33, 880.0], amp=0.11, dur_s=1.35)
    # Subtle low-passed glitch rustle on caption (8.07s)
    add_filtered_noise(8.07, 0.12, amp=0.08, cutoff_hz=1500, attack=0.01, release=0.09)

    # =========================================================================
    # SCENE 2 (0:11 - 0:23): Smooth VHS Rewind + Aura Swell + Vault Guardrails
    # =========================================================================
    # Smooth tape-rewind whoosh (11.0s - 12.9s) — filtered, NO ear-bleeding saw!
    add_filtered_noise(11.0, 1.85, amp=0.10, cutoff_hz=1150, attack=0.12, release=0.25)
    add_sine(11.0, 1.8, 160, 460, amp=0.075, attack=0.15, release=0.25, warmth=0.18)
    add_sine(11.2, 1.6, 240, 620, amp=0.045, attack=0.2, release=0.25)

    # Ocean-Blue Aura warm activation chord (13.0s - 15.2s)
    add_pad_chord(13.0, 2.5, [130.81, 196.0, 246.94, 329.63, 392.0], amp=0.055, attack=0.35, release=0.8)
    add_soft_whoosh(13.0, dur_s=0.55, amp=0.08, f0=180, f1=480, pan=0.0)

    # L3 Hard-Deny: heavy muted vault latch (15.53s)
    add_lock_thud(15.53, amp=0.26, pan=-0.25)
    add_sine(15.62, 0.18, 220, 185, amp=0.085, attack=0.01, release=0.14, pan=-0.25, warmth=0.12)

    # L2 Commit Gate: firm vault latch + warm two-tone lock (18.20s)
    add_lock_thud(18.20, amp=0.28, pan=0.25)
    add_sine(18.28, 0.22, 293.66, 246.94, amp=0.085, attack=0.01, release=0.16, pan=0.25, warmth=0.12)

    # Win+Alt+K Kill Switch: crisp modern alert + deep warm cinematic bass drop (20.50s)
    add_glass_bell(20.50, [440.0, 329.63], amp=0.11, dur_s=0.45)
    add_sine(20.54, 1.9, 104.0, 36.0, amp=0.28, attack=0.01, release=1.5, warmth=0.14)
    add_lock_thud(20.54, amp=0.22, pan=0.0)

    # =========================================================================
    # SCENE 3 (0:23 - 0:31): Soft rhythmic woodblock tick-tock + light taps
    # =========================================================================
    add_pad_chord(23.0, 7.8, [110.0, 164.81, 220.0], amp=0.032, attack=0.5, release=0.4)
    t = 23.05
    idx = 0
    while t < 30.7:
        freq = 480 if idx % 2 == 0 else 360
        pan = -0.25 if idx % 4 == 0 else (0.25 if idx % 4 >= 2 else 0.0)
        add_sine(t, 0.035, freq, freq * 0.85, amp=0.075, attack=0.002, release=0.028, pan=pan)
        if idx % 2 == 1:
            add_soft_key(t + 0.08, amp=0.045, pan=pan)
        t += 0.40 if t < 27.33 else 0.267
        idx += 1

    # =========================================================================
    # SCENE 4 (0:31 - 0:42): Clean upbeat modern product launch pulse + Replay
    # =========================================================================
    # Warm harmonic bed
    add_pad_chord(31.0, 11.0, [130.81, 196.0, 261.63, 329.63], amp=0.04, attack=0.4, release=0.5)
    # Soft punchy kick + warm plucked bassline every 0.5s
    bass_notes = [65.41, 65.41, 98.0, 98.0, 110.0, 110.0, 87.31, 87.31]
    for beat_i in range(22):
        bt = 31.0 + beat_i * 0.5
        if bt < 41.9:
            add_kick(bt, amp=0.19, f0=102.0, f1=46.0)
            bn = bass_notes[beat_i % len(bass_notes)]
            add_sine(bt + 0.25, 0.20, bn * 2, bn * 2, amp=0.06, attack=0.008, release=0.16, warmth=0.16)

    # 1-Click Compile Skill warm ascending chime (33.86s)
    add_glass_bell(33.86, [523.25, 659.25, 783.99], amp=0.11, dur_s=0.75)

    # Silky speed-ramp air-whooshes for Run #3 -> #20 (35.1s - 40.9s)
    wt = 35.1
    step = 0.46
    f_w = 240.0
    while wt < 40.8:
        add_soft_whoosh(wt, dur_s=min(0.20, step * 0.72), amp=0.075, f0=f_w, f1=f_w * 1.9, pan=0.28)
        wt += step
        step = max(0.22, step * 0.91)
        f_w = min(560.0, f_w + 18.0)

    # Batch 20/20 complete crystal bell (41.16s)
    add_glass_bell(41.16, [523.25, 659.25, 783.99, 1046.5], amp=0.10, dur_s=1.15)

    # =========================================================================
    # SCENE 5 (0:42 - 0:48): Confident Benchmark Proof + 3 Warm Stat Pop Hits
    # =========================================================================
    add_pad_chord(42.0, 6.0, [130.81, 196.0, 261.63, 392.0], amp=0.042, attack=0.3, release=0.5)
    # Smooth rising chart sweep (42.1s - 43.8s)
    add_soft_whoosh(42.1, dur_s=1.65, amp=0.075, f0=180, f1=440, pan=0.0)
    for beat_i in range(12):
        bt = 42.0 + beat_i * 0.5
        add_kick(bt, amp=0.19, f0=102.0, f1=46.0)
    # 3 crisp warm card pops (43.93s, 44.87s, 45.80s)
    for hit_t, freq, pan in [(43.93, 440.0, -0.3), (44.87, 523.25, 0.0), (45.80, 659.25, 0.3)]:
        add_sine(hit_t, 0.34, freq, freq, amp=0.11, attack=0.008, release=0.30, pan=pan, warmth=0.1)
        add_kick(hit_t, amp=0.16, f0=92.0, f1=44.0)

    # =========================================================================
    # SCENE 6 (0:48 - 0:52): Philosophy — Lush Deep Breathing Ocean Pad
    # =========================================================================
    add_pad_chord(48.0, 4.4, [130.81, 196.0, 246.94, 293.66, 392.0], amp=0.052, attack=0.65, release=1.1)

    # =========================================================================
    # SCENE 7 (0:52 - 0:55): Outro — Warm Shimmering Brand Resolve
    # =========================================================================
    add_pad_chord(52.0, 3.0, [130.81, 196.0, 261.63, 329.63, 392.0], amp=0.055, attack=0.22, release=1.4)
    add_glass_bell(52.05, [523.25, 659.25, 783.99], amp=0.095, dur_s=2.2)
    add_sine(52.0, 2.7, 65.41, 65.41, amp=0.15, attack=0.15, release=1.6)

    # Soft tanh gentle saturation & headroom before FFmpeg studio mastering
    peak = max(max(abs(x) for x in buf_l), max(abs(x) for x in buf_r)) or 1.0
    scale = 0.72 / peak

    pub_dir = os.path.join(os.path.dirname(__file__), "..", "public")
    os.makedirs(pub_dir, exist_ok=True)
    raw_path = os.path.join(pub_dir, "soundtrack_raw.wav")
    final_path = os.path.join(pub_dir, "soundtrack.wav")

    with wave.open(raw_path, "w") as wf:
        wf.setnchannels(2)
        wf.setsampwidth(2)
        wf.setframerate(SAMPLE_RATE)
        frames = bytearray()
        for l_val, r_val in zip(buf_l, buf_r):
            lv = math.tanh(l_val * scale * 1.15)
            rv = math.tanh(r_val * scale * 1.15)
            frames += struct.pack(
                "<hh",
                max(-32767, min(32767, int(lv * 32767))),
                max(-32767, min(32767, int(rv * 32767))),
            )
        wf.writeframes(frames)

    # Studio Mastering Chain via FFmpeg:
    # - Clean sub rumble (<30Hz) & smooth silky top roll-off (>9kHz)
    # - Carve harsh 2.8kHz ear-fatigue band (-4.5 dB)
    # - Subtle warm studio room reverb (aecho)
    # - Comfortable broadcast loudness (-16 LUFS, True Peak -2.0 dB)
    af = (
        "highpass=f=30,"
        "lowpass=f=9000,"
        "equalizer=f=2800:t=q:w=1.2:g=-4.5,"
        "aecho=0.85:0.88:34|58:0.20|0.12,"
        "loudnorm=I=-16:TP=-2.0:LRA=11"
    )
    subprocess.run(
        ["ffmpeg", "-y", "-i", raw_path, "-af", af, "-ar", "44100", "-ac", "2", final_path],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    os.remove(raw_path)
    print(f"Generated mastered stereo {final_path} ({os.path.getsize(final_path):,} bytes)")


if __name__ == "__main__":
    main()
