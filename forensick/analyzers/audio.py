import io
import wave

NAME = "audio"


def supports(a, data):
    return a.kind in {"wav", "flac", "ogg", "mp3", "aiff", "mp4"}


def decode_media(ctx, a):
    if "ffmpeg" not in ctx.config.tools or ctx.config.mode == "quick":
        ctx.warn(f"{a.id}: compressed audio skipped. Use --tools ffmpeg in standard or deep mode.")
        return
    import time
    from ..external import bounded_command, which
    exe = which("ffmpeg")
    if not exe:
        ctx.warn(f"{a.id}: FFmpeg is required for {a.kind}/compressed audio decoding.")
        return
    if a.metadata.get("audio_normalized"):
        ctx.warn(f"{a.id}: normalized audio could not be parsed.")
        return
    # Read input through stdin and allow only pipe: demuxer requests cannot open
    # arbitrary local files or network URLs contained in a media playlist.
    argv = [exe, "-nostdin", "-v", "error", "-protocol_whitelist", "pipe", "-i", "pipe:0",
            "-map", "0:a:0", "-t", str(ctx.config.audio_seconds), "-vn", "-ac", "1", "-ar", "16000",
            "-acodec", "pcm_s16le", "-f", "wav", "pipe:1"]
    result = bounded_command(argv, min(ctx.config.tool_timeout, ctx.config.budget-(time.perf_counter()-ctx.started)),
                             cap=ctx.config.max_child_bytes, binary=True, cwd=ctx.output, input_path=a.path)
    content = result.pop("output")
    result.update(artifact=a.id, tool="ffmpeg")
    ctx.tool_runs.append(result)
    if result["status"] != "completed" or result["returncode"] != 0:
        ctx.warn(f"{a.id}: FFmpeg conversion failed/limited ({result['status']}, exit {result['returncode']}).")
        return
    ctx.derive(a, content, "normalized-audio.wav", "ffmpeg-audio-decode",
               {"audio_normalized": True, "duration_limit_seconds": ctx.config.audio_seconds,
                "note": "Resampling/mono conversion changes sample bits; LSB analysis of this child is skipped."})


def analyze(ctx, a, data):
    if a.kind != "wav":
        decode_media(ctx, a)
        return
    try:
        wav = wave.open(a.path, "rb")
    except (wave.Error, EOFError):
        decode_media(ctx, a)
        return
    with wav:
        channels, width, rate, frames = wav.getnchannels(), wav.getsampwidth(), wav.getframerate(), wav.getnframes()
        if rate <= 0:
            raise ValueError("Invalid WAV sample rate")
        a.metadata["audio"] = {"channels": channels, "sample_width": width, "sample_rate": rate,
                               "frames": frames, "duration_seconds": frames/rate}
        if ctx.config.mode == "quick":
            return
        if channels > 8 or width not in (1, 2, 3, 4) or rate > 192000:
            ctx.warn(f"{a.id}: unsupported WAV layout for signal analysis.")
            return
        maximum = min(frames, int(ctx.config.audio_seconds*rate), ctx.config.max_child_bytes//(channels*width))
        raw = wav.readframes(maximum)
    if frames > maximum:
        ctx.warn(f"{a.id}: audio sample limit applied ({maximum/rate:.2f} seconds read).")
    try:
        import numpy as np
    except ImportError:
        ctx.warn("NumPy not installed: WAV signal analysis unavailable; header and raw-content checks still run.")
        return
    if width == 3:
        octets = np.frombuffer(raw, dtype=np.uint8)
        octets = octets[:len(octets)//3*3].reshape(-1,3).astype(np.int32)
        samples = octets[:,0] | (octets[:,1]<<8) | (octets[:,2]<<16)
        samples = (samples ^ 0x800000)-0x800000
    else:
        dtype = {1: "u1", 2: "<i2", 4: "<i4"}[width]
        samples = np.frombuffer(raw, dtype=dtype)
    samples = samples[:len(samples)//channels*channels].reshape(-1, channels)
    if len(samples) < 128:
        return
    floats = samples.astype(float)
    if width == 1:
        floats -= 128
    mono = floats.mean(axis=1)
    if ctx.config.mode=="deep" and rate>=4000 and len(mono)>=rate:
        morse(ctx,a,np,mono,rate)
    # DTMF heuristic: dual peaks, dominance over competing row/column frequencies,
    # at least two consecutive frames, and silence-separated repeated digits.
    frequencies = [697, 770, 852, 941, 1209, 1336, 1477, 1633]
    keypad = ["123A", "456B", "789C", "*0#D"]
    window = max(128, int(rate*.04))
    hop = max(1, int(rate*.02))
    nfft = 1 << (window*4-1).bit_length()
    bins = [round(f*nfft/rate) for f in frequencies]
    digits, previous, held, emitted = [], None, 0, None
    amplitude = max(float(np.max(np.abs(mono))), 1)
    if rate < 3400:
        ctx.warn(f"{a.id}: sample rate too low for DTMF analysis.")
    for start in range(0, len(mono)-window+1 if rate >= 3400 else 0, hop):
        ctx.checkpoint()
        chunk = mono[start:start+window]
        symbol = None
        if float(np.sqrt(np.mean(chunk*chunk))) > amplitude*.05:
            spectrum = np.abs(np.fft.rfft(chunk*np.hanning(window), nfft))
            energies = np.array([max(spectrum[max(0,b-1):b+2]) for b in bins])
            row, col = int(np.argmax(energies[:4])), int(np.argmax(energies[4:]))
            row_sorted, col_sorted = np.sort(energies[:4]), np.sort(energies[4:])
            ratio = energies[row]/max(energies[4+col], 1e-9)
            if row_sorted[-1] > 2*max(row_sorted[-2], 1e-9) and col_sorted[-1] > 2*max(col_sorted[-2], 1e-9) and .15 < ratio < 6:
                symbol = keypad[row][col]
        if symbol == previous:
            held += 1
        else:
            previous, held = symbol, 1
        if symbol is None:
            emitted = None
        elif held >= 2 and emitted != symbol:
            digits.append(symbol)
            emitted = symbol
    if digits:
        decoded = "".join(digits)
        ctx.add(a, "clue", "DTMF candidate sequence", decoded, "medium", "dtmf-spectral-peaks")
        ctx.derive(a, decoded.encode(), "dtmf.txt", "dtmf-spectral-peaks")
    if ctx.config.mode == "deep" and not a.metadata.get("audio_normalized"):
        from .text import flag_regex, CREDENTIAL
        from ..util import textlike, kind
        for channel in range(channels):
            ctx.checkpoint()
            bits = (samples[:, channel].astype(np.int64) & 1).astype(np.uint8)
            for order in ("big", "little"):
                decoded = np.packbits(bits, bitorder=order).tobytes()
                if flag_regex(ctx).search(decoded) or CREDENTIAL.search(decoded) or kind(decoded) not in ("unknown", "text") or textlike(decoded[:128]):
                    ctx.derive(a, decoded, f"wav-lsb-ch{channel}-{order}.bin", f"pcm-sample-lsb/ch{channel}/{order}")
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except ImportError:
        ctx.warn("Matplotlib not installed: audio spectrogram preview unavailable.")
        return
    ctx.checkpoint()
    # Bound the STFT matrix even on long or high-rate signals.
    if len(mono) > 1_048_576:
        ctx.warn(f"{a.id}: spectrogram preview limited to the first 1,048,576 samples.")
        mono = mono[:1_048_576]
    fig, ax = plt.subplots(figsize=(11, 4))
    with np.errstate(divide="ignore", invalid="ignore"):
        ax.specgram(mono, NFFT=512, Fs=rate, noverlap=512-min(512, max(128, len(mono)//1600)), cmap="magma")
    ax.set(title=f"forensick · audio spectrogram ({len(mono)/rate:.2f} seconds)", xlabel="Time (s)", ylabel="Frequency (Hz)")
    fig.tight_layout()
    target = ctx.output / "artifacts" / f"{a.id}_spectrogram.png"
    fig.savefig(target, dpi=120)
    plt.close(fig)
    a.metadata["spectrogram"] = target.relative_to(ctx.output).as_posix()


def morse(ctx,a,np,mono,rate):
    """Look for alternating silence and key-down runs in clean two-duration audio."""
    width = max(1,round(rate*.005))
    env = np.abs(mono[:len(mono)//width*width].reshape(-1,width)).mean(axis=1)
    if env.max()<=0:
        return
    on = env>env.max()*.25
    boundaries = np.r_[0,np.flatnonzero(np.diff(on))+1,len(on)]
    if not 20<=len(boundaries)<=8000:
        return
    lengths = np.diff(boundaries)
    sounds = lengths[on[boundaries[:-1]]]
    short,long = np.percentile(sounds,[20,80])
    if short<3 or not 2< long/short<4.5:
        return
    if np.mean((sounds<short*.65)|((sounds>1.5*short)&(sounds<.7*long))|(sounds>1.4*long))>.1:
        return
    table = dict(zip((".- -... -.-. -.. . ..-. --. .... .. .--- -.- .-.. -- -. --- .--. --.- .-. ... - ..- ...- .-- -..- -.-- --.. "
                      "----- .---- ..--- ...-- ....- ..... -.... --... ---.. ----.").split(),"abcdefghijklmnopqrstuvwxyz0123456789"))
    units = []
    for pos,n in zip(boundaries,lengths):
        if on[pos]:
            units.append("." if n<(short+long)/2 else "-")
        elif n>2*short:
            units.append(" / " if n>5.5*short else " ")
    letters = "".join(units).strip(" /").split()
    decoded = "".join(" " if token=="/" else table.get(token,"?") for token in letters)
    if len(decoded)>=6 and decoded.count("?")<=.05*len(decoded):
        ctx.add(a,"clue","Possible Morse audio",decoded,"medium","morse-duration",
                details={"dot_ms":round(short*width/rate*1000,2),"symbols":" ".join(letters)[:4096]})
        ctx.derive(a,decoded.encode(),"morse.txt","morse-duration")
        # Ordinary Morse does not represent braces. Keep the verbatim decoding
        # and separately label an inferred conventional wrapper when announced.
        import re
        marker = re.search(r"\bflag (?:is|equals) ([a-z0-9]{1,16}?ctf)([a-z0-9]{4,128})\b",decoded)
        if marker:
            candidate = f"{marker[1]}{{{marker[2]}}}"
            from .text import matches
            if next(matches(ctx,candidate.encode()),None):
                ctx.add(a,"flag","Inferred Morse flag format",candidate,"low","morse-inferred-braces",
                        details={"transcript":decoded,"inferred":"Braces inserted after the spoken prefix. Check casing."})
