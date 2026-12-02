"""Decode the two sleep files pulled off the watch.

sleepstate (0x2C file 0x0E) - the sleep sessions themselves:
    records of 16 bytes, little-endian:
        4 startTime (epoch seconds) | 4 endTime | 8 unknown

sleepdata (0x2C file 0x0F) - the raw stream behind them:
    a container of tagged packets, zero padded between them, LE fields
        0x01 ACC : 1 byte length, body = 4 timestamp + 2 flags
        0x02 PPG : 2 byte length, body = 4 timestamp + 1 count
                   + peak array (count values) + amplitude array
    The peak array holds beat-to-beat intervals in units of 10 ms, so
         beat time = timestamp*1000 + peak*10 ms
    Two compression schemes are used for both arrays:
        0xAA raw    : count little-endian shorts
        0xBB delta  : first short, then bytes (0xFF restarts with a new short;
                      for peaks the bytes are deltas, for amplitudes they are
                      added to a base offset)

Ported from Gadgetbridge's HuaweiTruSleepParser.  Note that Gadgetbridge never
implemented sleep staging on top of this ("FIXME: Sleep analysis algorithm
implemented here"), so this tool reports the sessions plus heart rate and HRV
derived from the beat intervals - not light/deep/REM stages.
"""

import sys
from datetime import datetime, timezone

TAG_ACC = 0x01
TAG_PPG = 0x02
C_RAW = 0xAA
C_DELTA = 0xBB
C_RESTART = 0xFF


class Reader:
    def __init__(self, data):
        self.d = data
        self.i = 0

    def left(self):
        return len(self.d) - self.i

    def u8(self):
        v = self.d[self.i]
        self.i += 1
        return v

    def u16(self):
        v = int.from_bytes(self.d[self.i:self.i + 2], "little")
        self.i += 2
        return v

    def i16(self):
        v = int.from_bytes(self.d[self.i:self.i + 2], "little", signed=True)
        self.i += 2
        return v

    def i32le(self):
        v = int.from_bytes(self.d[self.i:self.i + 4], "little", signed=True)
        self.i += 4
        return v

    def take(self, n):
        v = self.d[self.i:self.i + n]
        self.i += n
        return v


def decode_peak(count, r):
    tag = r.u8()
    out = []
    if tag == C_RAW:
        for _ in range(count):
            out.append(r.i16())
        return out
    if tag == C_DELTA:
        working = r.i16()
        out.append(working)
        for _ in range(count - 1):
            c = r.u8()
            if c == C_RESTART:
                working = r.i16()
            else:
                working += c
            out.append(working)
        return out
    raise ValueError(f"peak compression {tag:#04x}")


def decode_amp(count, r):
    tag = r.u8()
    out = []
    if tag == C_RAW:
        for _ in range(count):
            out.append(r.i16())
        return out
    if tag == C_DELTA:
        offset = r.i16()
        working = 0
        while r.left() > 0:
            c = r.u8()
            if c == C_RESTART:
                working = offset + r.i16()
            else:
                working = offset + c
            out.append(working)
        return out
    raise ValueError(f"amp compression {tag:#04x}")


def parse_state(data):
    """Sleep sessions: list of (start_epoch_s, end_epoch_s)."""
    out = []
    for i in range(0, len(data) - 15, 16):
        start = int.from_bytes(data[i:i + 4], "little")
        end = int.from_bytes(data[i + 4:i + 8], "little")
        if start and end and end > start:
            out.append((start, end))
    return out


def parse_data(data):
    """Tagged ACC/PPG packets -> (acc seconds, ppg [(ms, amp)])."""
    r = Reader(data)
    acc, ppg = [], []
    bad = 0
    while r.left() > 0:
        tag = r.u8()
        if tag == TAG_ACC:
            if r.left() < 1:
                break
            n = r.u8()
            if r.left() < n:
                break
            body = Reader(r.take(n))
            if n >= 6:
                acc.append((body.i32le(), body.u16()))
        elif tag == TAG_PPG:
            if r.left() < 2:
                break
            n = r.u16()
            if r.left() < n:
                break
            body = Reader(r.take(n))
            try:
                if n < 5:
                    continue
                ts = body.i32le()
                count = body.u8()
                if not count:
                    continue
                peaks = decode_peak(count, body)
                amps = decode_amp(count, body) if body.left() else [0] * count
                for k in range(min(len(peaks), len(amps))):
                    ppg.append((ts * 1000 + peaks[k] * 10, amps[k]))
            except Exception:
                bad += 1
    return acc, ppg, bad


def hr_stats(ppg, lo_ms, hi_ms):
    """HR and HRV from beat timestamps inside one window.

    The watch records PPG in bursts with gaps between them, so consecutive
    differences may only be taken inside a burst (gap < 5 s) or the gaps
    themselves would dominate RMSSD.
    """
    ts = sorted(t for t, _ in ppg if lo_ms <= t <= hi_ms)
    if len(ts) < 3:
        return None
    bursts = [[ts[0]]]
    for t in ts[1:]:
        if t - bursts[-1][-1] <= 5000:
            bursts[-1].append(t)
        else:
            bursts.append([t])
    bursts = [b for b in bursts if len(b) >= 3]
    if not bursts:
        return None
    rr_all = []
    diffs = []
    for b in bursts:
        rrs = [b[i + 1] - b[i] for i in range(len(b) - 1)]
        rr_all += rrs
        diffs += [rrs[i + 1] - rrs[i] for i in range(len(rrs) - 1)]
    if not rr_all:
        return None
    mean = sum(rr_all) / len(rr_all)
    rmssd = (sum(d * d for d in diffs) / len(diffs)) ** 0.5 if diffs else 0.0
    return {"beats": len(ts), "bursts": len(bursts), "mean_rr": mean,
            "hr": 60000.0 / mean if mean else 0.0, "rmssd": rmssd}


def fmt(ts):
    return datetime.fromtimestamp(ts, timezone.utc).astimezone().strftime("%m-%d %H:%M")


def main(state_path, data_path=None):
    state = open(state_path, "rb").read()
    sessions = parse_state(state)
    print(f"=== {state_path}  {len(state)} B")
    print(f"  {len(sessions)} sleep session(s)")
    for start, end in sessions:
        hours = (end - start) / 3600
        print(f"    {fmt(start)} -> {fmt(end)}   {hours:.1f} h")

    if not data_path:
        return
    raw = open(data_path, "rb").read()
    acc, ppg, bad = parse_data(raw)
    print(f"\n=== {data_path}  {len(raw)} B")
    print(f"  ACC records: {len(acc)}   PPG beats: {len(ppg)}   undecodable packets: {bad}")
    if acc:
        print(f"  ACC cover {fmt(acc[0][0])} .. {fmt(acc[-1][0])}")
    if ppg:
        print(f"  PPG cover {fmt(ppg[0][0]/1000)} .. {fmt(ppg[-1][0]/1000)}")
    for start, end in sessions:
        st = hr_stats(ppg, start * 1000, end * 1000)
        if not st:
            continue
        print(f"    {fmt(start)} session: {st['beats']} beats in {st['bursts']} bursts, "
              f"HR {st['hr']:.0f} bpm, mean RR {st['mean_rr'] / 1000:.2f} s, "
              f"RMSSD {st['rmssd']:.0f} ms")


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2] if len(sys.argv) > 2 else None)
