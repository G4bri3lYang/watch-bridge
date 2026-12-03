"""One-off: send a deliberately wrong account and watch what the watch does.

The question: does an account the watch does not recognise make it fall back to
"pairing a new device deletes data"? The watch advertises capability 0xAC
(different-account pairing optimization), so the expected answer is no - this
proves it instead of assuming.

The account is written into account.txt first; the caller backs that file up.

    python test_wrong_account.py
"""

import asyncio
import time

import device
from autoinstall import find_watch


async def wait_for_watch(prefer="AA:BB:CC:DD:EE:FF", minutes=10.0):
    deadline = time.monotonic() + minutes * 60
    while time.monotonic() < deadline:
        addr = await find_watch(10.0, prefer=prefer)
        if addr:
            return addr
        await asyncio.sleep(3)
    return None


async def main():
    addr = await wait_for_watch()
    if not addr:
        print("watch never showed up")
        return 1
    s = device.WatchSession(addr)
    try:
        print("\n>> 尝试用已存的密钥连接（不会再配对）...", flush=True)
        try:
            await s.open(full_pair=False, skip_account=False)
        except Exception as exc:
            print(f"   失败: {exc}\n>> 改成完整配对，手表会弹确认框，请点确认", flush=True)
            await s.open(full_pair=True, skip_account=False)
        print("\n>> 会话建立，开始发账号", flush=True)
        res = await s.refresh()
        info = res["info"]
        print(f"\n>> 连接后状态: 电量 {info.get('battery')}%  应用 {len(res['apps'])} 个")
        for pkg, ver, name in res["apps"]:
            print(f"     {pkg}  v{ver}")
        print(f"\n>> UDID = {res.get('udid')}")
        alarms = await s.p.step_alarms(None)
        print(f">> 闹钟 {len(alarms) if alarms is not None else '?'} 个")
        print("\n>> 数据完好 = 手表没有执行删除")
        return 0
    finally:
        await s.close()


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
