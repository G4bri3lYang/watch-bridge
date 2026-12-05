# watch-bridge

在 Windows 上用蓝牙直接连接华为轻智能手表（Lite Wearable，实测 HUAWEI WATCH FIT 3），
安装 HAP、读设备信息、读闹钟和表盘、导出睡眠 / 压力 / 调试日志 / GPS 轨迹。

整个链路（配对、HiChain 认证、会话加密、文件传输、安装状态机）都是本项目自己实现的，
不依赖手机、不依赖"腕连手表助手"，也不需要华为运动健康。

华为账号只在**首次配对**时用得上，而且**建议填上**：手表停在「配对设备」界面时，
不发账号它会把这次配对判为失败——就算进去了，也会在配对完不久自动断开，重连后卡在
配对界面、进不了桌面。把 ID 填进顶栏再配对就能正常收尾。已经配对过的表，
日常连接、认证、读数据、装包全程不需要账号。

协议来自对 `腕连手表助手.apk` 的反编译，并用 Gadgetbridge 的华为实现交叉验证。
本工具是独立实现，与上述两家无关。

---

## 能做什么

| 分类 | 内容 |
|---|---|
| 连接 | BLE 直连，MTU 517；首次配对后保存长期密钥，之后一键重连不弹窗 |
| 设备信息 | 电量、型号、固件版本、序列号、蓝牙 MAC、设备指纹 |
| 应用 | 列出已装应用（包名 / 版本 / 中文名）；**安装已签名的 HAP**，安装进度实时显示；**卸载**选中的应用 |
| 标识 | 序列号、型号、固件、MAC、设备指纹；签名用的 **UDID** 连上即自动算出（见下） |
| 闹钟 | 读出全部闹钟的时间与开关 |
| 表盘 | 列出已装表盘（ID / 版本 / 当前在用） |
| 睡眠 | 下载睡眠段、原始脉搏流（PPG）；解析出每段的起止、心率、RMSSD |
| 压力 | 下载 `rrisqi` 文件，解析每天的压力分和 12 维特征 |
| 调试日志 | 下载手表固件的 MCU / GPU 日志 |
| GPS | 按运动记录下载轨迹，解析距离/配速并导出 `.gpx` |

---

## 适用型号

### 实测通过

| 型号 | 产品名 | 固件 | 已验证 |
|---|---|---|---|
| HUAWEI WATCH FIT 3 | `Solo-B19S` / `SLO-B19` | `5.0.0.36(C00M07)` | 连接 / 配对 / 重连、HAP 安装（102 INSTALLED）、应用列表、闹钟、表盘、睡眠、压力、调试日志 |

GPS 轨迹导出已实现但**尚未在真机上验证**（需要先有一条真实的运动记录）。

### 理论适用

同一协议族的华为 / 荣耀穿戴设备。依据：Gadgetbridge 用同一套协议
（`0x5A` 帧 + TLV + HiChain + AES-GCM）实现了 **54 个型号**，覆盖：

- **手表**：Watch 3 / 4 Pro / 5 / 6、Watch D2 / D3、Ultimate / Ultimate2、
  GT / GT2 / GT2e / GT3 / GT4 / GT5 / GT6 / GT7 / GT Cyber / GT Runner / GT Runner2、
  Watch Fit / Fit2 / Fit3 / Fit4 Pro / Fit5 / Fit5 Pro、
  MagicWatch / MagicWatch2、Honor Watch 4 / 5 / 5 Pro / 6 / GS3 / GS Pro
- **手环**：Band 2 Pro ~ Band 11 / 11 Pro、A2、AW70、TalkBand B6 / B7、Honor Band 3 ~ 10

**这不是"插上就能用"的清单。** 每台设备至少要重新确认三件事：

1. **能力位**（`0x01/0x37`）：长度和含义随固件变化
2. **可用的数据类型**：ECG、皮温、GPS、序列数据取决于有没有对应传感器
   （本机没有 ECG 和皮温：`0x18` GPS 参数有回复，`0x23` ECG 没有）
3. **HAP 安装规则**：`<bundleName>_INSTALL` 这个命名和内层 `.bin` 的取法是从腕连
   逆出来的，**不同固件是否一致没有验证过**；而且签名 profile 必须绑定目标设备的 UDID

换设备的建议顺序：先 `python applist.py 12 --sweep` 探能力 →
`--download all2c` 探数据 → 最后才试安装。

---

## 环境

- Windows 10 / 11，蓝牙适配器支持 BLE
- Python 3.10+（实测 3.13.15）
- 依赖：

```powershell
pip install bleak cryptography
```

**不需要华为 SDK，也不需要 DevEco。** 工具的运行时第三方依赖只有 `bleak` 和
`cryptography`（经典蓝牙路径另需 WinRT 包），没有调用任何华为库、也没有调用
`hapsigntoolv2`。华为那套工具链只在你要自己**构建和签名** HAP 的时候才用得上，
跟本工具完全无关 —— 签名好的包交给它就行。

只有走经典蓝牙 RFCOMM（`--rfcomm`，未验证）才需要额外的 WinRT 包：

```powershell
pip install winrt-runtime winrt-Windows.Devices.Bluetooth.Rfcomm `
            winrt-Windows.Devices.Enumeration winrt-Windows.Networking.Sockets `
            winrt-Windows.Storage.Streams
```

---

## 快速开始

```powershell
cd pc-bridge
python app.py
```

不想装 Python 的话，直接下 [Releases](../../releases) 里的 `watch-bridge.exe`，双击运行。

界面上从左到右的操作顺序：

1. **扫描** —— 找广播里的手表（按 `0xFE86` 服务识别），把地址填进输入框
2. **首次配对** —— 手表会弹一个确认框，**30 秒内点确认**；之后长期密钥保存在 `watch-key.txt`
3. **连接** —— 有密钥之后按下这个就行，不弹窗
4. 切到对应页签操作

### 手表什么时候能连上

手表平时不广播。可靠的触发方式：

> 手机连上手表 → 手机蓝牙设置里点「取消配对」 → 手表开始广播

被电脑连过之后会停 1~2 分钟再恢复。刚装完包之后也可能静默一段时间。

### 首次配对之后

如果哪次「连接」提示密钥被拒绝，说明手表那边把配对清了，重新点一次「首次配对」即可。

---

## 界面说明

### 设备信息

电量、型号、固件、序列号、MAC、指纹。切到这个页签点「刷新」重新读。

最后一行是**签名 UDID**，连上表就自动显示——**它是本地算出来的，不需要从手表读**：

```
UDID = SHA256( 序列号 + 蓝牙地址 )      两者都取大写，地址去掉冒号
```

两台不同型号（`Solo-B19S`、`Solo-B19T`）都逐位验证过，256 位精确匹配。

**注意用的是蓝牙地址**（适配器看到的那串），不是 `ProductInfo` 里报的 MAC——
两者有几位不同，用错就算不出来。

也可以点「从 profile 读取 UDID…」选一个 `.p7b` 或已签名的 HAP，把
`debug-info.device-ids` 解出来核对，确认这个包确实绑在这台表上。

### 应用

已装应用列表。**安装**流程：

1. 自己把 HAP 签好名（详见下面「签名」一节）
2. 点「安装已签名 HAP…」选文件
3. 进度条跟着手表回报的百分比走，装完会自动刷新应用列表

**卸载**：在列表里点一行，再点「卸载选中应用」，手表回报 105 才算成功
（104 开始 / 105 完成 / 106 失败，日志里能看到）。

> 装完或卸载完，手表的安装通道要冷却一会儿（实测约一分钟）。紧接着再传会卡在
> 参数协商之后没有任何数据块请求，等一会儿重试就好。

### 数据

- **内容**：睡眠（状态+原始 PPG+RRI）/ 只问有哪些健康文件 / 调试日志 / 运动 GPS 轨迹
- **范围（天）**：往前取多少天，睡眠和压力建议 30
- **保存到**：下载目录，会记住；「打开」跳到资源管理器，「解析目录里的文件」把已有文件重新解析一遍

下载完成后下面的文本框里**自动显示解析结果**，GPS 还会在同目录导出同名 `.gpx`。

### 闹钟 / 表盘

两个列表，点「刷新」读取。

### 日志

完整协议日志。每次会话同时写到 `logs/session-*.txt`，可以事后用 `decode_log.py` 离线解密回放。

---

## 命令行

界面之外还留了一套脚本，方便批处理和排查。

```powershell
# 守着广播，自动连上并安装（--pair 时走完整配对）
python autoinstall.py "tinyhap_signed.hap" 45 --pair

# 只列应用 / 只列服务能力 / 只跑只读探测
python applist.py 10
python applist.py 10 --services
python applist.py 12 --sweep

# 下载
python applist.py 10 --download health --days 30
python applist.py 12 --download all2c  --days 30
python applist.py 10 --download debug
python applist.py 10 --download gps     --days 60

# 不开界面验证协议层
python smoke.py

# 离线解析
python analysis.py downloads\sleepstate-0x0E.bin
python sleep.py downloads\sleepstate-0x0E.bin downloads\sleepdata-0x0F.bin
python rri.py   downloads\rri-0x10.bin
python decode_log.py logs\session-20261202-113436.txt
```

`pair.py` 是最底层的入口，可以直接跑：

```powershell
python pair.py --address AA:BB:CC:DD:EE:FF                      # 完整配对 + 初始化
python pair.py --address AA:BB:CC:DD:EE:FF --reconnect          # 用已存密钥重连
python pair.py --address AA:BB:CC:DD:EE:FF --reconnect --install app.hap
```

---

## 签名（本工具不负责）

工具只接收**已经签好名**的 HAP，自己不碰签名，也不需要华为 SDK。

签名由你自己用 DevEco / `hapsigntoolv2` / AGC 完成，要点：

1. Lite Wearable 是**双层签名**：先签内层 `.bin`，再签外层 HAP
2. 调试 profile 里的 UDID 必须包含**这台手表**的 UDID，否则装不上
3. profile 里的 `bundle-name` 必须和 HAP 的包名一致

工具侧不需要知道签名细节，拿到的 HAP 会被解包取内层 `.bin` 去装（见下节）。

---

## 华为账号与"删除数据"的联系

手表在配对时可能提示「删除数据」。这条提示是**手表自己弹的**，和本工具无关，
但触发条件已经实测清楚了，所以写在这里。

`0x1A/0x05` 的载荷：

| tag | 内容 |
|---|---|
| `0x01` | 账号字符串；没有账号时是单字节 `00` |
| `0x03` | 单字节 `01`，手表能力位 `0xAC`（*different-account pairing optimization*）为真时才带 |

**实测结果**（三块表之外的第四组数据，同一台表上做的对照）：

| 我们发的 | 手表反应 |
|---|---|
| 不发（默认） | 不弹任何提示。反复配对十几次，应用/表盘/闹钟/睡眠数据全部完好 |
| 发**手表已知的**账号 | 不弹提示 |
| 发一个**对不上**的账号（测试用 `12345`） | **弹「删除数据」并等待确认**，点了取消后数据完好 |

所以：**手表确实会拿收到的账号和自己记录的比对**，对不上就走删除流程；
`0x03` 那个优化位并不能免掉这一步。

## 第一次配对：建议填上华为 ID

这条是实测出来的，而且和"能不能连上"是两件事：

| 场景 | 不发账号 | 发账号 |
|---|---|---|
| **手表停在「配对设备」界面，做首次配对** | 协议层能配对成功，但手表判定**配对失败**；就算侥幸进了，也会在配对完不久**自动断开**，重连后手表卡在配对界面、**进不了桌面** | 配对成功，直接回桌面 |
| 已经配对过的表，日常连接 / 读数据 / 装包 | 完全正常 | 也正常 |

也就是说：**从「连接新设备」界面走的那一次，必须带上账号**；之后怎么用都不需要。
这也是为什么顶栏留了「华为 ID」输入框——**建议第一次配对就先填上**，
不然手表会在配对后断开，然后卡在配对界面。

填的前提是：必须是**这台表已经认识的那个账号**，随便填一个会触发删除提示。
如果你从来没在这块表上用过腕连、不知道是哪个：先留空试一次，只要配对后手表能正常
回桌面就不用填；一旦出现"配对后断开、进不了桌面"，再回来填。

界面上：顶栏有「华为 ID」输入框，旁边的「从 cookie 提取…」
可以从粘贴进来的 `x-hd-grey` 里自动抠出 `agcTeamId`。取法：

1. 浏览器登录 AGC 控制台
   `https://developer.huawei.com/consumer/cn/service/josp/agc/index.html#/`
2. F12 → Application → Cookies → 选上面那个地址
3. 找到 `x-hd-grey`，复制它的 Value，粘进工具点「提取」

也可以直接填纯数字，或整段 `Cookie:` 头一并粘贴——都会解析。

账号值的来源（手机端怎么取的）：在 WebView 里登录 `developer.huawei.com`，
再从 `x-hd-grey` cookie 里正则提出 `agcTeamId`——是**开发者团队 ID**，
不是普通华为账号 ID。本工具早期发过这个值，和自己用腕连时手表记下的一致，
所以那次没弹提示。

---

## 数据格式

### HAP 上传

手表收的不是 `.hap` 本身。工具会自动：

1. 解压 HAP，按 `app.bin` → `entry/bin/app.bin` → `ets/app.bin` → `watchapp.bin` → 任意 `*.bin` 的顺序取出内层包
2. 从内层包头部读出 `bundleName`
3. FileInfo 的名字填 `<bundleName>_INSTALL`（不是文件名）

这两点错了会长得很像"协议不对"：传输会完整成功、手表也会回"传完了"，但安装立刻 103 失败且手表毫无动作。

### 健康文件

| 文件类型 | fileId | 内容 |
|---|---|---|
| 睡眠状态 | `0x0E` | 每段 16 字节：开始/结束时间 + 8 字节未知 |
| 睡眠原始流 | `0x0F` | 带标签的 ACC / PPG 包，PPG 里是逐拍间隔（10 ms 为单位） |
| 压力 / HRV | `0x10` | 48 字节头 + 每条 66 字节（起止时间、压力分、12 个 float 特征） |
| GPS | `0x11` | 0x20 偏移起：标志位 + 起始时间/经纬度，之后 15 或 19 字节增量记录 |

解析代码分别在 `sleep.py`、`rri.py`、`analysis.py`，都是纯标准库。

---

## 已知限制

- **一次只能连一条链路**：手机连着表时电脑会被踢掉
- **同一版本号不能覆盖安装**：覆盖装自己打的包必须先递增 `version.code`，
  否则手表的安装会停在 10% 永远不动，**既不报错也不完成**
- **GPS 需要运动记录**：手表上没记录过运动就没有轨迹文件，查询会回 count = 0
- **睡眠分期拿不到**：文件里只有原始脉搏和体动，浅睡/深睡/REM 是固件算的，不在数据里
- **不是所有华为表都能直接换**：协议通用，但能力位、可用文件类型、传感器各不相同，
  换设备后建议先跑 `--sweep` 和 `--download all2c` 探一遍
- **经典蓝牙 RFCOMM 路径未验证**（`--rfcomm`）

---

## 排错

**连上就断 / `start_notify` 报 Unreachable**
给手表做过 Windows 级蓝牙绑定又只解掉一半，会把 GATT 缓存弄坏。
去 设置 → 蓝牙和设备，**删除这个设备**，然后重新扫。**不要给手表做 Windows 配对。**

**扫描不到手表**
手表没在广播。按上面「什么时候能连上」那一节触发。

**报 `Characteristic 0000fe02... was not found`**
两种原因，按顺序排：

1. 手表还在**配对新设备**的界面上。这个状态下它只暴露三个标准服务
   （`0x1801` / `0x1800` / `0x180F`），厂商服务 `0x3802` 和 `FE86` 直接不出现，
   所以协议通道根本不存在。让手机重新连一下手表，或者等配对界面超时退出。
2. GATT 缓存坏了。去 设置 → 蓝牙和设备，删除这个设备，再重新扫。

**安装卡在 10%**
版本号和手表里已有的相同。把 `version.code` 加一重新打包签名。

**装完找不到图标 / 打不开**
"HAP 装进去了" 和 "应用能跑" 是两件事，后者取决于包本身（API 版本、模块结构）。

**回复解析失败 / decrypt failed**
靠日志判断：`logs/session-*.txt` 里有完整的收发帧，`decode_log.py` 能离线解密。

---

## 来源与许可

完整说明见 [NOTICE.md](NOTICE.md)。要点：

**许可** —— 唯一带来义务的是这几个照 Gadgetbridge（AGPL-3.0）的实现逻辑移植过来的
文件：`rri.py`、`sleep.py`、`analysis.py` 的 GPS 部分、`probe_spec.py`，
外加两个常量。因此**对外分发时应整体按 AGPL-3.0 提供**；自己用不受约束。

**出处** —— 协议行为来自对第三方手表助手应用的反编译分析，提取的是命令号、
字段布局这类事实，再用 Python 重写；**那个应用的代码、smali、资源没有任何一部分
进入本项目**，也不构成版权上的衍生。反编译目录、别人的 `*.hap`、私钥和每台设备的
配对密钥都不随项目分发，已在 `../.gitignore` 里排除。

本项目与华为、荣耀、Gadgetbridge 均无隶属关系。

---

## 目录

```
pc-bridge/
  app.py            桌面应用入口
  device.py         会话封装（连接 / 查询 / 安装 / 下载）
  pair.py           协议实现：配对、HiChain、会话加密、0x28 上传、0x2A 应用、0x0A/0x2C 下载
  transport.py      BLE / RFCOMM 传输层
  probe.py          只读探针 + 帧组装 + TLV 编解码
  hapinfo.py        HAP 解包：内层 bin、bundleName、_INSTALL 名字
  analysis.py       下载文件 -> 可读报告（含 GPS -> GPX）
  sleep.py          TruSleep 原始流解析
  rri.py            压力 / HRV 文件解析
  decode_log.py     会话日志离线解密
  autoinstall.py    守广播自动装
  applist.py        扫描 + 查询 / 下载
  smoke.py          协议层自检
  probe_spec.py     只读命令目录（`--sweep` 用）
  downloads/        默认下载目录
  logs/             每次会话的完整日志
  watch-key.txt     长期密钥（每台设备独立）
  account.txt       下发用的账号 ID
  app-config.json   界面配置（地址、下载目录）
```

---

## 当前实测状态

在两台设备上验证过（`Solo-B19S` 和 `Solo-B19T`，固件都是 `5.0.0.36(C00M07)`）：

- 连接、配对、重连、会话初始化
- 安装 HAP（2.6 MB 和 208 KB 各一个，都到 `102 INSTALLED`）、卸载（105）
- 应用列表、闹钟（7 个）、表盘（15 个）
- 睡眠（状态 + 163 KB 原始流）、压力（27 天 335 条）、调试日志
- **GPS 轨迹**：1939 个点、34 分钟、1.78 km，导出 GPX 后坐标和路径都合理
- **UDID 本地计算**：两台表逐位对上

未验证：RFCOMM 路径（经典蓝牙）。
