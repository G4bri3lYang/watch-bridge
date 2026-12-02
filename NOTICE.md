# 来源与许可

这里有两件事，性质完全不同，分开写：

- **许可义务**：只有衍生自 Gadgetbridge 的部分才有，来自 AGPL-3.0
- **出处说明**：协议知识是怎么得到的。这是方法说明，不产生任何许可义务

---

# 一、许可

## 1. 独立实现（本项目自己的代码）

协议行为从对第三方应用的反编译产物里**读出来**，然后用 Python 重新实现。
代码是自己写的；**那个应用的代码、smali、资源没有任何一部分进入本项目**。

| 部分 | 文件 |
|---|---|
| BLE 传输、帧封装、TLV 编解码、CRC | `transport.py`、`probe.py` |
| LinkParams / SecurityNegotiation / PinCode | `pair.py` |
| HiChain 四步握手（auth + bind）、长期密钥与会话密钥 | `pair.py` |
| AES-GCM 会话信封（0x7C/0x7D/0x7E） | `pair.py` |
| 0x28 文件上传状态机、0x2A 安装状态与应用列表 | `pair.py` |
| 0x0A / 0x2C 文件下载流程 | `pair.py` |
| HAP 解包与 `_INSTALL` 命名规则 | `hapinfo.py` |
| 会话封装与桌面界面 | `device.py`、`app.py` |

## 2. 衍生自 Gadgetbridge（AGPL-3.0）

下面这些是照着 Gadgetbridge 的实现逻辑移植成 Python 的，源码里已标注出处：

| 文件 | 来源 |
|---|---|
| `rri.py` | `devices/huawei/HuaweiStressParser.parseRri` |
| `sleep.py` | `devices/huawei/HuaweiTruSleepParser`（PPG 解压、ACC/PPG 容器） |
| `analysis.py` 的 GPS 部分 | `devices/huawei/HuaweiGpsParser.parseHuaweiGps` |
| `probe_spec.py` | `devices/huawei/packets/*.java` 整理出的只读命令目录 |
| `pair.py` 里的 `DIGEST_SECRET_V1` | `HuaweiCrypto.DIGEST_SECRET_v1` |
| `probe.py` 的 CRC-16 | `util/CheckSums.getCRC16(..., 0x0000)` |

Gadgetbridge 以 **AGPL-3.0** 发布：<https://codeberg.org/Freeyourgadget/GadgetBridge>

## 3. 结论

只要第 2 组还在，整个项目在 GPL 意义上就是衍生作品，**对外分发时必须整体按
AGPL-3.0 提供**，并保留本说明。自己用不受约束。

想改用别的许可，唯一干净的办法是把第 2 组重写成不参考其实现的独立版本
（协议的字段和命令号是事实，不受版权保护；实现方式受）。

**第 1 组不带来任何第三方许可义务。**

---

# 二、出处说明

## 协议知识是怎么得到的

对 `腕连手表助手.apk` 做了反编译（apktool），目的是搞清楚手表吃什么样的包、
走哪些命令、怎么加密。从中提取的是**行为事实**：

- 服务号 / 命令号（`0x28` 上传、`0x2A` 应用、`0x0A` 与 `0x2C` 下载……）
- TLV 字段布局与取值
- FileInfo 用 `<bundleName>_INSTALL` 命名这个约定
- 从 HAP 里取内层 `.bin` 的搜索顺序

这些事实用 Python 重新实现，与原始实现没有代码层面的关系。

## 反编译分析这件事本身

反编译商业软件做互操作性研究，在不同地区规则不同：自己研究风险较低，
**公开分发反编译产物风险明显更高**。请自行判断用途与所在地区的规定。

反编译的工作目录 `../watchassist-work/` 属于原开发者的作品，
**不随本项目分发，也不要上传到任何仓库**。

## 不随项目分发的东西

```
watchassist-work/      第三方 APK 的反编译产物
*.apk                  APK 本体
*.hap                  别人的应用包（即使是自己签的名，包内容仍属原作者）
sdk7real/ etc.         华为 SDK，受其自身许可约束
sign-keys/*.p12        私钥
watch-key.txt          本设备的长期配对密钥
logs/ downloads/       运行时产生的数据
```

---

# 三、商标

HUAWEI、HONOR、HarmonyOS、DevEco 是华为技术有限公司的商标；
Gadgetbridge 是 Freeyourgadget 项目的名称。

本项目与上述任何一方**没有隶属或背书关系**，是独立的第三方实现。

## 引用时建议这样写

> watch-bridge：一个独立的 Windows 工具，通过 BLE 直接连接华为轻智能手表
> （Lite Wearable），实现 HAP 安装与健康数据导出。协议由逆向分析得到，
> 解析部分与 Gadgetbridge（AGPL-3.0）交叉验证。
