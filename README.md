# ZTEPlus 全屋抓包分析（`net-capture`）

> 本仓库为 [ZTEPlus v2.0](https://github.com/MiohalationM/zteplus) 官方独立插件仓库（已标记 `zteplus-plugin` Topic，支持在 ZTEPlus 面板「插件中心 → 探索市场」直接搜索、验签与一键安装更新）。

- **一键安装**：打开 ZTEPlus Web 控制台 → **插件 → 探索市场** → 搜索 `net-capture` → 下载并安装
- **手动安装**：前往本仓库 [GitHub Releases](https://github.com/MiohalationM/zteplus-plugin-net-capture/releases/latest) 下载 `net-capture-arm64.rpkg`（附带官方 Ed25519 公钥 `zteplus-official-plugins.pub`）
- **官方发布者公钥**：`rpkg-v1-public 1347a70547897558af0068c33de919750521cd34cce23a25b635b5e8a6d3a925`

---

ZTEPlus ARM64 独立服务插件，MIT 许可。使用纯 Go 标准库、Linux AF_PACKET 和经典 BPF。需要原始套接字权限，仅供管理员诊断自有且已获授权的网络。无需 libpcap、tcpdump、额外转发规则或加速设置变更。

## 使用

从宿主导入 `net-capture-arm64.rpkg`（或配合 `zteplus-box` 使用精简壳版 `net-capture-arm64-shared.rpkg`），启动服务后进入「抓包分析」。后台默认仅绑定 `127.0.0.1:9122`（自动遵循 `RPKG_ADMIN_PORT`），默认局域网桥接接口遵循 `RPKG_LAN_BRIDGE`（未设置时回退 `br0`），界面由宿主通过 `/api/v1/rpkg-ui/net-capture/` 同源反代。服务启动时不会自动抓包；检测到 `RPKG_HOST_API` / `RPKG_HOST_TOKEN` 时自动非阻塞上报摘要（旧版宿主自动跳过）。

1. 选择默认 LAN 桥（读取宿主 `RPKG_LAN_BRIDGE`，缺省 `br0`）、具体网卡或 any，按需选择设备或手填 IP / MAC。下拉列表尝试合并桥接口 ARP、常见 dnsmasq 租约、DHCP 与 mDNS 观察值。设备名可能缺失或由客户端自报，不能作为身份凭证。
2. 开始后，连接透视按推断的设备汇总协议、域名、包数、流量和异常。逐包分析每页展示 100 条，选中一行可查看协议树和完整帧 Hex / ASCII。方向表示网卡收发。上方参数决定保留哪些包，下方筛选只改变显示。
3. 达到时长、包数或原始帧字节上限即停止。默认 60 秒、4000 包、4 MiB，最大 300 秒、8000 包、8 MiB。若最后一帧超出字节预算，环形缓冲淘汰最早的整帧。停止后可导出当前环的标准 Ethernet PCAP 快照；清空、新会话或服务退出会释放旧记录。并发导出仅允许一个。管理界面请求也可能被捕获，建议优先按设备或端口缩小范围。
4. 抓包可能含会话凭据、明文 URI 和设备地址，请妥善保管导出文件，勿公开上传。插件不写持久化数据或偏好，不记录流量日志。只读 MCP 状态摘要含 Top 设备及域名，可在宿主关闭。默认关闭的异常通知在单会话 10 秒内累计 5 次 RST 或 DNS 失败时只发一次，不包含报文内容。通知需要 v2.0.2+ 宿主桥，旧版自动跳过。

## 观察范围

- 仅观察 Linux 在指定接口交付的帧。FFE/NPU 直通、交换芯片转发、无线隔离、负载和丢包都会影响可见性。any 排除回环，跨接口可能重复；PPP / 原始 IP 导出使用零 MAC 合成以太网头。VLAN、IPv6 扩展头与非以太网封装由用户态复核。非首分片、无法识别的链路和无效帧可能跳过。
- 支持 ARP、IPv4/v6、ICMP/v6、TCP、UDP、DNS、mDNS、DHCPv4、SSDP、HTTP/1.x、TLS ClientHello 与 QUIC v1 客户端 Initial。仅按单包解码，不重组分片、TCP 流或跨帧 ClientHello。QUIC 尝试解析起始 CRYPTO 帧，ECH、加密 DNS 和后续加密流量可能隐藏域名。无 HTTPS 中间人解密。JA3 仅用于展示。
- RTT 来自已观察到的 SYN 与 SYN-ACK 或 DNS 查询与响应。相同方向、序号和长度的重复数据段为疑似重传，可能包含镜像重复。跟踪表按容量清理，结果仅作排查线索。内存预算还需考虑摘要、跟踪、导出和运行时，宿主清单限制为 64 MiB。

## 离线构建

准备 ZTEPlus 源码、满足宿主 go.mod 的 Go 工具链、支持 race 的本机 C 编译器、Bash、Node、Python 3.10+、xz、cksum。CI 在准备源码和工具链后执行相同的离线门禁。

```sh
export ZTEPLUS_ROOT=/path/to/zteplus
bash verify.sh
bash pack.sh                  # 独立版（兼容 v2.0.x 与 v2.1+，可选复用 zteplus-box）
bash pack.sh --shared         # 精简壳版（需 v2.1.0+ 与 zteplus-box）
bash pack.sh --all /tmp/out   # 同时打包双变体到指定目录
```

verify.sh 强制禁用签名，执行静态检查、合成报文及本机回环测试、两次打包与逐字节比较。pack.sh 默认输出 dist/net-capture 和 dist/net-capture-arm64.rpkg，若同时提供 RPKG_SIGN_KEY 和 RPKG_PUB_KEY 路径则使用宿主工具签名并交叉验签。发布密钥应置于项目外。路由器启动脚本校验解压后的 cksum，原子替换 tmpfs 中的可执行文件。校验和仅用于缓存和完整性检查，不能替代发行签名。

真机验收建议检查原厂加速与转发配置未变、可用内存、BusyBox 解压、菜单反代、停止与重启、告警去重和 Wireshark 打开导出文件。不要将真实抓包带入测试或仓库。
