# DECISIONS — grill 裁决记录

## D1 「gadget 线已死(白名单)」→ 撤销 [AUTO_SELECTED]
- 挑战: 24 gadget 全 500 能证明类白名单吗?
- 证据: exec 失败(容器无 wget)与 ClassNotFoundException 在状态码、响应体、信标上**完全同构**;官方 hints 点名 ysoserial 为预期工具(说明 sink 未硬化);2021/2025 两份攻略实证 CC5/CC6 可用。
- 反证试验: 自定义 translet 纯 JDK 信标(不依赖任何外部二进制)——命中即证 CC 在 classpath 且 gadget 执行。
- 弃选: 维持"白名单终局"结论(与官方预期矛盾)。

## D2 最高信息量一击 = 自定义 translet + 纯 JDK 信标 [AUTO_SELECTED]
- 挑战: 为什么不先重测 wget/curl 矩阵?
- 理由: wget 已测全 500 零信标;curl 只是换二进制赌注。translet 一次同时裁决「CC 在不在」「wget 在不在」两个未知,且直接完成文件读+外传(纯 JDK,无外部依赖)。build 成本约 150 行 Java(javassist 在 jar 内,无需 javac)。
- 弃选: 纯命令矩阵(信息量低、仍是赌二进制)。

## D3 载具选择 = CC6 为主、CC5/Jdk7u21/CBU1 备 [AUTO_SELECTED]
- 证据: r00tpgp 作者 CC6 生效;CC5 评论区有人失败。CC 家族(CC1/5/6/7=CC 3.x)按攻略实证优先;Jdk7u21 是唯一纯 JDK 载具(目标 Java 8 才有效)。
- 顺序: CC6 → CC5 → Jdk7u21 → CBU1。

## D4 必须先本地 E2E 验证再烧窗口 [AUTO_SELECTED]
- 挑战: 窗口 2h,直接打靶迭代不更快?
- 理由: javassist 生成/反射组装/CC6 封包任何一环出错都表现为靶上 500,迭代一次 30s+ 排队;本地有完整 fat jar(CC 类在内),python http.server 当信标靶,可把全部管线错误在窗口外修完。
- 弃选: 直接上靶(浪费窗口时间)。

## D5 复用已验证管线细节 [AUTO_SELECTED]
- gzip→base64→全 URL 编码(quote safe="")与合法 cookie 形态一致(ps_gadget_v2.py 实测 200);
- 触发点 GET /admin + session + admin-prefs(已验证走反序列化);
- 信标先发 alive 再读文件(文件读取异常不至于吞掉执行证据)。

## D6 回退顺序 [AUTO_SELECTED]
R1 旧版 ysoserial 重打包 → R2 编码变体 → R3 AdminPrefs 字段 sink/posts 补倾 → R4 延迟侧信道。
