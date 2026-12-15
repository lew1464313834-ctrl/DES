# DES 图生成

在本机 DES 目录运行以下 PowerShell 命令。首次在其他环境使用时，需要 Python 3.10 或更高版本、可在 PATH 找到的 Graphviz dot，以及 requirements.txt 中的依赖。本次验算使用 Python 3.14、Graphviz 14.1.1、graphviz 0.21 和 networkx 3.7。

```powershell
.\.venv\Scripts\python.exe -B main.py
.\.venv\Scripts\python.exe -B -m unittest discover -s tests -v
```

默认写入 resources/cso-attacker-revised。可用 `--output <目录>` 另选位置。程序覆盖同名生成文件，保留目录中的其他内容。旧图保存在 resources/cso-attacker。

## 输出与读图

- ACAG 和 AO-ACAG 为完整可达图。simplified 开头的图对应论文图 3、图 4 的局部展示。省略号标记没有展开的分支，保留的攻击节点展示全部决策。
- pruned-AO-ACAG 给出剪枝结果，marked-SCC-pruned-AO-ACAG 另标出分量类型、入口双框和覆盖值。矩形内的 V 属于环境节点，实线上的 V 属于其指向的攻击节点。实线为真实事件，虚线为报告，ε 表示擦除。绿色填充表示已推知秘密，红色表示暴露。两者同时出现时优先标红。
- graph-index.json 用 (来源, 事件, 目标) 三元组保存每条边，empty 对应 ε。Ye 显示实际状态和估计，Qe 和 Qa 给出对应的 ACAG 成员。SVG 的节点标识与索引共用同一编号。修正后的编号可能与旧图不同。
- 核对算例时，初始连续两次 o3/ε 后到达 ye12，再经过 o3/o2 到达 ye23。新估计为 A4 = {4,6}。旧图中这个目标四元组对应 ye24。

## 实现约定

输入在 src/generate_cso_attacker/system_assumption.py。只需要计算转移时调用 generate_CSO_attacker_entry.build_graphs()。AO 结构的 environment 与 attack 分别保存两类邻接表，exposed 保留不同暴露集合。原先按来源展开的决策字典仍可传给剪枝入口。绘图统一在 paper_graph.py 中完成。

定义 6 的 z_det 是终止标记。代码按无后续使能事件处理，因此进入该状态时攻击者闭包只保留物理后继集合，表中 A8 = {1} 仅用于这种终止情况。正常状态的闭包使用报告后的监督器状态。监督器估计以 (z,x) 对存储，图中按论文表 I 投影到 x。

覆盖值按论文式 (1) 在 SCC 缩点图上逆拓扑求解。非平凡分量用有理数策略迭代求最小非负解，固定策略下不能到达正值边界的节点取零。该实现不依赖线性规划库。算例的初态覆盖值为 1/11，两个成功终点为 qe19、qe23。
