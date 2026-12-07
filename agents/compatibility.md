# 跨 agent 兼容说明

本 skill 只依赖三件事：**读文件、写文件、执行 Python**。交互只有一步“类别多选”。

## 能力降级表

| 能力 | 有 | 没有时 |
|---|---|---|
| 文件读写 | 直接读写配置/产物 | 让用户粘贴配置，产物以代码块输出 |
| 执行 shell/Python | 跑 `scripts/abt_translate.py` | 按 `references/vendor-mapping.md` 人工翻译 |
| 多选交互（ask_user_question 等） | 用多选卡片 | 打印编号菜单，等用户回复 `1,2,4` / `全部` |
| 设备网络访问 | 可选下发（`push_abt.py`） | 让用户在本机执行脚本，或手工粘贴；报告写“未实测” |
| 第三方库 | `paramiko`（仅下发用） | 解析/生成/报告全部零依赖 |

## 1. DeepSeek Harness（DSH）

安装：

```powershell
Copy-Item -Recurse skills\abt-config-translator "$env:USERPROFILE\.dsh\skills\abt-config-translator"
```

- 新开一个会话后，skill 会出现在技能目录里（名称 `abt-config-translator`）。
- 交互：`ask_user_question`（`multi_select: true`）展示 1.3.1 菜单。
- 执行：用 `pwsh` 跑 `python <skill_dir>\scripts\abt_translate.py ...`。
- Windows 中文路径：先把输入复制成 ASCII 路径再跑，避免 argv 乱码。

## 2. Claude Code / 兼容 SKILL.md 的 agent

```bash
mkdir -p .claude/skills
cp -r skills/abt-config-translator .claude/skills/
```

SKILL.md 的 YAML frontmatter 只有 `name` 和 `description`，Claude 可直接识别。交互用普通提问即可。

## 3. WorkBuddy / 豆包工作 / 其他 SaaS agent

这类平台通常没有标准 skill 目录，按下面方式接入：

1. 新建“知识/技能”，上传 `SKILL.md`、`references/*.md`、`templates/*.md`。
2. 把 `SKILL.md` 正文粘贴进“自定义指令/系统提示”。
3. 如果平台有代码沙箱：把 `scripts/` 一起上传，按 1.2/1.4 的命令执行。
4. 没有代码沙箱：让 agent 按 `references/vendor-mapping.md` 人工翻译，产物用代码块输出，报告按 `templates/report-template.md` 生成。
5. 菜单用纯文本编号，用户回复序号；平台若支持多选卡片更好。

> 这类平台常见限制是上下文长度：优先上传 `SKILL.md` + `vendor-mapping.md` + `abt-cli.md` 三个文件即可，样例配置不用传。

## 4. 通用 system prompt 方式

把 `SKILL.md` 内容整体放进 system prompt，并说明：

- 输入是防火墙配置文件路径或粘贴文本；
- 先输出菜单并等待选择；
- 选择后用 `references/vendor-mapping.md` 的规则翻译；
- 最后按 `templates/report-template.md` 输出报告。

## 5. 纯人工兜底

没有文件系统、没有代码执行时：

1. 用 `references/vendor-mapping.md` 逐类翻译；
2. 用 `templates/report-template.md` 写报告；
3. 在报告“校验结果”一节明确写“未执行脚本校验，需人工核对引用”。

## 7. 设备实测（有测试设备时）

按 1.3 先问用户：本地有没有可测 ABT、SSH 是否可达。拿到 IP/账号后：

| 环境 | 做法 |
|---|---|
| 有 shell + 网络（DSH、Claude Code、本地 agent） | `probe_abt.py` 抓基线 → `verify_abt.py` 冒烟 → 按类别 `push_abt.py --apply` → `show` 核对 |
| 有网络、没有 shell（SaaS agent 但能调 API） | 让 agent 调等价 HTTP/SSH 工具，或把命令给用户在本机执行 |
| 完全不能连设备 | 跳过实测，报告写“未做设备实测，按通用 ABT 语法生成” |

实测失败时按 SKILL.md 1.8：读设备 `running-config` 学真实语法 → 改 `emit_abt.py` / `abt-cli.md` → 重测；学不到就向用户要该型号命令行手册。

> 安全：只对用户明确的**测试设备**操作；先 `probe_abt.py` 备份基线；冒烟测试用临时对象并自动清理；`save config` 单独确认。

## 8. 统一输出约定

- 编码 UTF-8（无 BOM），换行 `\n`
- 产物目录：`abt-translate-out/`
- 文件名：`01-address-objects.txt`、`02-service-objects.txt`、`03-nat-policies.txt`、`04-control-policies.txt`、`abt-full-config.txt`、`translation-report.md`、`policy-mapping.csv`
- 不把设备密码写进任何产物
