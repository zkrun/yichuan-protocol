## 任务卡
docs/tasks/<ID>.md

## 实现者模型
<真实模型名 + 平台，例如 deepseek-v4.1-flash via OpenChamber>

## 做了什么
- 

## 变绿的测试
- 

## 改动的文件（应当都在任务卡的“可改”范围内）
- 

## Linux 上的完整 `./check`
<写“见 CI”。集成者合并时看同一头提交的 `<!-- ych-check -->` 评论；PR 改了 `.github/workflows/**`、`.github/scripts/**` 或 `check` 时看 Actions API 的结论（docs/tasks/README.md “半自动流程”）。Windows 上跑不了的部分如实写明>

## 真机验收步骤（卡上有“真机验收”时填，并打 `needs-hark` 标签）
<主机（oci / mini / win）、前置条件、逐条命令、预期结果、怎样恢复改动过的配置；没有就写“无”>

## Windows 验证（W 线卡填；其他卡写“无”）
<卡上写的验证方式：Actions → 本 PR 那次 check.yml 运行的 `windows` job，诊断见 `<!-- ych-check-windows -->` 评论；笔记本真机 → 步骤写在上一节。笔记本上本地跑过哪些命令、结果如何；没跑的写明>

## 偏离任务卡 / 需要集成者决定的事
- 无

## 自检
- [ ] `./check` 通过（Linux 上；见上）
- [ ] 没有改 ych-proto、spec、ADR（或已在上面说明并请集成者处理）
- [ ] 没有新增依赖
- [ ] STATUS.md 已更新（“实现者”列填了模型 ID）
- [ ] 每个提交信息末尾都有 `Model: <真实模型名>`（例如 `Model: deepseek-v4.1-flash`）

## 审查记录（审查者填写）
- 审查者模型：<真实模型名 + 平台，例如 gpt-6.2-sol via OpenChamber；必须与实现者不同>
- 结论：通过 / 有条件通过 / 需修改；记录最后一行写 `VERDICT: APPROVE` / `VERDICT: CONDITIONAL` / `VERDICT: CHANGES`
- 问题列表：
