# AES-GCM 语料的证据边界：认证结论、Nonce 责任与扩展方案

本报告基于当前仓库（分支 `task/517`）中的以下材料分析：

- 语料：`testvectors_v1/aes_gcm_test.json`（316 条，schema `aead_test_schema_v1.json`）；同族的 `aria_gcm_test.json`、`seed_gcm_test.json`、`sm4_gcm_test.json` 共用同一 schema 与同一组 flag 语义。
- 格式说明：`doc/formats.md`、`doc/files.md`、`doc/types.md`、`schemas/aead_test_schema_v1.json`、`schemas/common.json`。
- 算法背景文档：`doc/aesgcm.md`、`doc/bugs.md`、`doc/spongycastle.md`。
- 维护代码：`vectorgen/`（`add.go`、`update.go`、`replace.go`、`lint.go` 等）、`tools/vectorgen`、`testvectors.go`、`doc/vectorgen.md`。
- 仓库内已有的"有状态/多操作"先例：`schemas/hpke_sequence_test_schema.json` 与 `testvectors_v1/hpke_*_sequence_test.json`、`schemas/secretstream_test_schema.json`、`schemas/c2sp_chunked_encryption_schema.json`。

核心结论先行：**现有 AES-GCM 语料能够支持的结论只有"单条消息层面的加解密正确性与标签校验行为"；它不包含任何跨消息状态，因此不能证实实现具备 nonce 滥用防护。** nonce 使用责任的依据目前只存在于文档叙述与历史测试名单中，而非向量数据本身。

---

## 1. 语料与格式实际表达了什么

### 1.1 数据模型是"无状态的单消息三元组"

`aead_test_schema_v1.json` 中 `AeadTestVector` 的字段固定为：

```
tcId, comment, key, iv, aad, msg, ct, tag, result, flags
```

并带有 `"additionalProperties": false`。每个 test group（`AeadTestGroup`）仅以 `keySize / ivSize / tagSize / source` 分组，组内是一组**互相独立、平铺**的向量。schema 中没有任何字段可以表达：

- 两条向量之间的先后顺序或同一密钥上下文；
- "同一 cipher/key 实例上的第二次调用"；
- 期望实现抛异常、拒绝初始化等 API 级行为；
- 调用历史、状态机或计数器。

`result` 的取值由 `common.json#/definitions/Result` 限定为 `valid | invalid | acceptable`，描述的是**这一条向量自身的输入输出是否成立**，而不是一个操作序列的行为。AES-GCM 语料实际只用到 `valid`（229 条）与 `invalid`（87 条），没有 `acceptable`。

### 1.2 316 条向量的构成（实测统计）

| flag | 条数 | result | bugType（见 `notes`） | 语料中的攻击含义 |
|---|---|---|---|---|
| `ModifiedTag` | 81 | 全部 invalid | AUTH_BYPASS | 对同一组合法密文篡改 tag（逐位翻转、全 0、全 1、msb/lsb 等），检验标签是否被完整校验 |
| `ZeroLengthIv` | 6 | 全部 invalid | AUTH_BYPASS（note 关联 CVE-2017-7822） | 空 IV 必须被拒绝；空 IV 会泄露 hash subkey |
| `CounterWrap` | 36 | 全部 valid | AUTH_BYPASS | 构造使 GCM 32 位计数器回绕的 J0，检验 CTR 回绕处理正确性（对应 CVE-2018-2972 类缺陷） |
| `SmallIv` | 36 | 全部 valid | WEAK_PARAMS | 8/16/32/48/64/80 位短 IV；规范允许但不鼓励，库可以拒绝，也可以正确实现 |
| `LongIv` | 18 | 全部 valid | FUNCTIONALITY | 非 12 字节 IV（经 GHASH 压缩），检验参数尺寸支持面 |
| `SpecialCase` | 12 | 全部 valid | EDGE_CASE | 全 0 IV、全 0/全 f tag 等边界值 |
| `Pseudorandom` | 120 | 全部 valid | FUNCTIONALITY | 各种输入尺寸下的正确性 |
| `Ktv` | 7 | 全部 valid | BASIC | 公开已知答案向量，用于自检测试装置 |

注意三个容易被误读的事实：

1. **负面样本只有两类**：87 条 invalid 向量 = 81 条 `ModifiedTag` + 6 条 `ZeroLengthIv`。没有篡改密文 `ct`、篡改 `aad`、截断 tag 长度的向量（全语料 tag 实际长度均为 128 位，与 group 的 `tagSize` 一致）。
2. **`CounterWrap`、`SmallIv` 都是 valid**。`CounterWrap` 的 `bugType` 虽标为 AUTH_BYPASS，但其证据形式是"给定经过构造的输入，正确实现必须算出给定的 ct/tag"——它检验的是计算正确性，预期结果不是拒绝。`SmallIv` 标为 WEAK_PARAMS 且 result=valid，意味着"正确处理短 IV"与"拒绝短 IV"都不算失败。
3. **语料内部确实存在重复的 (key, iv) 对**：81 条 `ModifiedTag` 分别派生自 3 个密钥组的同一基础向量（例如 tcId 41–67 共用 `key=0001…0f, iv=5051…5b`）。这种重复是"同一密文的多个 tag 篡改变体"，恰好说明 schema 把每条向量当作独立运算——**语料并不把"同 key 同 IV 出现两次"本身当作一个可判定的事件**，因为它没有跨向量的关联语义。

### 1.3 flag/notes 是"假设性危害说明"，不是可执行断言

`doc/formats.md` 明确写道：flag 给出的是测试目标（bugType），但"failing the test does not necessarily determine the cause and effect of a potential bug"。`notes` 中的 `effect` 字段（如 `CounterWrap` 描述的"多次错误加密可恢复认证密钥"、`ZeroLengthIv` 描述的"泄露认证密钥"）是**文献层面的攻击后果叙述**，向量本身只提供一次运算的输入和预期输出，并不提供恢复 H（hash subkey）所需的多消息方程系统。

---

## 2. "认证结论"由什么证据支持

这里把"认证结论"严格限定为：实现是否对单条消息完整执行了 GCM 的认证校验，并在标签不成立时拒绝交付明文。

### 2.1 已有证据（语料直接支持）

1. **标签完整性校验的正向证据**：81 条 `ModifiedTag` 覆盖 128 位 tag 的单比特翻转（含每个字节边界位 0/7/31/32/63/64/127 等）、双比特翻转、全 0、全 1、整体取反、msb/lsb 组合，且在 128/192/256 三个密钥长度、96 位 IV 下各重复一套。接入方若对全部 81 条返回解密失败，可证明其 tag 比较路径不会因特定位模式被绕过（例如只比较部分字节、截断比较、`if (tag&mask)==0` 类缺陷）。
2. **非法参数拒绝的证据**：6 条 `ZeroLengthIv`（三个密钥长度各 2 条，含空明文场景）要求实现拒绝 0 长度 IV。这是语料中唯一以 result=invalid 表达的"参数合法性"断言，其安全理由（空 IV 下 tag 直接暴露 H）记录在 `doc/aesgcm.md` 第 140–151 行与 note 文案中。
3. **认证与加密计算一致性的间接证据**：229 条 valid 向量（含 `CounterWrap` 的回绕构造、`SpecialCase` 的全零/全 f 边界、`Ktv` 第三方已知答案）要求加密方向逐字节复现 `ct || tag`、解密方向逐字节复现 `msg`。这能发现 CTR 回绕处理错误（JDK9 CVE-2018-2972 类）、GHASH 实现错误、长 IV 的 J0 派生错误。`doc/aesgcm.md` 特别指出回绕缺陷的隐蔽性：**认证 tag 可能仍然通过，但明文错误**——因此 valid 向量对 `msg` 的逐字节比对是该类缺陷唯一的观测点。
4. **格式与计数可信度的工程证据**：`vectorgen lint`（`vectorgen/lint.go`）在 schema 校验之外强制：单文件只有一种 test group 类型、tcId 全库唯一、`numberOfTests` 与实际条数一致、HexBytes 小写且可解码。CI 对每个 PR 跑 `fmt --check` 与 `lint`（见 `doc/vectorgen.md`）。这保证"通过/失败"的统计不会被格式错误污染。

### 2.2 证据的强度边界

- 81 条负面样本**只动 tag，不动 ct/aad**。GHASH 覆盖 `aad || ct || lengths` 的性质意味着改 tag 与改 ct 在数学上都会导致校验失败，但语料没有提供后两者的实测样本，无法区分"只比 tag"与"完整 GHASH"两种实现在篡改 ct 时的差异。
- 全部 tag 为 128 位。`doc/types.md` 说明 group 的 `tagSize` 是初始化尺寸、实际 tag 长度不符的向量"总是 invalid"，但当前语料不含截断 tag 向量，短标签（如 64/96 位）接受策略没有被检验。
- 没有时序侧信道证据。`doc/bugs.md` 记录的 CVE-2016-3426（GCM timing attack 泄露认证密钥）在 Tests 列标注 N/A——静态向量原则上无法观测比较耗时。
- 单条向量通过只证明"这一次运算"。一个在第二次调用时复用 IV、或在 tag 失败后仍吐出明文的实现，仍可能通过全部 316 条向量，只要接入方测试装置对每条向量独立初始化。

---

## 3. "Nonce 使用责任"由什么证据支持

### 3.1 文档证据：责任归属写得很清楚，但不在向量里

`doc/aesgcm.md` 第 5–22 行给出了完整的责任划分：

- GCM 复用同 key 下的 IV 会泄露认证密钥（Joux-Gcm）；
- "implementations can't enforce that users don't repeat IVs unless they use restricted interfaces"——即**通用接口无法强制调用方不重复 IV**；
- 但实现至少应避免增加误用概率的特性，明确点名 JCA `Cipher.doFinal` 默认复用上次参数的行为，要求"合理的实现不应允许未经显式 IV 初始化的第二次加密"，并以 OpenJDK 的 `TestGCMKeyAndIvCheck` 行为作为预期参照。

`doc/spongycastle.md` 第 35–42 行与 `doc/bugs.md` 第 24、37 行记录了历史实证：Conscrypt 的 "GCM IV reuse" 与 BouncyCastle/SpongyCastle 的 "GCM reuses IV after doFinal()"，对应旧 Java 测试装置中的 `AesGcmTest: testIvReuse`。

**关键事实：`testIvReuse` 属于已被移除的 Java/JavaScript 测试装置（harness）。** `README.md` 第 166–191 行说明 harness 已删除，现仓库聚焦"实现无关的测试向量"；当前 `testvectors_v1/aes_gcm_test.json` 中没有任何向量表达"连续两次加密"这一操作序列。因此 nonce 责任目前的证据链是：**文档叙述 + git 历史中的 harness 测试名单**，而不是现行 schema 下的数据。

### 3.2 语料为什么无法表达跨消息约束

1. **schema 层面无状态**：`AeadTestVector` 是一次性输入输出（1.1 节），`additionalProperties: false` 封死了就地增加序列字段的可能；`lint.go` 的结构校验还要求文件内 group 类型唯一。
2. **result 枚举无法表达 API 行为**：期望"第二次 init/加密抛出异常"属于接口行为，`valid/invalid/acceptable` 只能描述密码学运算结果，无法编码"拒绝调用"这一动作。
3. **重复 (key,iv) 不被判定**：1.2 节实测到语料内已有同 key 同 IV 的向量共存，证明数据模型不把 IV 重复视为违规事件——每条向量独立成案。
4. **flag 语义是单消息的**：`SmallIv`（WEAK_PARAMS）只说明短 IV 增加碰撞概率、库可拒绝可接受；没有任何 flag 表示"该 IV 已在同一 key 上使用过"。
5. **接入装置天然无记忆**：`README.md` 描述的接入方式是逐条迭代向量、比对结果，标准用法下每条向量独立初始化被测对象，语料没有给装置提供"保持实例、再次调用"的指令。

### 3.3 因此不能从语料推出的防护（未被证实的部分）

以下性质即使实现通过全部 316 条向量也**没有任何证据**支持或反对：

- 同一 key 下第二次以相同 IV 加密时是否拒绝（JCA 式 re-init 防护，`testIvReuse` 的历史目标）；
- 随机 IV 生成器是否保证唯一性、计数器 IV 是否单调不回绕；
- 跨进程/跨重启的 IV 状态保持（例如持久化计数器）；
- 单 key 加密总量是否限制在 2³²−2 块以内（`doc/aesgcm.md` 第 24–30 行的长度上限，语料中最长消息仅数十字节，无超长向量）；
- 解密失败后是否做到"先验证后交付"、是否缓存/泄出部分明文（见第 4 节）；
- 标签比较是否常数时间（侧信道，向量不可观测）。

---

## 4. 接入方仍需自行承担的明文交付责任

语料能判定的是"密码学结果对不对"，下列责任按 schema 设计就落在接入方（库实现与协议封装者）身上，向量无法替代：

1. **验证先于交付（atomicity of decrypt）**：GCM 解密在 GHASH 校验完成前就会产生 CTR 流异或出的"明文"。接入方必须保证 tag 失败时不输出、不缓存、不通过异常消息/日志/回调泄露任何明文字节。语料的 invalid 向量只比对"成功或失败"这一最终结果，观测不到失败路径上的部分明文交付。仓库内 `c2sp_chunked_encryption_schema.json` 的 `PartialPlaintext` flag 是针对流式构造专门设计的反例（"流式实现可能在失败前产出合法前缀"），反衬出 AEAD 单次向量模型不覆盖此问题。
2. **失败语义的统一**：tag 错误、IV 长度非法、消息超长等失败应返回不可区分的错误类型，避免成为区分来源的预言机（`doc/aesgcm.md` 描述的回绕攻击正依赖攻击者获知"该密文被拒"这一 1 bit 反馈及多消息积累）。
3. **IV 供给策略**：使用 96 位 IV 时保证同 key 下不重复（随机 96 位需遵守生日边界、计数器需持久化与单调）；非 96 位 IV 的生成同样需唯一性保证。语料的 `SmallIv`/`LongIv` 只验证"给了 IV 之后算得对不对"，不验证"IV 从哪里来"。
4. **密钥轮换与数据量上限**：同 key 消息数/总字节数的预算管理（SP 800-38D 的 2³²−2 块上限及认证失效边界）是协议层职责。
5. **tag 长度策略**：选择并强制足够的 tag 长度，不接受对端降级（历史上 SpongyCastle 默认 64 位 tag，见 `doc/spongycastle.md`）；当前语料没有短 tag 样本，策略正确性无法由语料证明。
6. **AAD 绑定与上下文完整性**：接入方需自行把协议元数据（版本、序号、上下文）放入 AAD；语料只证明给定 AAD 参与了 GHASH，不证明协议用对了 AAD。
7. **装置自身的正确性**：`Ktv` 类已知答案向量可帮助接入方自检装置，但"每条向量独立初始化"这一常见装置写法本身就抹除了任何跨消息缺陷的可见性——接入方若想覆盖 nonce 责任，必须另行编写有状态测试（见第 5 节方案）。

---

## 5. 保留既有负面样本语义的扩展方案

目标：**不修改、不重新解释现有 316 条向量的任何 result/flag 语义**（81 条 `ModifiedTag` 与 6 条 `ZeroLengthIv` 继续作为单消息 invalid 样本），以"新增 schema + 新增向量文件 + 新增 source 组"的方式承载跨消息约束。仓库已有 HPKE sequence 这一成熟先例可直接借用其设计语言。

### 5.1 设计原则

1. **新文件承载新模型，不动旧文件**：`aes_gcm_test.json` 保持 `aead_test_schema_v1.json` 与现有 tcId、flag、result 不变。新增独立文件（建议名 `aes_gcm_sequence_test.json`）与独立 schema（建议名 `aead_gcm_sequence_test_schema.json`），符合 `doc/vectorgen.md`"一个文件一种 test group 类型"的现行偏好，也满足 `lint.go` 的单类型约束。
2. **复用 HPKE sequence 的结构惯例**：`hpke_sequence_test_schema.json` 已证明"一个 test case = 一个固定 key 上下文 + 一个有序操作数组 + 每操作各自 result，case 级 result 恒为 valid（行为必须与列举完全一致）"这一模式可被 schema、lint 与下游接受。其 `decryptions[].sequenceNumber`、"失败不推进状态"的显式编码、`ReplayedCiphertext`/`OutOfOrderCiphertext` 等 flag 可直接类比。
3. **区分两类断言，避免把策略选择写成强制失败**：沿用 `common.json` 的三态 result 与现有 bugType 词表。密码学上必然成立的预期用 `invalid`（如复用 IV 后标签必然失效的篡改检测）；依赖接口策略的预期（"库是否主动拒绝二次同 IV 加密"）用 case 级 `acceptable` 或显式的 `expectRejection` 布尔字段表达，不重蹈把 WEAK_PARAMS 写成硬失败的覆辙（参照 `SmallIv` 的处理）。
4. **经 `vectorgen` 落地，不手改 JSON**：新文件用 `vectorgen add --create`，新组用带 `source`（建议如 `github/c2sp/gcm-nonce-sequence`，命名规则见 `doc/vectorgen.md` 第 254–268 行）的 envelope 提交，tcId 与 `numberOfTests` 由工具分配，合并前自动过 schema 校验与 `.rej` 安全网。

### 5.2 建议的 schema 形状（草案）

顶层与现有文件一致（`algorithm / header / notes / numberOfTests / schema / testGroups`）。新增 group 固定一个 key 与 IV 尺寸；test case 内是有序操作序列：

```json
{
  "tcId": 1,
  "comment": "same key+IV, two Seal calls: JCA-style restricted interface must reject the second",
  "key": "...",
  "ivSize": 96,
  "operations": [
    {
      "op": "seal",
      "iv": "505152535455565758595a5b",
      "aad": "",
      "msg": "...",
      "ct": "...",
      "tag": "...",
      "result": "valid"
    },
    {
      "op": "seal",
      "iv": "505152535455565758595a5b",
      "aad": "",
      "msg": "...",
      "result": "acceptable",
      "expectRejection": true,
      "rejectionReason": "DuplicateIv"
    }
  ],
  "result": "valid",
  "flags": ["NonceReuse"]
}
```

要点：

- `operations[]` 是有序数组，每个元素自带 `result`，与 HPKE 的 `decryptions[]` 同构；case 级 `result` 恒为 `valid`，表示"实现行为必须与序列中逐操作的标注完全一致"。
- `op` 建议枚举 `seal | open | init`，`init` 用于表达 JCA 式"未重新 init 即 doFinal"的历史场景（`doc/aesgcm.md` 第 13–22 行、`testIvReuse`）。
- `expectRejection` 为可选显式断言；不支持受限接口的库（如一次性函数式 API `Seal(key,iv,…)`）可以跳过含该字段的 case，而不是被记为失败——保持与 `SmallIv` 相同的"可拒绝可接受"弹性。
- 解密侧序列可编码"先投递一条被篡改消息、再用同上下文打开合法消息"，检验失败后状态/明文不被污染（对应 HPKE 的 `RetryAfterFailedOpen`）。
- 对确定性可计算的后果（见 5.3）仍用具体 `ct/tag/msg` 十六进制值，保持 Wycheproof"给定固定答案"的传统，而不是只给行为约束。

### 5.3 建议的首批向量与 flag（按可证据强度排序）

| 新 flag（建议 bugType） | 序列构造 | 预期断言 | 能证实的防护 |
|---|---|---|---|
| `NonceReuse`（AUTH_BYPASS） | 同 key+IV 密封两条不同 msg；再对第二条密文翻转 tag 位后 open | 两次 seal 的密文流异或等于明文流异或（确定性，可给固定值）；篡改后的 open 必须失败 | GCM 在 nonce 复用时认证仍然只对单消息生效；演示"复用不报错 ≠ 安全"，并把 Joux 类后果固定为可复核数据 |
| `DuplicateIvRejection`（FUNCTIONALITY，acceptable） | 受限接口上连续两次同 IV seal（含 doFinal 后不 re-init 变体） | 第二次调用被拒绝（`expectRejection: true`）；不支持该接口形态的消费者可跳过 | 历史 `testIvReuse` 针对的 JCA/BouncyCastle 类防护，首次以向量数据形式回归 |
| `CounterIvMonotonic`（EDGE_CASE） | 由库外部模拟计数器 IV 的递增序列（0,1,2,…,255,256），逐次 seal | 每条密文不同且全部可 open；标注 256 处的 nonce 字节变化 | 计数器宽度/序列化错误（类比 HPKE `LongSequence`：8 位计数器在 256 回绕导致 nonce 复用） |
| `RetryAfterFailedOpen`（KNOWN_BUG） | open 篡改 tag 的消息失败后，同上下文 open 合法消息 | 第二次 open 成功且明文逐字节正确，无残留状态 | 失败路径不推进/不污染解密状态 |
| `PlaintextNotReleasedOnFailure`（AUTH_BYPASS） | 同 case 内先附 `msg` 期望值，再以坏 tag open | 结果为 invalid；schema 描述中明确"不得输出任何明文字节"（行为断言，固定值仅给合法对照） | 把第 4.1 节的接入责任转为可审计检查项；与 Cobblestone 的 `PartialPlaintext` 呼应 |
| `MaxMessageLength`（FUNCTIONALITY） | 构造接近/超过 2³²−2 块边界的尺寸标注（可用压缩编码或长度声明而非全量密文，参照 `CompressedHexBytes` 与 `msgLength` 惯例） | 超限拒绝、边界值可正确处理 | `doc/aesgcm.md` 的 CTR 上限目前完全无向量覆盖 |

### 5.4 与现有语义的兼容性核对

- 旧文件零改动：81 条 `ModifiedTag`、6 条 `ZeroLengthIv` 的 tcId/result/flag 与 `notes` 全部保留，现有消费者的解析与判定逻辑不受影响。
- 新 schema 独立文件、独立 `schema` 枚举值，天然满足 `additionalProperties: false` 与 lint 的单 group 类型规则；不识别新文件的旧消费者按 README 的方式跳过即可。
- 新 flag 只进新文件的 `notes`，不与旧 flag 同名复用，避免改变旧 note 的 `effect` 解释。
- 维护路径完全复用现有工具链：`vectorgen scaffold add --schema aes_gcm_sequence_test_schema.json` 生成 envelope → 填充 → `add --create` → `fmt --check` + `lint`，并在 `doc/files.md`、`doc/types.md` 增补条目（当前文档已自述部分内容滞后，README 建议以 schema 为准）。
- 安全披露流程遵循 `CONTRIBUTING.md`：若新向量在主流库中发现真实缺陷，先向库维护者披露、修复后再提交。

---

## 6. 已有证据 vs. 未被证实的防护：对照表

| 命题 | 现状 | 证据出处 |
|---|---|---|
| 实现完整比较 128 位 tag，常见位翻转/全 0/全 1 篡改均被拒 | **已有证据**（81 条 invalid，单消息） | `aes_gcm_test.json`，flag `ModifiedTag` |
| 实现拒绝 0 长度 IV | **已有证据**（6 条 invalid） | flag `ZeroLengthIv`；`doc/aesgcm.md` §0 size IV |
| CTR 32 位回绕、非 12 字节 IV 的 J0 派生、GHASH 计算正确 | **已有证据**（valid 向量的逐字节答案，含 36 条回绕构造） | flag `CounterWrap/LongIv/SpecialCase/Ktv`；CVE-2018-2972 背景 |
| 短 IV（8–80 位）被"正确处理" | **条件性证据**：result=valid，拒绝亦不算错 | flag `SmallIv`（WEAK_PARAMS） |
| 同 key 下重复 IV 的加密会被接口拒绝 | **未被证实**：仅文档与历史 harness 名单，现行向量无状态 | `doc/aesgcm.md` §Nonce reuse；`doc/bugs.md`/`spongycastle.md` 的 `testIvReuse`（harness 已移除） |
| IV 生成的唯一性/单调性、持久化计数器正确 | **未被证实** | 无对应 schema 字段或向量 |
| 同 key 消息总量遵守 2³²−2 块上限 | **未被证实** | 仅 `doc/aesgcm.md` 文字要求，无超长向量 |
| 解密失败不交付/不泄露部分明文，失败后状态可恢复 | **未被证实**（AEAD 单消息模型不可观测；仅流式 schema 有 `PartialPlaintext` 先例） | `c2sp_chunked_encryption_schema.json` 侧证 |
| tag 比较常数时间、无时序泄露 | **不可由向量证实** | CVE-2016-3426 在 `doc/bugs.md` 标注 Tests=N/A |
| 短 tag/截断 tag 的接受策略 | **未被证实** | 语料 tag 长度全部为 128 位 |
| 篡改 ct 或 aad（而非 tag）被拒 | **未被直接测试**（数学上等价但无样本） | 87 条 invalid 全部只改 tag 或为零 IV |

---

## 7. 结论

1. 现行 AES-GCM 语料的认证结论建立在**单消息、无状态**证据上：81 条 tag 篡改 + 6 条零 IV 负面样本支撑"标签校验与参数拒绝"，229 条带固定答案的正面样本（含计数器回绕构造）支撑"计算正确性"。这些证据可以信任，但严格限定在单次运算。
2. nonce 使用责任的划分在文档中是明确的（调用方保证唯一性；受限接口应阻止无 re-init 的二次加密），但支撑它的 `testIvReuse` 属于已删除的 harness，**现行向量数据不包含、也无法包含跨消息约束**——schema 无状态字段、result 枚举无法表达拒绝调用、语料内甚至允许同 key 同 IV 的向量共存。
3. 明文交付的原子性、失败语义统一、IV 供给与轮换策略、tag 长度策略、AAD 绑定等仍由接入方承担，静态向量在原理上无法观测其中的侧信道与失败路径泄露。
4. 扩展应以**新 schema + 新 sequence 向量文件**进行，原样保留全部既有负面样本的 result/flag 语义，直接复用仓库内 HPKE sequence 已验证的"有序操作数组 + 每操作 result + 显式拒绝断言 + acceptable 弹性"模式，并通过 `vectorgen` 与 lint 工具链接管，确保新增的是可复核的数据证据，而不是把文档承诺误标为已验证能力。
