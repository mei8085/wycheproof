# ECDH 无效曲线攻击与 Wycheproof 语料分析

> 分析对象：本仓库（C2SP/wycheproof）中的无效曲线攻击（invalid curve attack）
> 说明文档与 `testvectors_v1/ecdh_*` 语料。
> 结论以可复算的数值给出，复算脚本见附录 A。

## 结论先行

1. **实际攻击点**：短 Weierstrass 曲线 `y² = x³ + ax + b` 的点加/倍点公式**只用到
   `a`，从不出现 `b`**。因此攻击者提交一个满足 `y² = x³ + ax + b′`（同一个 `a`、
   任意 `b′`）的坐标 `Q` 时，库若不做曲线/子群校验，就会把 `Q` 当作曲线
   `E_{a,b′}` 上的点做标量乘，并"正确地"算出一个 `d·Q`。共享秘密因而被限制在
   子群 `⟨Q⟩` 中，`ord(Q) | #E_{a,b′}`，泄漏量恰为 `d mod ord(Q)`。
2. **候选秘密数量上界**（可复算）：若攻击者得到互素的模数 `m₁,…,mₖ`，则剩余
   候选私钥数为 `⌈n / ∏mᵢ⌉`。对 P-256：
   - 只用二次扭曲线平滑子群 `3·5·13·179` → `⌈n/34905⌉ ≈ 2^240.91`；
   - 加上 `b′=0` 超奇异曲线（阶 `p+1`，平滑部分 `2^96·7·274177·67280421310721`）
     → `⌈n/(178 位模)⌉ ≈ 2^78.10`；
   - 若把 `p+1` 全部因子都用上，因 **`p+1 > n > d`**，`d mod (p+1)` 已唯一确定
     `d`，候选数 = **1**（离线代价约 `2^48`，见第 4 节）。
3. **在哪里拒绝才能切断**：必须在**导入/校验阶段**拒绝——(a) 坐标范围
   `0 ≤ x,y < p`；(b) 点在私钥曲线 `E` 上；(c) 非无穷远点；(d) 子群成员（对
   cofactor>1 的曲线需 `n·Q = O`）；(e) 公钥曲线/参数必须与私钥一致（只接受命名
   曲线、拒绝显式参数或被改写的 order/cofactor）。任一环节缺失都会重新打开泄漏。
4. **只检查最终共享值不足以提供同等防护**：仓库文档本身即写明"事后检查只能检测、
   不能阻止"（`doc/ecdh.md:83`）。参见第 6 节：仅检查 x 坐标约 **50%** 概率误通过
   （实测样本 0.477 / 0.508）；把"结果为无穷远点"当错误返回会形成**恒等元预言机**，
   `d·Q = O ⇔ ord(Q) | d`，每查询泄漏一位 `q | d`；对显式参数攻击者曲线做输出
   校验会被"用攻击者自己的曲线验证"绕过；且泄漏发生在秘密相关运算之后，
   定时/异常侧信道仍在。
5. **语料证据的边界**：每条曲线只有 16 条 `InvalidCurveAttack` 向量，全部
   `result: invalid` 且 `shared` 为空——它们只断言"应拒绝"，**不包含**错误实现
   会产生的共享值，也**不给出** `d` 被恢复的过程。**单条拒绝向量不等于完整私钥
   恢复的证明。**

---

## 1. 材料与来源

| 类别 | 位置 | 内容 |
|---|---|---|
| 攻击说明 | `doc/ecdh.md:9-41` | "Invalid key attack"：点不在曲线上、点在扭曲线、公钥曲线被用于 ECDH、公钥参数被用于 ECDH；对应对策 |
| 输出检查 | `doc/ecdh.md:83` | "Checking that points are on the curve after point multiplication. (Detects a potential problem, but does not prevent it.)" |
| 侧信道 | `doc/ecdh.md:43-84` | Goubin/Akishita 零值点、算术错误、计时差异 |
| 旗标语义 | `testvectors_v1/ecdh_secp256r1_test.json` 的 `notes.InvalidCurveAttack` | "Many implementations compute the shared ECDH secret over a curve defined by the point on the public key. This curve can be weak and hence leak information about the private key." |
| 共享值约定 | `doc/types.md:318-321` | 部分无效向量含 `shared`，**按私钥曲线计算**，用于区分"忽略公钥信息"与"用公钥曲线"的实现 |
| 概念叙述 | `doc/json_web_crypto.md:111-140` | `jwe_ec.rejectsInvalidCurvePoint`；"a handful of points"；CRT 恢复私钥（含 179/2447 示例） |
| 分类 | `doc/formats.md:178` | `CONFIDENTIALITY`：ECDH 无效临时公钥可导致无效曲线攻击 |
| 历史案例 | `doc/bugs.md:23,32,48` | Conscrypt、BouncyCastle ECDHC、go-jose（CVE-2016-9121） |
| 同类缺陷 | `doc/spongycastle.md:106-116` | 接受被修改公钥 → 无效曲线攻击；`testWrongOrderEcdhc` 可用二分法确定私钥 |
| 工具 | `tools/twistcheck/twistcheck.go` | 仅校验 X25519/X448 的 `Twist` 旗标（XDH 设计上在扭曲线恒定时安全） |

语料规模（脚本核对）：`ecdh_{secp224r1,secp256r1,secp256k1,secp384r1,secp521r1}` 及
`brainpoolP{224,256,320,384,512}r1` 的 `ecdh_*_test.json`、以及 `_ecpoint/_pem/_webcrypto`
变体，**每个文件恰有 16 条 `InvalidCurveAttack`，全部 `result: invalid`，`shared` 全为空**。

---

## 2. 攻击点：`b` 为什么不进入群运算

仿射坐标下的点运算（短 Weierstrass）：

```
倍点:  λ = (3x₁² + a) / (2y₁)
加点:  λ = (y₂ − y₁) / (x₂ − x₁)
x₃ = λ² − x₁ − x₂
y₃ = λ(x₁ − x₃) − y₁
```

**`b` 只用于"点是否在曲线上"的判决式 `y² = x³ + ax + b`，不参与任何群运算。**
于是：

- 给定 `a` 与任意 `b′`，曲线 `E_{a,b′}: y² = x³ + ax + b′` 使用**同一套**加法公式；
- 攻击者提交任意坐标 `Q=(x,y)` 并把它"解释"成 `b′ = y² − x³ − ax` 所定义的曲线
  上的点（只要 `b′` 取该值，`Q` 就真在这条曲线上）；
- 库若跳过曲线校验，标量乘 `d·Q` 会在 `E_{a,b′}` 中被**正确**计算。

这正是攻击者可以"挑选一条弱曲线"的原因：`a` 固定（P-256 为 `a = p−3`），而 `b′`
可自由设定。`doc/json_web_crypto.md:125` 所说的"curve may only have a handful of
points"正指此。

P-256 上有若干"著名"的弱 `b′` 选择（语料的不同旗标分别触及其中几类）：

| `b′` | 曲线族 | 群阶 | 验证 |
|---|---|---|---|
| `b′ = −b`（即 P-256 的二次扭曲线） | 光滑椭圆曲线 | `n′ = 2p+2−n` | 实测 `n′·Q = O`（tc385/386/388/389 的合理解释曲线） |
| `b′ = 0` | `y²=x³−3x`，`j=1728`，`p≡3 (mod 4)` → 超奇异 | `p+1` | 实测 `(p+1)·Q = O`，`n·Q ≠ O` |
| `b′ = +2` | `y²=x³−3x+2=(x−1)²(x+2)`，结点在 `(1,0)`，非分裂 | 非奇异点成 `p+1` 阶群 | 实测随机点 `(p+1)·Q = O` |
| `b′ = −2` | `y²=x³−3x−2=(x+2)(x+1)²`，结点在 `(−1,0)`，分裂 | 非奇异点成 `p−1` 阶群 | 实测随机点 `(p−1)·Q = O` |

（结点 `(x₀,0)` 处切线斜率满足 `m² = 3·x₀`：`b′=+2` 的 `x₀=1` 给 `m²=3`
（`Legendre(3,p)=−1`，非 QR）→ 非分裂结点，非奇异点群阶 `p+1`；`b′=−2` 的
`x₀=−1` 给 `m²=−3`（`Legendre(−3,p)=1`，QR）→ 分裂结点，群阶 `p−1`。实测与之一致。
注意结点本身不属于该群，不能把结点当作"2 阶点"参与标量乘。）

---

## 3. 共享秘密为何受限

ECDH 计算 `S = d·Q`。若 `Q` 属于阶为 `ord(Q)=q` 的子群 `⟨Q⟩`，则

```
S = d·Q = (d mod q)·Q  ∈ ⟨Q⟩,   ord(S) | q。
```

所以 `S`（乃至其 x 坐标、或其是否为无穷远点）**只携带 `d mod q` 的信息**。攻击者
通过选择不同子群（不同 `b′`、不同 `Q`）取多个互素模数，用 CRT 拼出 `d mod ∏qᵢ`；
当 `∏qᵢ ≥ n` 时唯一确定私钥。这就是 `doc/json_web_crypto.md:131` 所述 "Chinese
Remainder Theorem to recover the secret key"。

两种可观测模型：

- **只读回显（full-readback）**：攻击者能拿到 `S` 的完整值（或可离线穷举子群
  内所有可能并与观测匹配）。每个子群一次查询即可得到 `d mod q`，离线代价是
  子群上的离散对数。
- **是/否预言机（identity oracle）**：实现把 `S = O`（无穷远点、或全零 x）当错误/
  异常返回。此时攻击者只学到**一位**信息 `q | d`。要得到 `d mod q` 需约 `q` 次
  查询——这正是 `doc/json_web_crypto.md` 中"至多 179 次 JWE 得到 `s mod 179`"
  的模型。

两种模型都成立，代价不同；下文第 4 节同时给出两种口径。

---

## 4. 可复算的候选秘密数量上界

**通用公式**：设攻击者得到 `d mod m₁, …, d mod mₖ`，其中 `mᵢ` 两两互素，
`0 < d < n`（ECDH 通常把标量视为 `[1, n−1]`）。则

```
剩余候选数 = ⌈ n / ∏ mᵢ ⌉ 。
```

唯一恢复的充要条件是 `∏ mᵢ ≥ n`。以下数值均可由附录 A 的脚本重算。

### 4.1 P-256 关键常数（已核对）

```
p = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff
n = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551   （素数，cofactor 1）
```

二次扭曲线阶 `n′ = 2p + 2 − n`，其因式分解（Pollard rho 验证）：

```
n′ = 3 · 5 · 13 · 179 · 3317349640749355357762425066592395746459685764401801118712075735758936647
                                 └──────────────────── 241 位素数 ────────────────────┘
平滑部分 3·5·13·179 = 34905 （16 位）
```

`p+1` 与 `p−1` 的因式分解：

```
p+1 = 2^96 · 7 · 274177 · 67280421310721 · 11318308927973941931404914103
                                          └────────── 94 位素数 ──────────┘
p−1 = 2 · 3 · 5² · 17 · 257 · 641 · 1531 · 65537 · 490463 · 6700417 · (160 位素数)
```

### 4.2 P-256 候选数阶梯（`candidates = ⌈n/M⌉`）

| 攻击者可用曲线/子群 | 模数 `M` | `M` 位数 | 候选数 `⌈n/M⌉` | `log₂` | 离线离散对数代价 |
|---|---|---|---|---|---|
| 单个 2 阶点（仅奇偶位） | `2` | 2 | 57896044605178124381348723474703786764998477612067880171211129530534256022185 | 255.00 | 平凡 |
| 扭曲线平滑子群 `3·5·13·179` | `34905` | 16 | 3317349640749355357762425066592395746454575425415721539676901849622361039 | 240.91 | ≤179 次 |
| 语料 tc385/386 点的阶的**廉价因子** `13·179` | `2327` | 12 | 49760244611240330366436375998885936196818631381235823095153527744335415576 | 244.82 | 平凡 |
| 语料 tc388/389 点的阶的**廉价因子** `3·13·179` | `6981` | 13 | 16586748203746776788812125332961978732272877127078607698384509248111805192 | 243.23 | 平凡 |
| `b′=0`: `7·274177·67280421310721` | 67 位 | 67 | 896728819132168446643555215011887106556500265838736419055 | 189.19 | `2^23` |
| 同上再加 `2^96` 子群 | 163 位 | 163 | 11318308927973941931404914103 | 93.19 | `2^48` |
| 扭曲线平滑 + `p+1` 廉价部分（≤`2^48`） | 178 位 | 178 | 324260390430423776863055 | 78.10 | `max(2^48,2^23)` |
| `b′=0` 整群 `p+1` | `p+1` | 256 | **1** | 0.00 | `max(2^48, 2^47)` |

要点：

- 平滑部分若只取扭曲线的 `3·5·13·179`，候选数仍高达 `2^240.91`——**远未接近
  全恢复**。这说明"扭曲线小阶点"本身只够泄漏极少量比特。
- 表中"候选数"针对**只读回显**模型（每子群 1 次查询即得 `d mod q`）；
  若是/否预言机模型，每个 `q` 需约 `q` 次查询，模数 `M` 虽相同，但**查询次数**
  由 `∑ qᵢ`（或 `∑ qᵢ/2`）衡量；例如取满 `3·5·13·179` 约需 `200` 次，
  而 `2^96` 子群的 1-bit 预言机根本不可用（需 `2^96` 次），只能走只读回显或
  侧信道。表中"离散对数代价"列指离线工作，与查询次数花费是两笔账。
- `b′=0` 曲线阶为 `p+1`，而 **`p+1 > n > d`**，故一旦完整求出 `d mod (p+1)`，
  候选数降为 **1**（唯一）。其 Pohlig–Hellman 代价由最大因子支配：`2^96` 子群
  ≈`2^48`，94 位素数 ≈`2^47`，合计约 `2^48`。这是**理论上限路径**：
  仅一条 `b′=0` 曲线就足以唯一化，但需要约 `2^48` 的离线工作。

### 4.3 其他曲线（同一方法，脚本可重算）

| 曲线 | 扭曲线阶的 `≤2^20` 小素因子（含幂） | 平滑积 | `⌈n/积⌉` 约 `2^` |
|---|---|---|---|
| P-224 | `3²·11·47` | 4653 | 211.82 |
| P-384 | （`<2^20` 内无小因子） | 1 | 384.00 |
| P-521 | `5·7` | 35 | 515.87 |
| secp256k1 | `3²·13²·3319·22639` | 114286177161 | 219.27 |

即：曲线的扭曲线"小因子"越少，纯扭曲线路径越难；P-384 的扭曲线在 `<2^20`
内没有小因子，P-521 也很少。攻击的强弱高度依赖实现**接受哪条 `b′` 曲线**。

---

## 5. 在哪里拒绝才能切断攻击

仓库 `doc/ecdh.md:31-41` 的对策是核心，但需落到具体拒绝点。**必须全部在
解析/导入阶段、进入标量乘之前**完成：

1. **坐标范围**：`0 ≤ x,y < p`。语料中 `x=p` 或 `y=p` 的角点（如 P-256
   tc335/339/343/344–347）就是测这一项。
2. **在私钥曲线上**：用私钥的 `(a,b)` 判 `y² ≡ x³+ax+b (mod p)`。这是切断
   "`b′` 可自由选择"的**唯一**有效点。
3. **非无穷远点**；输出共享值不得为 `O`。
4. **子群成员**：曲线 cofactor>1 时（如 X25519、部分 brainpool）需 `n·Q = O`；
   P-256 等 cofactor=1 素数阶曲线此条由"在曲线上且非 `O`"蕴含。
5. **曲线/参数一致**：只接受**命名曲线**，拒绝显式 `ECParameters`、被改写的
   `order`/`cofactor`/`generator`/`prime`。对应语料 `WrongCurve`、`ModifiedGroup`、
   `WrongOrder`、`WeakPublicKey`（tc367 显式 `a′≠a`、公钥点阶 3）。
6. **强制用私钥曲线做运算**：即使公钥声称另一条曲线，也必须按私钥曲线计算
   （`doc/ecdh.md:40` "reconstruct the public key explicitly using the parameters
   of the private key"）。`doc/types.md:321` 的 `shared`（按私钥曲线计算）就是
   用来检测实现是否"偷换"到公钥曲线。

**任一条缺失，对应泄漏即复现**：缺 (2) → 攻击者选弱 `b′`；缺 (5) → 用显式参数
自带阶 3 点（tc367）或改写 order（tc352/353）；缺 (4) → 低阶/扭曲线点。

---

## 6. 只检查最终共享值是否足够？

**不足够。** 分几层说明：

1. **x 坐标检查约 50% 误通过**。ECDH 往往只比较 x 坐标。实测（附录 A.4）：
   对 P-256 取 600 个随机扭曲线点、固定 `d`，`d·Q` 的 x 坐标仍是主曲线 `E`
   上合法 x 的比例约 **0.5**（两组样本 0.477 / 0.508；理论 ~0.5，其中 `on E`
   0.498、`on twist` 0.502、两者皆可 0.247）。即"检查 x 是否落在 E 上"会把约
   一半的攻击结果当成合法值。

2. **完整的 (x,y) 在曲线检查能识别"坐标层"攻击，但形成恒等元预言机**。因
   `b′≠b`，`d·Q` 不在 `E` 上，严厉的完整点检查能拒绝它——但代价是：
   当 `Q` 的阶 `q` 整除 `d` 时 `d·Q = O`，实现通常把 `O` 当错误返回，于是
   `成功/失败 ⇔ q ∤ d / q | d`。实测：扭曲线上阶 5 的点，`d·Q` 为 `O` 当且仅当
   `5 | d`（`d ≡ 0 mod 5` 时为 `O`）。攻击者据此每查询获得一位 `q | d`，
   再用 CRT 累积。**输出检查本身制造了预言机。**

3. **对显式参数/公钥曲线攻击者无效**。若实现"用公钥自己的曲线/参数"（
   `WrongCurve`、`ModifiedGroup`、`WrongOrder`），则 `d·Q` 落在**攻击者曲线**
   上，用"该曲线"做输出去曲线检查会通过；只有强制"用私钥曲线"并做输入校验
   才有效。

4. **时机与侧信道**。泄漏发生在与秘密相关的标量乘过程之中（零值点、算术错误、
   循环长度等，`doc/ecdh.md:43-84`）；事后检查无法回收已发生的计时刻画。

5. **仓库自身立场**：`doc/ecdh.md:83` 明确："Checking that points are on the curve
   after point multiplication. (Detects a potential problem, but does not
   prevent it)." 即"检测 ≠ 阻止"。

**结论**：健壮的"最终共享值完整性检查"可以作为**纵深防御的补充/断言**，但不能
替代输入阶段的曲线/子群/参数校验；二者不等价，不能提供相同防护。

---

## 7. 攻击能力假设（把"能力"写清）

成立需要同时满足：

- **主动选择点**：攻击者能提交任意坐标（不受命名曲线/编码约束）。
- **同一静态私钥重复使用**：每次查询都用同一个 `d`（如 ECDH-ES 固定收件人密钥、
  静态 ECDH）。每次会话换 `d` 则无法跨查询 CRT。
- **可观测信号**：能区分"派生/解密成功/失败"、错误类型、异常或计时（决定是
  full-readback 还是 1-bit 预言机模型）。
- **足够多查询 + 离线 dlog**：按第 4 节口径，取决于可触达的 `b′` 与子群。
- **不要求**：被动窃听、或单条消息即可完成。

这解释了为何这是**主动、多查询、依赖预言机**的攻击，而非一次性泄漏。

---

## 8. 语料证据：证明了什么、没证明什么

### 8.1 语料实际内容

- **`InvalidCurveAttack`（每曲线 16 条）**：P-256 的 tc332–347 是
  `(x,y) ∈ {0,1,p−1,p}²` 的 16 种组合。经解码（附录 A.2）：
  - 唯一落在**非奇异**曲线上的小阶点是 tc332 `(0,0)`，所在曲线 `b′=0`
    （`y²=x³−3x`，超奇异，阶 `p+1`），`(0,0)` 为 **2 阶点**；坐标 `y=p` 的对应
    点（tc335/344/347）越界，`(0,0) mod p` 一样是 2 阶。
  - `(1,0)`（tc336，`b′=+2`）与 `(p−1,0)`（tc340，`b′=−2`）落在**奇异**曲线上，
    且恰好是**结点**（singular node），点群运算无定义——不能简单称其"2 阶"。
  - `b′=1/3/−1` 的角点（tc333/334/337/338/341/342）在非奇异曲线上但阶不小
    （`<50` 内无阶）；坐标 `=p` 的组合越界。
  - 全部 `result: invalid`，`shared` 为空。
- **`WrongCurve + CompressedPoint`（P-256 tc385–390）**：注释为 "low order point
  on twist"。实测（附录 A）：tc385/386 的 x 在扭曲线 `b′=−b` 上，**阶为
  `13·179·(241 位素数)`（≈`2^252`）**；tc388/389 阶为 `3·13·179·(241 位素数)`
  （≈`2^253`）；tc387/390 的 x 既不在主曲线也不在扭曲线。**它们并非小阶点**；
  "low order" 更像模板措辞，应理解为"在扭曲线上的点"。
- **`WeakPublicKey`（tc367）**：显式参数 `a′ ≠ a`，公钥点在 `(a′,b′)` 曲线上
  **阶为 3**；私钥 `d ≡ 0 (mod 3)`，故 `d·Q = O`。这是一个真正的小子群向量，
  但同样 `result: invalid`、`shared` 为空。
- **JWE `rejectsInvalidCurvePoint`（`json_web_encryption_test.json` tcId 51）**：
  `epk` 为 P-256，实测坐标既不在 `E` 也不在 `b′=−b` 扭曲线（`b′=3`），`result: invalid`。

### 8.2 证明了什么

- **应当拒绝**：所有无效/异曲线/低阶/越界点都应导致 `result: invalid`。这一个
  断言本身正确且必要。
- **可检测"实现是否做了输入校验"**：若实现返回 `valid` 或给出 `shared`，说明
  校验缺失（尤其配合 `InvalidPublic`/`WrongCurve` 中"按私钥曲线计算的 shared"
  可区分"忽略公钥信息"与"用公钥曲线"两类实现，见 `doc/types.md:321`）。
- **可复现"少量比特泄漏"的最小前提**：例如 (0,0) 阶 2 点足以检验奇偶位泄漏。

### 8.3 没有证明什么（关键边界）

- **不含完整私钥恢复的证明**。16 条 `InvalidCurveAttack` 都是**单点、单次、
  断言拒绝**；没有共享值、没有多次查询、没有 CRT 累积、没有最终 `d` 的还原。
  **单条拒绝向量不是完整私钥恢复的证明。**
- **不含攻击者侧的可执行链路**：语料是"输入/期望输出"对照，不建模预言机、静态
  密钥复用、查询序列。
- **`InvalidCurveAttack` 的角点几乎不触及"强"子群**。16 个角点里只有 tc332
  `(0,0)@b′=0` 落在对攻击最有利的 `b′=0`（`p+1` 阶）曲线上，但它只是其中的
  **2 阶**点，仅给奇偶位；结点点（tc336/340）不能参与群运算；其余角点 `b′=1/3/−1`
  的阶不小。所以这批向量**没有**覆盖第 4 节里真正能大幅降低候选数的 `3/5/13/179`
  （扭曲线）或 `p+1` 的平滑子群，故总体只演示"拒绝"而非"泄漏规模"。
- **"low order point on twist" 措辞与实测阶（~2^252）不符**（tc385/386/388/389）：
  这些向量检验的是"扭曲线点应拒绝"，而非"低阶子群泄漏"；引用时不应据其宣称
  语料演示了小子群攻击。

---

## 9. 证据缺口与文档注意点

1. **文档 CRT 示例的 2447 不整除 P-256 扭曲线阶**。`doc/json_web_crypto.md` 用
   `s=22040`、`s mod 179 = 23`、`s mod 2447 = 17` 作演示；算术自洽，但
   **`2447 ∤ (2p+2−n)`**（实测），它是**通用示例**而非 P-256 具体模数，不可当作
   P-256 的可复算参数。P-256 真实可用的平滑因子是 `3,5,13,179`。
2. **`InvalidCurveAttack` 向量无 `shared`**：无法用于检验"错误实现会算出什么"。
   相比之下 `WrongCurve`/`InvalidPublic` 等提供了"按私钥曲线计算的 shared"，
   证据更强，但预期结果仍多为 `invalid`/`acceptable` 的"拒绝/可接受"判断。
3. **缺少"同一私钥、多攻击点、带预言机"的端到端向量**：语料没有建模第 7 节的
   主动多次查询，因此无法据语料量化端到端恢复成本；第 4 节的数值需靠独立计算。
4. **扭曲线点注释**（见 8.3）与实际阶不符，属标签/措辞层面的证据瑕疵。
5. **X25519/X448 是不同模型**：XDH 设计上在扭曲线也定义共享值（`Twist` 旗标、
   `result: acceptable`；见 `x25519_test.json`/`x448_test.json` 的 `notes.Twist`
   与 `tools/twistcheck`）。不可把 XDH 的"接受扭曲线"直接套到素域 ECDH 的
   "应拒绝"结论上。

---

## 10. 结论与建议

- **机制**：泄漏源于"`b` 不进入群运算"——任何同 `a` 的曲线 `E_{a,b′}` 上的点都被
  当作合法点处理；`d·Q` 只泄漏 `d mod ord(Q)`。
- **切断**：唯一可靠做法是输入阶段**在私钥曲线上**严格校验（范围、在曲线上、
  非 `O`、子群、命名曲线、参数与私钥一致），并**强制用私钥曲线**运算。
- **输出检查**：可作为补充断言，但不可替代输入校验；x 坐标检查约 50% 失效，
  完整检查会形成恒等元预言机，且不覆盖"用攻击者曲线"与侧信道。
- **语料用法**：把 `InvalidCurveAttack`/`WrongCurve`/`WrongOrder`/`WeakPublicKey`
  当作**拒绝性测试**；不要用单条拒绝向量宣称"私钥可被恢复"。若要量化泄漏，
  需自行按第 4 节公式计算并显式建模预言机与静态密钥复用。

---

## 附录 A：可复算脚本

以下脚本仅用 Python 3 标准库，可按需重算正文数值。建议以
`python3 -I script.py`（隔离模式，避免加载目录内模块）运行。

### A.1 常数与候选数

```python
p = 2**256 - 2**224 + 2**192 + 2**96 - 1
n = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551
# 完整因式分解（已用 Pollard rho 验证）：
twist_full = {3:1, 5:1, 13:1, 179:1,
              3317349640749355357762425066592395746459685764401801118712075735758936647:1}
p_plus_1   = {2:96, 7:1, 274177:1, 67280421310721:1,
              11318308927973941931404914103:1}
assert 2*p + 2 - n == eval("*".join(f"{k}**{v}" for k,v in twist_full.items()))
assert p + 1 == eval("*".join(f"{k}**{v}" for k,v in p_plus_1.items()))

def cand(M): return -(-n // M)
def prod(d, cap=None):
    P = 1
    for q,e in d.items():
        if cap is None or q < cap: P *= q**e
    return P

tw  = prod(twist_full, 2**32)   # 平滑部分 3·5·13·179 = 34905
pp1 = prod(p_plus_1, 2**64)     # 2^96·7·274177·67280421310721
print("twist smooth        ", tw,  cand(tw))        # 34905,  2^240.91
print("b'=0 smooth<2^64    ", pp1, cand(pp1))       # 163b,   2^93.19
print("twist + p+1 smooth  ", cand(tw*pp1))         # 2^78.10
print("full p+1 (unique)   ", cand(p+1))            # 1
```

### A.2 角点落在哪条曲线、阶是多少

```python
import json
p = 2**256 - 2**224 + 2**192 + 2**96 - 1
a = (p - 3) % p

def der(buf, i):                      # 最小 DER TLV 读取
    tag = buf[i]; i += 1
    l = buf[i];   i += 1
    if l & 0x80:
        k = l & 0x7f; l = int.from_bytes(buf[i:i+k], "big"); i += k
    return tag, buf[i:i+l], i+l

def point_of(spki_hex):               # 从 SPKI 取出 BIT STRING 里的 04||x||y
    buf = bytes.fromhex(spki_hex)
    _, seq, _ = der(buf, 0)
    _, _, j   = der(seq, 0)           # AlgorithmIdentifier
    tag, bit, _ = der(seq, j)         # BIT STRING
    assert tag == 0x03
    return bit[1:]                    # 去掉 unused-bits 字节

def add(P,Q,bb):
    if P is None: return Q
    if Q is None: return P
    x1,y1=P; x2,y2=Q
    if x1==x2 and (y1+y2)%p==0: return None
    if P==Q:
        if y1%p==0: return None
        l=(3*x1*x1+a)*pow(2*y1,-1,p)%p
    else:
        l=(y2-y1)*pow(x2-x1,-1,p)%p
    x3=(l*l-x1-x2)%p
    return (x3,(l*(x1-x3)-y1)%p)
def mul(k,P,bb):
    R=None
    while k>0:
        if k&1: R=add(R,P,bb)
        P=add(P,P,bb); k>>=1
    return R

d=json.load(open("testvectors_v1/ecdh_secp256r1_test.json"))
for g in d["testGroups"]:
    for t in g["tests"]:
        if "InvalidCurveAttack" in t.get("flags",[]):
            raw=point_of(t["public"])
            assert raw[0]==4 and len(raw)==65
            x=int.from_bytes(raw[1:33],"big"); y=int.from_bytes(raw[33:65],"big")
            bp=(y*y - x**3 - a*x) % p          # 该点实际所在的 b'
            singular=(4*a**3+27*bp*bp)%p==0    # 判别式 4a^3+27b'^2
            # 仅在非奇异曲线上求阶；奇异曲线上点运算无定义（如结点 (1,0)）
            small=None if singular else next((r for r in range(1,50) if mul(r,(x,y),bp) is None), None)
            lab=lambda v:{0:'0',1:'1'}.get(v,'p-1' if v==p-1 else('p' if v==p else 'o'))
            print(t["tcId"], f"x={lab(x):>3} y={lab(y):>3}",
                  "in_range" if x<p and y<p else "OUT",
                  f"b'={hex(bp)[:14]}", "singular" if singular else f"ord<50={small}")
```

### A.3 CRT 演示（用语料私钥 + 合成小阶扭曲线点）

> 说明：此演示使用语料 tc332 的**私钥标量** `d`，另配**合成**的扭曲线小阶点，
> 以展示第 3/4 节的数值关系。**它不代表语料向量本身**给出了这些共享值。

```python
import random
p = 2**256 - 2**224 + 2**192 + 2**96 - 1
a = (p - 3) % p
b = 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b
n = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551
b2 = (-b) % p
def add(P,Q,bb):
    if P is None: return Q
    if Q is None: return P
    x1,y1=P; x2,y2=Q
    if x1==x2 and (y1+y2)%p==0: return None
    if P==Q:
        if y1%p==0: return None
        l=(3*x1*x1+a)*pow(2*y1,-1,p)%p
    else:
        l=(y2-y1)*pow(x2-x1,-1,p)%p
    x3=(l*l-x1-x2)%p
    return (x3,(l*(x1-x3)-y1)%p)
def mul(k,P,bb):
    R=None
    while k>0:
        if k&1: R=add(R,P,bb)
        P=add(P,P,bb); k>>=1
    return R
def cand(M): return -(-n // M)
def rand_twist():
    while True:
        x=random.randrange(p)
        r=(x**3+a*x+b2)%p
        if pow(r,(p-1)//2,p) in (0,1):
            y=pow(r,(p+1)//4,p)
            if (y*y-r)%p==0: return (x,y)
random.seed(1)
d512 = int("7e4aa54f714bf01df85c50269bea3a86721f84afe74f7b41ea58abcf3474e88d",16)
res={}
for q in (3,5,13,179):
    while True:
        Q=mul((2*p+2-n)//q, rand_twist(), b2)
        if Q is not None and mul(q,Q,b2) is None: break
    R=mul(d512,Q,b2)
    k=0 if R is None else next(i for i in range(q) if mul(i,Q,b2)==R)
    res[q]=k
    print("q=",q," d mod q =",k," true =",d512%q)
M=1
for q in res: M*=q
x=0
for q,r in res.items():
    Mi=M//q; x=(x+r*Mi*pow(Mi,-1,q))%M
print("CRT M =",M," recovered =",x," true =",d512%M," match =",x==d512%M)
print("candidates =",cand(M))   # ⌈n/34905⌉ ≈ 2^240.91
```

### A.4 输出检查为何不足

```python
import random
p = 2**256 - 2**224 + 2**192 + 2**96 - 1
a = (p - 3) % p
b = 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b
n = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551
b2 = (-b) % p
def add(P,Q,bb):
    if P is None: return Q
    if Q is None: return P
    x1,y1=P; x2,y2=Q
    if x1==x2 and (y1+y2)%p==0: return None
    if P==Q:
        if y1%p==0: return None
        l=(3*x1*x1+a)*pow(2*y1,-1,p)%p
    else:
        l=(y2-y1)*pow(x2-x1,-1,p)%p
    x3=(l*l-x1-x2)%p
    return (x3,(l*(x1-x3)-y1)%p)
def mul(k,P,bb):
    R=None
    while k>0:
        if k&1: R=add(R,P,bb)
        P=add(P,P,bb); k>>=1
    return R
def rand_twist():
    while True:
        x=random.randrange(p)
        r=(x**3+a*x+b2)%p
        if pow(r,(p-1)//2,p) in (0,1):
            y=pow(r,(p+1)//4,p)
            if (y*y-r)%p==0: return (x,y)
def x_on_E(x): return pow((x**3+a*x+b)%p,(p-1)//2,p) in (0,1)
random.seed(7); dk=random.randrange(1,n); hit=tot=0
for _ in range(600):
    Q=rand_twist(); R=mul(dk,Q,b2)
    if R is None: continue
    tot+=1; hit+=x_on_E(R[0])
print("x(d*Q) still a valid x on E:", hit,"/",tot, "=", round(hit/tot,3))
# 本例 seed=7 实测 x 合法率约 0.5；比值随 seed 在 ~0.5 附近波动（正文另引一组 0.477）。
# 恒等元预言机：ord(Q)=q 时，d*Q=O ⇔ q|d
```

> 注：`x(d·Q)` 落在 `E` 上的比例**期望约 0.5**，随随机种子在 0.45–0.55 间波动。
> 正文引用的 0.477 与本节 seed=7 得到的 0.508 均为同一现象的两个样本；结论
> "约一半误通过"不依赖具体种子。

---

## 附录 B：审阅核对清单

- [ ] 是否**在私钥曲线 `(a,b)` 上**判点在曲线（而非公钥/编码自称的曲线）？
- [ ] 是否检查 `0 ≤ x,y < p`、拒绝无穷远点与全零输出？
- [ ] cofactor>1 曲线是否做子群成员检查 `n·Q = O`？
- [ ] 是否只接受命名曲线、拒绝显式参数与被改写的 order/cofactor/generator/prime？
- [ ] 标量乘是否**强制使用私钥曲线**（`doc/ecdh.md:40`），而非公钥声称的曲线？
- [ ] 是否存在把 `d·Q = O` 作为可区分错误返回的路径（恒等元预言机）？
- [ ] 是否把"输出 x 合法"误当作充分校验（~50% 失效）？
- [ ] 测试是否覆盖 `InvalidCurveAttack`、`WrongCurve`、`WrongOrder`、
      `WeakPublicKey`、`ModifiedPublicKey` 各旗标，并按要求判 `invalid`？
- [ ] 引用语料时，是否避免把**单条拒绝向量**表述为"私钥可被完整恢复"的证明？
