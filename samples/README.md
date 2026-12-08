# 样例目录

本目录包含 FW 薄库打包服务的全部可复跑样例。完整说明见仓库根目录
[`README.md`](../README.md) 第 6、7 节。

- `src/`：样例 C 源码。
  - `main.c` / `fw_indirect.c` / `chain_{top,mid,leaf}.c`：旗舰综合图
    （三级间接链 + 两个同名 `util.o` + 一个未用成员），期望输出
    `FW_DEMO result=3111`。
  - `main_indirect.c`：纯间接引用场景，期望 `INDIRECT result=111`。
  - `main_samename.c` + `d1_util.c` / `d2_util.c`：不同目录下同名对象
    `obj/d1/util.o`、`obj/d2/util.o`，期望 `SAMENAME result=1000 2000`。
  - `main_missing.c` / `missing_ghost.c`：缺失对象负例（建库后删除
    `obj/ghost/ghost.o`，薄库索引仍保留 `ghost_fn`）。
  - `unused.c`：任何链接都不取用的成员。
- `tools/make_negative_fixtures.py`：字节级构造 `bad_magic.a`、
  `truncated_thin.a`、`libbadobj_thin.a` 与非 ELF 的 `obj/bad/bad.o`。
- `make_samples.sh`：一键重建 `build/`（编译、`ar rcT` 建薄库、原始链接、
  捕获 `expected/*.out` 与 `fw_trace.txt`）。
- `verify_e2e.py`：对运行中的 FastAPI 服务做 77 项端到端检查
  （含移动 `build/` 目录后的重链比对、36 个截断切点、全部错误码与恢复请求）。
- `src/verify/` + `make_verify_demo.sh` + `tools/make_verify_fixtures.py`：
  符号核验 API（`/api/v1/verify-symbol`）的演示夹具——4.2 MB、含 4 MiB
  `.debug_demo_bulk` 段的 `bigdebug.a`（预算内查全，实读约 5.9 KB）、两条同名
  `util.o` 记录、索引坏点/越界、截断、`.symtab` 越界、薄库负例；修补偏移写入
  `build/verify_demo/verify_fixtures_manifest.json`。
- `verify_symbol_demo.py`：对运行中的核验接口跑 71 项 HTTP 断言并写
  `work/verify_symbol_report.json`（大调试段预算证明、同名偏移区分、索引错误、
  截断、符号表越界、预算耗尽、4xx 与恢复）。
- `examples/verify_symbol_curl.sh`：核验接口的 9 组可复制 curl 示例。
- `expected/`：原始链接的标准输出（生成物，已在工作区保留）。
- `build/`、`work/`：生成的构建树与验证产物（`.gitignore` 忽略，可随时重建）。

快速复跑（本机）：

```bash
bash ../scripts/verify_host.sh            # 打包服务全套 77 项
bash ../scripts/verify_symbol_host.sh     # 符号核验演示 71 项（自动建夹具/启停服务）

# 只看 curl 示例：
bash make_verify_demo.sh
# 另起服务后：bash examples/verify_symbol_curl.sh http://127.0.0.1:8000
```

容器内复跑（需要 Docker）：

```bash
cd .. && bash scripts/verify_compose.sh   # 依次跑 verifier(77) 与 symbol-demo(71)
# 或单独：docker compose --profile verify run --rm symbol-demo
```
