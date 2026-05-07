# IDA NO MCP-cli

[IDA-NO-MCP](https://github.com/P4nda0s/IDA-NO-MCP) is very great, but it doesn't fit agent skill. Modified on the fork of [IDA-NO-MCP](https://github.com/P4nda0s/IDA-NO-MCP).

## 使用

### 脚本模式（推荐）

通过 IDA 命令行 (`idat`) 加载执行，无需安装为插件：

```bash
# 基本用法
idat -A -SINP.py <binary>

# 指定导出目录
idat -A -S"INP.py /path/to/export" <binary>

# 跳过自动分析（已分析完成的 IDB）
idat -A -S"INP.py /path/to/export 1" <binary>

# 强制重新导出（忽略之前的进度）
idat -A -S"INP.py /path/to/export 0 1" <binary>
```

参数说明：
- `ARGV[1]`: 导出目录（可选，默认为 `<binary>_export_for_ai`）
- `ARGV[2]`: 跳过自动分析，`1`=跳过（可选）
- `ARGV[3]`: 强制重新导出，`1`=强制（可选）

也可以通过 IDA GUI 的 `File` -> `Script file...` 加载运行。

## 导出内容


| 文件/目录               | 内容           | 说明                                                                        |
| ----------------------- | -------------- | --------------------------------------------------------------------------- |
| `decompile/`            | 反编译 C 代码  | 每个成功反编译的函数一个`.c` 文件，包含函数名、地址、调用者(callers)、被调用者(callees) |
| `disassembly/`          | 反汇编回退代码 | 反编译失败时回退到反汇编导出，每个函数一个`.asm` 文件，保留相同元数据                 |
| `disassembly_fallback.txt` | 反汇编回退列表 | 记录使用反汇编回退的函数、失败原因和输出文件路径                                     |
| `decompile_failed.txt`  | 彻底失败列表   | 记录反编译和反汇编回退都失败的函数及原因                                            |
| `decompile_skipped.txt` | 跳过函数列表   | 记录被跳过的库函数和无效函数                                                |
| `strings.txt`           | 字符串表       | 包含地址、长度、类型(ASCII/UTF-16/UTF-32)、内容                             |
| `imports.txt`           | 导入表         | 格式:`地址:函数名`                                                          |
| `exports.txt`           | 导出表         | 格式:`地址:函数名`                                                          |
| `memory/`               | 内存 hexdump   | 按 1MB 分片，hexdump 格式，包含地址、十六进制、ASCII                        |

## 功能特性

### 反编译函数导出

每个函数优先导出为独立的 `.c` 文件；如果反编译失败，则回退导出到 `disassembly/` 目录中的 `.asm` 文件。两种输出都会保留同样的元数据头：

```c
/*
 * func-name: sub_401000
 * func-address: 0x401000
 * export-type: decompile
 * callers: 0x402000, 0x403000
 * callees: 0x404000, 0x405000
 */

// 反编译代码...
```

**智能处理**：

- 自动跳过库函数和无效函数
- 反编译失败时自动回退到反汇编导出
- 处理特殊字符和重名函数（添加地址后缀）
- 生成详细的回退、失败和跳过日志
- 显示导出进度（每 100 个函数）

### 调用关系分析

- **Callers**: 哪些函数调用了当前函数
- **Callees**: 当前函数调用了哪些函数
- 帮助 AI 理解函数间的依赖关系和调用链

### 内存导出

- 按段(segment)导出所有内存数据
- 每个文件最大 1MB，自动分片
- Hexdump 格式，包含地址、十六进制字节、ASCII 显示
- 文件名格式: `起始地址--结束地址.txt`

### 统计信息

导出完成后显示详细统计：

- 总函数数量
- 成功导出数量
- 反汇编回退数量
- 跳过数量（库函数/无效函数）
- 失败数量（含失败原因）
- 内存导出大小和文件数

## Tips

在 IDB 目录下可以同时添加更多上下文，让 AI 获得完整视角：


| 目录     | 内容                                 |
| -------- | ------------------------------------ |
| `apk/`   | APK 反编译目录（APKLab 一键导出）    |
| `docs/`  | 逆向分析报告、笔记                   |
| `codes/` | exp、Frida scripts、decryptor 等脚本 |

最先进的 AI 模型能够利用所有信息与脚本，为你提供最强力的逆向工程辅助。
