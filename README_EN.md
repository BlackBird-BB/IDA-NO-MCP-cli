# IDA NO MCP

[IDA-NO-MCP](https://github.com/P4nda0s/IDA-NO-MCP) is very great, but it doesn't fit agent skill. Modified on the fork of [IDA-NO-MCP](https://github.com/P4nda0s/IDA-NO-MCP).

## Usage

### Script Mode (Recommended)

Load and run via IDA command-line (`idat`), no plugin installation needed:

```bash
# Basic usage
idat -A -SINP.py <binary>

# Specify export directory
idat -A -S"INP.py /path/to/export" <binary>

# Skip auto-analysis (for pre-analyzed IDBs)
idat -A -S"INP.py /path/to/export 1" <binary>

# Force re-export (ignore prior progress)
idat -A -S"INP.py /path/to/export 0 1" <binary>
```

Arguments:
- `ARGV[1]`: Export directory (optional, defaults to `<binary>_export_for_ai`)
- `ARGV[2]`: Skip auto-analysis, `1`=skip (optional)
- `ARGV[3]`: Force re-export, `1`=force (optional)

You can also load it via IDA GUI: `File` -> `Script file...`

## Exported Content


| File/Directory          | Content                    | Description                                                                                 |
| ----------------------- | -------------------------- | ------------------------------------------------------------------------------------------- |
| `decompile/`            | Decompiled C code          | Each successfully decompiled function as a `.c` file, with function name, address, callers, callees |
| `disassembly/`          | Disassembly fallback code  | Falls back to disassembly when decompilation fails, one `.asm` file per function with the same metadata |
| `disassembly_fallback.txt` | Disassembly fallback list | Records fallback functions, fallback reasons, and output file paths                         |
| `decompile_failed.txt`  | Hard failure list          | Records functions where both decompilation and disassembly fallback failed                  |
| `decompile_skipped.txt` | Skipped functions list     | Records skipped library functions and invalid functions                                     |
| `strings.txt`           | String table               | Includes address, length, type (ASCII/UTF-16/UTF-32), content                               |
| `imports.txt`           | Import table               | Format: `address:function_name`                                                             |
| `exports.txt`           | Export table               | Format: `address:function_name`                                                             |
| `memory/`               | Memory hexdump             | 1MB chunks, hexdump format with address, hex bytes, ASCII                                   |

## Features

### Decompiled Function Export

Each function is exported as a separate `.c` file when decompilation succeeds. If decompilation fails, the function is exported to `disassembly/` as a `.asm` file instead. Both outputs keep the same metadata header:

```c
/*
 * func-name: sub_401000
 * func-address: 0x401000
 * export-type: decompile
 * callers: 0x402000, 0x403000
 * callees: 0x404000, 0x405000
 */

// Decompiled code...
```

**Smart Handling**:

- Automatically skips library functions and invalid functions
- Automatically falls back to disassembly export when decompilation fails
- Handles special characters and duplicate function names (adds address suffix)
- Generates detailed fallback, failure, and skip logs
- Shows export progress (every 100 functions)

### Call Relationship Analysis

- **Callers**: Which functions call the current function
- **Callees**: Which functions are called by the current function
- Helps AI understand function dependencies and call chains

### Memory Export

- Exports all memory data by segments
- Maximum 1MB per file, automatically chunked
- Hexdump format with address, hex bytes, and ASCII display
- Filename format: `start_address--end_address.txt`

### Statistics

Displays detailed statistics after export:

- Total number of functions
- Successfully exported count
- Disassembly fallback count
- Skipped count (library/invalid functions)
- Failed count (with failure reasons)
- Memory export size and file count

## Tips

You can add more context in the IDB directory to give AI a complete picture:


| Directory | Content                                              |
| --------- | ---------------------------------------------------- |
| `apk/`    | APK decompilation directory (APKLab one-click export) |
| `docs/`   | Reverse engineering reports, notes                  |
| `codes/`  | exp, Frida scripts, decryptor, etc.                 |

State-of-the-art AI models can leverage all this information and scripts to provide you with the most powerful reverse engineering assistance.
