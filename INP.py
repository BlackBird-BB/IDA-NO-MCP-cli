# INP.py — IDA NO MCP
# Standalone script to export decompiled functions with disassembly fallback,
# strings, memory, imports, exports and pointers for AI analysis.
# Usage: idat -A -SINP.py [export_dir] [skip_analysis] [force_reexport] <binary>

import os
import time
import logging
try:
    import ida_hexrays
except ImportError:
    ida_hexrays = None
import ida_funcs
import ida_nalt
import ida_xref
import ida_segment
import ida_bytes
import ida_entry
import idautils
import ida_lines
import ida_auto
import ida_idaapi
import ida_ida
import ida_name
import ida_pro
import gc
from concurrent.futures import ThreadPoolExecutor

logger = logging.getLogger("INP")


WORKER_COUNT = max(1, (os.cpu_count() or 2) - 1)
TASK_BATCH_SIZE = 50

# 反编译控制参数
MAX_FUNC_SIZE_FOR_DECOMPILE = 16 * 1024   # 超过此字节数的函数跳过反编译，回退到反汇编（16KB — 超大函数易导致 Hex-Rays 卡死/崩溃）
MAX_FUNC_INSN_COUNT = 3000               # 超过此指令数的函数跳过反编译（对 Go 二进制更精准，降低阈值防止反编译器卡死）
DECOMPILE_TIME_LIMIT = 15                # 单个函数反编译超时（秒），超时自动加入黑名单

# 从模块中读取反编译标志常量（带硬编码回退，兼容各版本 IDA）
# DECOMP_NO_WAIT(0x1): 禁止反编译器显示内部等待框（macOS 上该对话框会触发嵌套事件循环导致卡死）
# DECOMP_NO_CACHE(0x4): 不使用反编译缓存（支持 patch 后重新导出正确伪代码）
_DECOMP_NO_WAIT  = getattr(ida_hexrays, 'DECOMP_NO_WAIT',  0x0001) if ida_hexrays else 0x0001
_DECOMP_NO_CACHE = getattr(ida_hexrays, 'DECOMP_NO_CACHE', 0x0004) if ida_hexrays else 0x0004
DECOMPILE_FLAGS_BASE = _DECOMP_NO_WAIT  # 基础标志：始终禁止等待框
DECOMPILE_FLAGS_NOCACHE = _DECOMP_NO_WAIT | _DECOMP_NO_CACHE  # patch 后重新导出时使用


def get_worker_count():
    """获取用户配置的并行工作线程数"""
    return WORKER_COUNT


def get_idb_directory():
    """获取 IDB 文件所在目录"""
    idb_path = ida_nalt.get_input_file_path()
    if not idb_path:
        import ida_loader
        idb_path = ida_loader.get_path(ida_loader.PATH_TYPE_IDB)
    return os.path.dirname(idb_path) if idb_path else os.getcwd()


def get_default_export_dir():
    """默认导出目录：`原文件名.扩展名_export_for_ai`。"""
    input_path = ida_nalt.get_input_file_path()
    if not input_path:
        try:
            import ida_loader
            input_path = ida_loader.get_path(ida_loader.PATH_TYPE_IDB)
        except Exception:
            input_path = None

    base_dir = os.path.dirname(input_path) if input_path else os.getcwd()
    file_name = os.path.basename(input_path) if input_path else "input.bin"
    return os.path.join(base_dir, "{}_export_for_ai".format(file_name))


def ensure_dir(path):
    """确保目录存在"""
    if not os.path.exists(path):
        os.makedirs(path)


def clear_undo_buffer():
    """清理缓存，释放内存（IDA 9.x 已移除 undo API，仅做 gc）"""
    try:
        gc.collect()
    except Exception:
        pass


def disable_undo():
    """禁用撤销功能 - IDA 9.x 已移除此 API，保留为空操作以兼容调用点"""
    pass


def enable_undo():
    """启用撤销功能 - IDA 9.x 已移除此 API，保留为空操作以兼容调用点"""
    pass


def get_callers(func_ea):
    """获取调用当前函数的地址列表"""
    callers = []
    for ref in idautils.XrefsTo(func_ea, 0):
        if ida_bytes.is_code(ida_bytes.get_full_flags(ref.frm)):
            caller_func = ida_funcs.get_func(ref.frm)
            if caller_func:
                callers.append(caller_func.start_ea)
    return sorted(list(set(callers)))


def get_callees(func_ea):
    """获取当前函数调用的函数地址列表"""
    callees = []
    func = ida_funcs.get_func(func_ea)
    if not func:
        return callees

    for head in idautils.Heads(func.start_ea, func.end_ea):
        if ida_bytes.is_code(ida_bytes.get_full_flags(head)):
            for ref in idautils.XrefsFrom(head, 0):
                if ref.type in [ida_xref.fl_CF, ida_xref.fl_CN]:
                    callee_func = ida_funcs.get_func(ref.to)
                    if callee_func:
                        callees.append(callee_func.start_ea)
    return sorted(list(set(callees)))


def format_address_list(addr_list):
    """格式化地址列表为逗号分隔的十六进制字符串"""
    return ", ".join([hex(addr) for addr in addr_list])


def sanitize_filename(name):
    """清理函数名，使其适合作为文件名"""
    invalid_chars = '<>:"/\\|?*'
    for char in invalid_chars:
        name = name.replace(char, '_')
    name = name.replace('.', '_')
    if len(name) > 200:
        name = name[:200]
    return name


def get_function_output_filename(func_ea, export_type):
    """根据导出类型生成函数输出文件名"""
    if export_type == "disassembly-fallback":
        return "{:X}.asm".format(func_ea)
    return "{:X}.c".format(func_ea)


def get_function_output_subdir(export_type):
    """根据导出类型返回函数输出子目录"""
    if export_type == "disassembly-fallback":
        return "disassembly"
    return "decompile"


def get_function_output_relative_path(func_ea, export_type):
    """获取函数导出文件的相对路径"""
    return "{}/{}".format(
        get_function_output_subdir(export_type),
        get_function_output_filename(func_ea, export_type)
    )


def get_function_output_path(export_dir, func_ea, export_type):
    """获取函数导出文件的绝对路径"""
    output_dir = os.path.join(export_dir, get_function_output_subdir(export_type))
    output_filename = get_function_output_filename(func_ea, export_type)
    return os.path.join(output_dir, output_filename)


def find_existing_function_output(export_dir, func_ea):
    """查找函数已有的导出文件"""
    for export_type in ("decompile", "disassembly-fallback"):
        output_filename = get_function_output_relative_path(func_ea, export_type)
        output_path = get_function_output_path(export_dir, func_ea, export_type)
        if os.path.exists(output_path):
            return output_filename, output_path
    return None, None


def build_function_output_lines(func_ea, func_name, source_type, callers, callees, body, fallback_reason=None):
    """构建函数导出文件内容"""
    output_lines = []
    output_lines.append("/*")
    output_lines.append(" * func-name: {}".format(func_name))
    output_lines.append(" * func-address: {}".format(hex(func_ea)))
    output_lines.append(" * export-type: {}".format(source_type))
    output_lines.append(" * callers: {}".format(format_address_list(callers) if callers else "none"))
    output_lines.append(" * callees: {}".format(format_address_list(callees) if callees else "none"))
    if fallback_reason:
        output_lines.append(" * fallback-reason: {}".format(fallback_reason))
    output_lines.append(" */")
    output_lines.append("")
    output_lines.append(body)
    return output_lines


def generate_function_disassembly(func_ea):
    """生成函数的反汇编文本，用于反编译失败时回退"""
    func = ida_funcs.get_func(func_ea)
    if not func:
        return None, "not a valid function"

    disasm_lines = []
    for item_ea in idautils.FuncItems(func_ea):
        disasm_line = ida_lines.generate_disasm_line(
            item_ea,
            ida_lines.GENDSM_FORCE_CODE | ida_lines.GENDSM_REMOVE_TAGS
        )
        if disasm_line is None:
            disasm_line = ""
        else:
            disasm_line = ida_lines.tag_remove(disasm_line).rstrip()
        if not disasm_line:
            disasm_line = "<unable to render disassembly>"
        disasm_lines.append("{:X}: {}".format(item_ea, disasm_line))

    if not disasm_lines:
        return None, "function has no items"

    return "\n".join(disasm_lines), None


def save_progress(export_dir, processed_addrs, fallback_funcs, failed_funcs, skipped_funcs):
    """保存当前进度到文件"""
    progress_file = os.path.join(export_dir, ".export_progress")
    try:
        with open(progress_file, 'w', encoding='utf-8') as f:
            f.write("# Export Progress\n")
            f.write("# Format: address | status (done/fallback/failed/skipped)\n")
            for addr in processed_addrs:
                f.write("{:X}|done\n".format(addr))
            for addr, name, reason, output_filename in fallback_funcs:
                f.write("{:X}|fallback|{}|{}|{}\n".format(addr, name, reason, output_filename))
            for addr, name, reason in failed_funcs:
                f.write("{:X}|failed|{}|{}\n".format(addr, name, reason))
            for addr, name, reason in skipped_funcs:
                f.write("{:X}|skipped|{}|{}\n".format(addr, name, reason))
    except Exception as e:
        logger.error("Failed to save progress: %s", str(e))


def load_progress(export_dir):
    """从文件加载进度"""
    progress_file = os.path.join(export_dir, ".export_progress")
    processed = set()
    fallback = []
    failed = []
    skipped = []

    if not os.path.exists(progress_file):
        return processed, fallback, failed, skipped

    try:
        with open(progress_file, 'r', encoding='utf-8') as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith('#'):
                    continue
                parts = line.split('|')
                if len(parts) >= 2:
                    addr = int(parts[0], 16)
                    status = parts[1]
                    if status == 'done':
                        processed.add(addr)
                    elif status == 'fallback' and len(parts) >= 5:
                        fallback.append((addr, parts[2], parts[3], parts[4]))
                    elif status == 'failed' and len(parts) >= 4:
                        failed.append((addr, parts[2], parts[3]))
                    elif status == 'skipped' and len(parts) >= 4:
                        skipped.append((addr, parts[2], parts[3]))
        logger.info("Loaded progress: %d functions already processed", len(processed))
    except Exception as e:
        logger.error("Failed to load progress: %s", str(e))

    return processed, fallback, failed, skipped


def mark_processing(export_dir, func_ea):
    """标记当前正在反编译的函数（用于崩溃/卡死恢复）"""
    try:
        with open(os.path.join(export_dir, ".currently_processing"), 'w') as f:
            f.write("{:X}\n".format(func_ea))
    except:
        pass


def clear_processing(export_dir):
    """清除处理标记"""
    path = os.path.join(export_dir, ".currently_processing")
    try:
        if os.path.exists(path):
            os.remove(path)
    except:
        pass


def load_crash_blacklist(export_dir):
    """加载导致崩溃/卡死的函数黑名单

    如果上次导出时某个函数导致 IDA 崩溃或卡死，.currently_processing 文件会残留，
    该函数会被自动加入黑名单，后续导出自动跳过反编译，使用反汇编回退。
    """
    blacklist = set()
    # 检查上次崩溃时正在处理的函数
    processing_file = os.path.join(export_dir, ".currently_processing")
    if os.path.exists(processing_file):
        try:
            with open(processing_file, 'r') as f:
                for line in f:
                    addr_str = line.strip()
                    if addr_str:
                        addr = int(addr_str, 16)
                        blacklist.add(addr)
                        logger.warning("Function at %s caused a previous crash/hang, adding to blacklist", hex(addr))
        except:
            pass
        # 将崩溃函数加入持久黑名单
        for addr in blacklist:
            _add_to_blacklist(export_dir, addr)
        clear_processing(export_dir)

    # 加载持久黑名单
    blacklist_file = os.path.join(export_dir, ".decompile_blacklist")
    if os.path.exists(blacklist_file):
        try:
            with open(blacklist_file, 'r') as f:
                for line in f:
                    line = line.strip()
                    if line and not line.startswith('#'):
                        try:
                            blacklist.add(int(line, 16))
                        except:
                            pass
        except:
            pass

    if blacklist:
        logger.info("%d functions in decompile blacklist (will use disassembly fallback)", len(blacklist))
    return blacklist


def _add_to_blacklist(export_dir, func_ea):
    """将函数添加到反编译黑名单"""
    try:
        with open(os.path.join(export_dir, ".decompile_blacklist"), 'a') as f:
            f.write("{:X}\n".format(func_ea))
    except:
        pass


def _decompile_safe(func_ea, flags):
    """安全反编译调用（已移除 SIGALRM，避免 macOS Cocoa NSRunLoop 冲突）。

    macOS 上 SIGALRM 会干扰 Cocoa 事件循环的信号处理机制，
    可能导致 NSRunLoop 嵌套或不可恢复的 UI 死锁。
    改为依赖函数大小/指令数限制 + 崩溃黑名单来防止卡死。
    """
    if ida_hexrays is None:
        return None
    # 清除可能残留的 Hex-Rays 等待框（macOS 上残留等待框会触发嵌套事件循环死锁）
    try:
        ida_hexrays.close_hexrays_waitbox()
    except Exception:
        pass
    try:
        result = ida_hexrays.decompile(func_ea, None, flags)
        return result
    except TypeError:
        # IDA 版本不支持 flags 参数
        result = ida_hexrays.decompile(func_ea)
        return result


# 模块级别保存活跃的导出作业（防止被 GC）
_active_export_job = None


class _FuncExportJob(object):
    """阻塞式函数导出作业。

    在 IDA 主线程中顺序处理每个函数，文件写入通过单独的 I/O 线程池并行执行。
    使用延迟初始化：__init__ 不调用任何 IDA API，首次调用 run_blocking 时才加载
    函数列表和进度。
    """

    def __init__(self, export_dir, skip_existing=True, force_reexport=False):
        self.export_dir = export_dir
        self.skip_existing = skip_existing
        self.force_reexport = force_reexport

        self.remaining_funcs = []  # 在 _lazy_init 中填充
        self.total_funcs = 0
        self.processed_addrs = set()
        self.crash_blacklist = set()

        self.idx = 0
        self.exported_funcs = 0
        self.fallback_funcs = []
        self.failed_funcs = []
        self.skipped_funcs = []
        self.function_index = []
        self.addr_to_info = {}

        # ThreadPoolExecutor 延迟到 _lazy_init() 中创建
        self.io_executor = None
        self.pending_futures = []

        self._decompile_flags = DECOMPILE_FLAGS_NOCACHE if force_reexport else DECOMPILE_FLAGS_BASE

        self._job_start_time = 0
        self._initialized = False

    # ------------------------------------------------------------------
    # 延迟初始化（在 run_blocking 中首次调用）
    # ------------------------------------------------------------------

    def _lazy_init(self):
        """延迟初始化：加载进度、黑名单、函数列表。"""
        ensure_dir(os.path.join(self.export_dir, "decompile"))
        ensure_dir(os.path.join(self.export_dir, "disassembly"))

        if self.force_reexport:
            processed_addrs, prev_fallback, prev_failed, prev_skipped = set(), [], [], []
            logger.info("Force re-export mode")
        else:
            processed_addrs, prev_fallback, prev_failed, prev_skipped = load_progress(self.export_dir)

        self.crash_blacklist = load_crash_blacklist(self.export_dir)

        all_funcs = list(idautils.Functions())

        self.total_funcs = len(all_funcs)
        self.remaining_funcs = [ea for ea in all_funcs if ea not in processed_addrs]
        self.processed_addrs = processed_addrs
        self.fallback_funcs = list(prev_fallback)
        self.failed_funcs = list(prev_failed)
        self.skipped_funcs = list(prev_skipped)

        total_remaining = len(self.remaining_funcs)
        logger.info("Found %d functions total, %d remaining", self.total_funcs, total_remaining)

        if total_remaining == 0:
            logger.info("All functions already exported!")
            return False  # 无需处理

        self._job_start_time = time.time()

        # 测试反编译是否可用：尝试反编译第一个函数
        test_ea = self.remaining_funcs[0]
        try:
            if ida_hexrays:
                _decompile_safe(test_ea, self._decompile_flags)
        except Exception:
            pass

        # 在 lazy init 中创建线程池（而非 __init__），避免在 pipeline timer 回调中
        # 创建线程导致 macOS Cocoa NSRunLoop 死锁
        if self.io_executor is None:
            io_workers = max(2, int((os.cpu_count() or 2) * 0.7))
            self.io_executor = ThreadPoolExecutor(max_workers=io_workers, thread_name_prefix="INP-IO")

        return True

    def run_blocking(self, show_dialog=False):
        """阻塞式运行，用于 `idat -A -S...` 批处理模式。"""
        global _active_export_job
        _active_export_job = self
        self._start_time = time.time()
        self._job_start_time = self._start_time

        try:
            if not self._lazy_init():
                logger.info("All functions already exported!")
                enable_undo()
                _active_export_job = None
                return

            self._initialized = True

            while self.idx < len(self.remaining_funcs):
                self._collect_done_futures()

                func_ea = self.remaining_funcs[self.idx]
                self.idx += 1

                self._process_one(func_ea)

                if self.idx % 50 == 0:
                    self._flush_all_pending(wait=False)
                    save_progress(self.export_dir, self.processed_addrs,
                                  self.fallback_funcs, self.failed_funcs, self.skipped_funcs)
                    logger.info("Progress: %d/%d functions", self.idx, len(self.remaining_funcs))

                if self.idx % 500 == 0:
                    clear_undo_buffer()
                    try:
                        if ida_hexrays:
                            ida_hexrays.clear_cached_cfuncs()
                    except Exception:
                        pass
                    gc.collect()

            self._finish(cancelled=False, show_dialog=show_dialog)
        except Exception:
            try:
                if self.io_executor is not None:
                    self._flush_all_pending(wait=True)
                    self.io_executor.shutdown(wait=True)
            except Exception:
                pass
            clear_processing(self.export_dir)
            save_progress(self.export_dir, self.processed_addrs,
                          self.fallback_funcs, self.failed_funcs, self.skipped_funcs)
            enable_undo()
            _active_export_job = None
            raise

    # ------------------------------------------------------------------
    # 单函数处理（在主线程中，IDA API 完全安全）
    # ------------------------------------------------------------------

    def _process_one(self, func_ea):
        func_name = ida_funcs.get_func_name(func_ea)
        func = ida_funcs.get_func(func_ea)

        if func is None:
            self.skipped_funcs.append((func_ea, func_name, "not a valid function"))
            self.processed_addrs.add(func_ea)
            return

        if func.flags & ida_funcs.FUNC_LIB:
            self.skipped_funcs.append((func_ea, func_name, "library function"))
            self.processed_addrs.add(func_ea)
            return

        # 检查是否已存在（跳过模式）
        if self.skip_existing and not self.force_reexport:
            existing, _ = find_existing_function_output(self.export_dir, func_ea)
            if existing:
                self.exported_funcs += 1
                self.processed_addrs.add(func_ea)
                return

        fallback_reason = None
        output_body = None
        export_type = None

        func_size = func.end_ea - func.start_ea
        if func_ea in self.crash_blacklist:
            fallback_reason = "in crash/hang blacklist"
        elif func_size > MAX_FUNC_SIZE_FOR_DECOMPILE:
            fallback_reason = "function too large ({} bytes, limit {} bytes)".format(
                func_size, MAX_FUNC_SIZE_FOR_DECOMPILE)
        else:
            # 使用带上限的计数，避免在超大函数上遍历所有指令
            insn_count = 0
            for _ in idautils.FuncItems(func_ea):
                insn_count += 1
                if insn_count > MAX_FUNC_INSN_COUNT:
                    break
            if insn_count > MAX_FUNC_INSN_COUNT:
                fallback_reason = "too many instructions (>{}, limit {})".format(
                    MAX_FUNC_INSN_COUNT, MAX_FUNC_INSN_COUNT)

        if fallback_reason is None:
            mark_processing(self.export_dir, func_ea)
            decompile_start = time.time()
            try:
                dec_obj = _decompile_safe(func_ea, self._decompile_flags)

                if dec_obj is None:
                    fallback_reason = "decompile returned None"
                else:
                    dec_str = str(dec_obj)
                    dec_obj = None
                    if dec_str and dec_str.strip():
                        output_body = dec_str
                        export_type = "decompile"
                    else:
                        fallback_reason = "empty decompilation result"
            except ida_hexrays.DecompilationFailure as e:
                fallback_reason = "decompilation failure: {}".format(str(e))
            except Exception as e:
                fallback_reason = "unexpected error: {}".format(str(e))
            finally:
                dec_obj = None
            clear_processing(self.export_dir)

            # 反编译超时检测：超时的函数自动加入黑名单，下次跳过
            decompile_elapsed = time.time() - decompile_start
            if decompile_elapsed > DECOMPILE_TIME_LIMIT:
                _add_to_blacklist(self.export_dir, func_ea)
                logger.warning("Decompile timeout (%.1fs) for %s @ %s, added to blacklist",
                               decompile_elapsed, func_name, hex(func_ea))

        if output_body is None:
            output_body, disasm_error = generate_function_disassembly(func_ea)
            if output_body is None:
                combined = fallback_reason or "unknown"
                if disasm_error:
                    combined += "; disasm fallback failed: " + disasm_error
                self.failed_funcs.append((func_ea, func_name, combined))
                self.processed_addrs.add(func_ea)
                return
            export_type = "disassembly-fallback"

        callers = get_callers(func_ea)
        callees = get_callees(func_ea)

        # 提交文件写入到 I/O 线程池（纯文件 I/O，不调用 IDA API）
        job_args = (func_ea, func_name, output_body, callers, callees, export_type, fallback_reason)
        export_dir = self.export_dir

        def _write(args):
            ea, name, body, calrs, callrs, etype, freason = args
            lines = build_function_output_lines(ea, name, etype, calrs, callrs, body,
                                                fallback_reason=freason)
            path = get_function_output_path(export_dir, ea, etype)
            try:
                with open(path, 'w', encoding='utf-8') as f:
                    f.write('\n'.join(lines))
                return True, get_function_output_relative_path(ea, etype), calrs, callrs, etype, freason, None
            except IOError as e:
                return False, get_function_output_relative_path(ea, etype), calrs, callrs, etype, freason, str(e)

        future = self.io_executor.submit(_write, job_args)
        self.pending_futures.append((future, func_ea, func_name, callers, callees, export_type, fallback_reason))

    # ------------------------------------------------------------------
    # I/O 结果收集
    # ------------------------------------------------------------------

    def _collect_done_futures(self):
        """收集已完成的写入 future（非阻塞）。"""
        still_pending = []
        for item in self.pending_futures:
            future, func_ea, func_name, callers, callees, export_type, fallback_reason = item
            if not future.done():
                still_pending.append(item)
                continue
            self._record_future_result(future, func_ea, func_name, callers, callees, export_type, fallback_reason)
        self.pending_futures = still_pending

    def _flush_all_pending(self, wait=True):
        """等待所有挂起 future 完成并收集结果。"""
        for item in self.pending_futures:
            future, func_ea, func_name, callers, callees, export_type, fallback_reason = item
            try:
                if wait:
                    future.result(timeout=60)
            except Exception:
                pass
            if future.done():
                self._record_future_result(future, func_ea, func_name, callers, callees, export_type, fallback_reason)
        self.pending_futures = [item for item in self.pending_futures if not item[0].done()]

    def _record_future_result(self, future, func_ea, func_name, callers, callees, export_type, fallback_reason):
        try:
            success, out_fn, r_callers, r_callees, r_etype, r_freason, error = future.result(timeout=0)
        except Exception as e:
            self.failed_funcs.append((func_ea, func_name, "IO error: {}".format(str(e))))
            self.processed_addrs.add(func_ea)
            return

        if success:
            func_info = {
                'address': func_ea, 'name': func_name, 'filename': out_fn,
                'export_type': r_etype, 'callers': r_callers, 'callees': r_callees,
            }
            if r_freason:
                func_info['fallback_reason'] = r_freason
            self.function_index.append(func_info)
            self.addr_to_info[func_ea] = func_info
            if r_etype == "disassembly-fallback":
                self.fallback_funcs.append((func_ea, func_name,
                                            r_freason or "decompilation failed", out_fn))
            self.exported_funcs += 1
            self.processed_addrs.add(func_ea)
        else:
            self.failed_funcs.append((func_ea, func_name, "IO error: {}".format(error)))
            self.processed_addrs.add(func_ea)

    # ------------------------------------------------------------------
    # 完成和日志
    # ------------------------------------------------------------------

    def _finish(self, cancelled, show_dialog=True):
        """等待 I/O 完成，写日志。"""
        global _active_export_job

        # 等待所有 I/O 完成
        if self.io_executor is not None:
            self._flush_all_pending(wait=True)
            self.io_executor.shutdown(wait=True)

        clear_processing(self.export_dir)
        save_progress(self.export_dir, self.processed_addrs,
                      self.fallback_funcs, self.failed_funcs, self.skipped_funcs)

        if cancelled:
            logger.info("Export was cancelled by user")

        logger.info("Decompilation Summary:")
        logger.info("  Total functions   : %d", self.total_funcs)
        logger.info("  Exported          : %d", self.exported_funcs)
        logger.info("  Fallback (disasm) : %d", len(self.fallback_funcs))
        logger.info("  Skipped           : %d", len(self.skipped_funcs))
        logger.info("  Failed            : %d", len(self.failed_funcs))

        self._write_logs()
        enable_undo()

        # 清理全局引用
        _active_export_job = None

    def _write_logs(self):
        ed = self.export_dir
        if self.fallback_funcs:
            with open(os.path.join(ed, "disassembly_fallback.txt"), 'w', encoding='utf-8') as f:
                f.write("# Fallback to disassembly for {} functions\n".format(len(self.fallback_funcs)))
                f.write("# Format: address | function_name | reason | output_file\n")
                f.write("#" + "=" * 80 + "\n\n")
                for addr, name, reason, out_fn in self.fallback_funcs:
                    f.write("{} | {} | {} | {}\n".format(hex(addr), name, reason, out_fn))
            logger.info("  Fallback list: disassembly_fallback.txt")

        if self.failed_funcs:
            with open(os.path.join(ed, "decompile_failed.txt"), 'w', encoding='utf-8') as f:
                f.write("# Failed to decompile {} functions\n".format(len(self.failed_funcs)))
                f.write("# Format: address | function_name | reason\n")
                f.write("#" + "=" * 80 + "\n\n")
                for addr, name, reason in self.failed_funcs:
                    f.write("{} | {} | {}\n".format(hex(addr), name, reason))
            logger.info("  Failed list: decompile_failed.txt")

        if self.skipped_funcs:
            with open(os.path.join(ed, "decompile_skipped.txt"), 'w', encoding='utf-8') as f:
                f.write("# Skipped {} functions\n".format(len(self.skipped_funcs)))
                f.write("# Format: address | function_name | reason\n")
                f.write("#" + "=" * 80 + "\n\n")
                for addr, name, reason in self.skipped_funcs:
                    f.write("{} | {} | {}\n".format(hex(addr), name, reason))
            logger.info("  Skipped list: decompile_skipped.txt")

        if self.function_index:
            index_path = os.path.join(ed, "function_index.txt")
            with open(index_path, 'w', encoding='utf-8') as f:
                f.write("# Function Index\n")
                f.write("# Total exported: {}\n".format(len(self.function_index)))
                f.write("#" + "=" * 80 + "\n\n")
                for fi in self.function_index:
                    f.write("=" * 80 + "\n")
                    f.write("Function: {}\n".format(fi['name']))
                    f.write("Address: {}\n".format(hex(fi['address'])))
                    f.write("File: {}\n".format(fi['filename']))
                    f.write("Type: {}\n".format(fi['export_type']))
                    if 'fallback_reason' in fi:
                        f.write("Fallback reason: {}\n".format(fi['fallback_reason']))
                    f.write("\n")
                    if fi['callers']:
                        f.write("Called by ({}):\n".format(len(fi['callers'])))
                        for ca in fi['callers']:
                            if ca in self.addr_to_info:
                                ci = self.addr_to_info[ca]
                                f.write("  - {} ({}) -> {}\n".format(hex(ca), ci['name'], ci['filename']))
                            else:
                                f.write("  - {}\n".format(hex(ca)))
                    else:
                        f.write("Called by: none\n")
                    f.write("\n")
                    if fi['callees']:
                        f.write("Calls ({}):\n".format(len(fi['callees'])))
                        for ce in fi['callees']:
                            if ce in self.addr_to_info:
                                ci = self.addr_to_info[ce]
                                f.write("  - {} ({}) -> {}\n".format(hex(ce), ci['name'], ci['filename']))
                            else:
                                f.write("  - {}\n".format(hex(ce)))
                    else:
                        f.write("Calls: none\n")
                    f.write("\n")
            logger.info("  Function index: function_index.txt")


def export_decompiled_functions_sync(export_dir, skip_existing=True, force_reexport=False):
    """阻塞式导出函数，用于批处理模式。"""
    ensure_dir(os.path.join(export_dir, "decompile"))
    ensure_dir(os.path.join(export_dir, "disassembly"))

    job = _FuncExportJob(
        export_dir=export_dir,
        skip_existing=skip_existing,
        force_reexport=force_reexport,
    )
    job.run_blocking(show_dialog=False)


def export_strings(export_dir):
    """导出所有字符串"""
    strings_path = os.path.join(export_dir, "strings.txt")

    string_count = 0
    BATCH_SIZE = 500  # 每500个字符串清理一次

    with open(strings_path, 'w', encoding='utf-8') as f:
        f.write("# Strings exported from IDA\n")
        f.write("# Format: address | length | type | string\n")
        f.write("#" + "=" * 80 + "\n\n")

        for idx, s in enumerate(idautils.Strings()):
            try:
                string_content = str(s)
                str_type = "ASCII"
                if s.strtype == ida_nalt.STRTYPE_C_16:
                    str_type = "UTF-16"
                elif s.strtype == ida_nalt.STRTYPE_C_32:
                    str_type = "UTF-32"

                f.write("{} | {} | {} | {}\n".format(
                    hex(s.ea),
                    s.length,
                    str_type,
                    string_content.replace('\n', '\\n').replace('\r', '\\r')
                ))
                string_count += 1

                # 定期清理撤销缓冲区
                if (idx + 1) % BATCH_SIZE == 0:
                    clear_undo_buffer()

            except Exception as e:
                continue

    logger.info("Strings Summary:")
    logger.info("  Total strings exported: %d", string_count)


def export_imports(export_dir):
    """导出导入表"""
    imports_path = os.path.join(export_dir, "imports.txt")

    import_count = 0
    with open(imports_path, 'w', encoding='utf-8') as f:
        f.write("# Imports\n")
        f.write("# Format: func-addr:func-name\n")
        f.write("#" + "=" * 60 + "\n\n")

        nimps = ida_nalt.get_import_module_qty()
        for i in range(nimps):
            module_name = ida_nalt.get_import_module_name(i)

            def imp_cb(ea, name, ordinal):
                nonlocal import_count
                if name:
                    f.write("{}:{}\n".format(hex(ea), name))
                else:
                    f.write("{}:ordinal_{}\n".format(hex(ea), ordinal))
                import_count += 1
                return True

            ida_nalt.enum_import_names(i, imp_cb)

    logger.info("Imports Summary:")
    logger.info("  Total imports exported: %d", import_count)


def export_exports(export_dir):
    """导出导出表"""
    exports_path = os.path.join(export_dir, "exports.txt")

    export_count = 0
    with open(exports_path, 'w', encoding='utf-8') as f:
        f.write("# Exports\n")
        f.write("# Format: func-addr:func-name\n")
        f.write("#" + "=" * 60 + "\n\n")

        for i in range(ida_entry.get_entry_qty()):
            ordinal = ida_entry.get_entry_ordinal(i)
            ea = ida_entry.get_entry(ordinal)
            name = ida_entry.get_entry_name(ordinal)

            if name:
                f.write("{}:{}\n".format(hex(ea), name))
            else:
                f.write("{}:ordinal_{}\n".format(hex(ea), ordinal))
            export_count += 1

    logger.info("Exports Summary:")
    logger.info("  Total exports exported: %d", export_count)


def export_memory(export_dir):
    """导出内存数据，按 1MB 分割，hexdump 格式"""
    memory_dir = os.path.join(export_dir, "memory")
    ensure_dir(memory_dir)

    CHUNK_SIZE = 1 * 1024 * 1024  # 1MB
    BYTES_PER_LINE = 16

    total_bytes = 0
    file_count = 0

    for seg_idx in range(ida_segment.get_segm_qty()):
        seg = ida_segment.getnseg(seg_idx)
        if seg is None:
            continue

        seg_start = seg.start_ea
        seg_end = seg.end_ea
        seg_name = ida_segment.get_segm_name(seg)

        logger.info("Processing segment: %s (%s - %s)", seg_name, hex(seg_start), hex(seg_end))

        current_addr = seg_start
        while current_addr < seg_end:
            chunk_end = min(current_addr + CHUNK_SIZE, seg_end)

            filename = "{:08X}--{:08X}.txt".format(current_addr, chunk_end)
            filepath = os.path.join(memory_dir, filename)

            # 跳过已存在的文件
            if os.path.exists(filepath):
                file_count += 1
                current_addr = chunk_end
                total_bytes += (chunk_end - current_addr)
                continue

            with open(filepath, 'w', encoding='utf-8') as f:
                f.write("# Memory dump: {} - {}\n".format(hex(current_addr), hex(chunk_end)))
                f.write("# Segment: {}\n".format(seg_name))
                f.write("#" + "=" * 76 + "\n\n")
                f.write("# Address        | Hex Bytes                                       | ASCII\n")
                f.write("#" + "-" * 76 + "\n")

                addr = current_addr
                while addr < chunk_end:
                    line_size = min(BYTES_PER_LINE, chunk_end - addr)
                    raw = ida_bytes.get_bytes(addr, line_size)
                    if not raw:
                        addr += BYTES_PER_LINE
                        continue

                    line_bytes = bytearray(raw)
                    if len(line_bytes) < BYTES_PER_LINE:
                        line_bytes.extend(b'\x00' * (BYTES_PER_LINE - len(line_bytes)))

                    # 构建十六进制部分（批量，避免逐字符拼接）
                    hex_parts = []
                    for i in range(BYTES_PER_LINE):
                        hex_parts.append("{:02X}".format(line_bytes[i]))
                        if i == 7:
                            hex_parts.append("")
                    hex_str = " ".join(hex_parts[:8]) + "  " + " ".join(hex_parts[9:])
                    if line_size < BYTES_PER_LINE:
                        hex_str = hex_str[:line_size * 3] + "   " * (BYTES_PER_LINE - line_size)

                    # 构建 ASCII 部分
                    ascii_part = ''.join(
                        chr(b) if 0x20 <= b <= 0x7E else '.'
                        for b in line_bytes[:line_size]
                    )

                    f.write("{:016X} | {} | {}\n".format(addr, hex_str.ljust(49), ascii_part))

                    addr += BYTES_PER_LINE
                    total_bytes += line_size

            file_count += 1
            current_addr = chunk_end

            # 每处理完一个chunk清理一次撤销缓冲区
            clear_undo_buffer()

    logger.info("Memory Export Summary:")
    logger.info("  Total bytes exported: %d (%.2f MB)", total_bytes, total_bytes / (1024 * 1024))
    logger.info("  Files created: %d", file_count)


def _ptr_export_get_ptr_size():
    """获取当前数据库的指针大小"""
    return 8 if ida_ida.inf_is_64bit() else 4


def _ptr_export_read_pointer(ea, ptr_size):
    """读取指针值"""
    return ida_bytes.get_qword(ea) if ptr_size == 8 else ida_bytes.get_dword(ea)


def _ptr_export_get_segment_name(ea):
    """获取地址所在段名"""
    seg = ida_segment.getseg(ea)
    if not seg:
        return "unknown"
    name = ida_segment.get_segm_name(seg)
    return name if name else "unknown"


def _ptr_export_is_valid_target(target_ea):
    """判断目标地址是否落在有效段内"""
    if target_ea in (0, ida_idaapi.BADADDR):
        return False
    return ida_segment.getseg(target_ea) is not None


def _ptr_export_safe_text(value):
    """将文本压成单行，便于写入导出文件"""
    if value is None:
        return ""
    if isinstance(value, bytes):
        try:
            value = value.decode("utf-8", errors="replace")
        except Exception:
            value = repr(value)
    else:
        value = str(value)

    value = value.replace("\r", " ").replace("\n", " ").replace("|", "/").strip()
    if len(value) > 80:
        value = value[:77] + "..."
    return value


def _ptr_export_get_target_name(target_ea):
    """获取目标符号名"""
    name = ida_name.get_name(target_ea)
    if not name:
        func = ida_funcs.get_func(target_ea)
        if func:
            name = ida_funcs.get_func_name(func.start_ea)
    if not name:
        name = "unknown"
    return _ptr_export_safe_text(name)


def _ptr_export_try_get_string_preview(target_ea):
    """尝试提取字符串预览"""
    try:
        flags = ida_bytes.get_full_flags(target_ea)
        if not ida_bytes.is_strlit(flags):
            return ""
    except Exception:
        return ""

    try:
        strtype = ida_nalt.get_str_type(target_ea)
    except Exception:
        strtype = ida_nalt.STRTYPE_C

    try:
        raw = ida_bytes.get_strlit_contents(target_ea, -1, strtype)
    except Exception:
        raw = None

    preview = _ptr_export_safe_text(raw)
    if preview:
        return '"{}"'.format(preview)
    return "string_literal"


def _ptr_export_is_import_target(target_ea, target_name):
    """启发式判断是否为导入项/IAT"""
    seg_name = _ptr_export_get_segment_name(target_ea).lower()
    name_l = (target_name or "").lower()

    if name_l.startswith("__imp_") or name_l.startswith("imp_"):
        return True

    import_like_segments = {
        "extern", ".idata", "idata", ".idata$2", ".idata$4", ".idata$5", ".idata$6",
        ".got", "got", ".got.plt", "got.plt", "__la_symbol_ptr", "__nl_symbol_ptr"
    }
    return seg_name in import_like_segments


def _ptr_export_classify_target(target_ea):
    """返回 (target_name, target_type, target_detail)"""
    target_name = _ptr_export_get_target_name(target_ea)

    try:
        flags = ida_bytes.get_full_flags(target_ea)
    except Exception:
        flags = 0

    if _ptr_export_is_import_target(target_ea, target_name):
        return target_name, "import_pointer", "import_entry"

    try:
        if ida_bytes.is_strlit(flags):
            return target_name, "string_pointer", _ptr_export_try_get_string_preview(target_ea)
    except Exception:
        pass

    try:
        func = ida_funcs.get_func(target_ea)
    except Exception:
        func = None

    if func:
        if func.start_ea == target_ea:
            return target_name, "function_pointer", "function_start"
        func_name = _ptr_export_get_target_name(func.start_ea)
        return target_name, "code_pointer", "inside_{}".format(func_name)

    try:
        if ida_bytes.is_code(flags):
            return target_name, "code_pointer", "instruction"
    except Exception:
        pass

    try:
        if ida_bytes.is_struct(flags):
            return target_name, "struct_pointer", "struct_data"
    except Exception:
        pass

    try:
        if ida_bytes.is_data(flags):
            return target_name, "data_pointer", "data_item_size={}".format(ida_bytes.get_item_size(target_ea))
    except Exception:
        pass

    return target_name, "unknown_pointer", ""


def _ptr_export_add_record(records, seen, source_ea, target_ea):
    """去重后加入一条记录"""
    key = (source_ea, target_ea)
    if key in seen:
        return
    seen.add(key)

    target_name, target_type, target_detail = _ptr_export_classify_target(target_ea)
    records.append({
        "source_addr": source_ea,
        "source_seg": _ptr_export_get_segment_name(source_ea),
        "points_to": target_ea,
        "target_name": target_name,
        "target_type": target_type,
        "target_detail": target_detail,
    })


def _ptr_export_collect_data_xrefs(records, seen):
    """收集所有代码头/数据头上的 data xref"""
    total = 0

    for seg_idx in range(ida_segment.get_segm_qty()):
        seg = ida_segment.getnseg(seg_idx)
        if not seg:
            continue

        for head in idautils.Heads(seg.start_ea, seg.end_ea):
            try:
                flags = ida_bytes.get_full_flags(head)
            except Exception:
                continue

            if not ida_bytes.is_head(flags):
                continue
            if not (ida_bytes.is_code(flags) or ida_bytes.is_data(flags)):
                continue

            try:
                target = ida_xref.get_first_dref_from(head)
            except Exception:
                target = ida_idaapi.BADADDR

            while target != ida_idaapi.BADADDR:
                if _ptr_export_is_valid_target(target):
                    _ptr_export_add_record(records, seen, head, target)
                    total += 1
                try:
                    target = ida_xref.get_next_dref_from(head, target)
                except Exception:
                    break

    return total


def _ptr_export_collect_raw_pointers(records, seen, ptr_size):
    """扫描常见数据段中的裸指针，补齐未建立 xref 的项"""
    total = 0

    for seg_ea in idautils.Segments():
        seg = ida_segment.getseg(seg_ea)
        if not seg:
            continue
        seg_name = ida_segment.get_segm_name(seg)
        seg_start = seg.start_ea
        seg_end = seg.end_ea

        if not seg_name or not (
                seg_name.startswith(".data") or seg_name.startswith(".rdata") or seg_name.startswith("data")):
            continue

        logger.info("Scanning segment: %s (%X - %X)", seg_name, seg_start, seg_end)

        for head in idautils.Heads(seg_start, seg_end):
            try:
                flags = ida_bytes.get_full_flags(head)
            except Exception:
                continue

            if not ida_bytes.is_head(flags):
                continue
            if not ida_bytes.is_data(flags):
                continue

            try:
                item_size = ida_bytes.get_item_size(head)
            except Exception:
                item_size = 0

            if item_size < ptr_size:
                continue

            slot_count = item_size // ptr_size
            if slot_count <= 0:
                continue

            for i in range(slot_count):
                slot_ea = head + i * ptr_size
                try:
                    target = _ptr_export_read_pointer(slot_ea, ptr_size)
                except Exception:
                    continue

                if _ptr_export_is_valid_target(target):
                    _ptr_export_add_record(records, seen, slot_ea, target)
                    total += 1

    return total


def export_pointers(export_dir):
    """导出指针引用，保留原有导出目录模式"""
    output_path = os.path.join(export_dir, "pointers.txt")
    ptr_size = _ptr_export_get_ptr_size()
    records = []
    seen = set()

    logger.info("Starting pointer scan. Pointer size: %d bytes", ptr_size)

    dref_hits = _ptr_export_collect_data_xrefs(records, seen)
    raw_hits = _ptr_export_collect_raw_pointers(records, seen, ptr_size)

    records.sort(key=lambda item: (
        item["source_addr"],
        item["points_to"],
        item["source_seg"],
        item["target_name"],
        item["target_type"],
        item["target_detail"],
    ))

    if records:
        try:
            with open(output_path, 'w', encoding='utf-8') as f:
                f.write("# Total Pointers Found: {}\n".format(len(records)))
                f.write(
                    "# Format: Source_Address | Segment | Points_To_Address | Target_Name | Target_Type | Target_Detail\n")
                f.write("# Pointer size: {}\n".format(ptr_size))
                f.write("# Data xref hits: {}\n".format(dref_hits))
                f.write("# Raw pointer hits: {}\n".format(raw_hits))
                f.write("-" * 120 + "\n")
                for p in records:
                    f.write("{:X} | {} | {:X} | {} | {} | {}\n".format(
                        p["source_addr"],
                        p["source_seg"],
                        p["points_to"],
                        p["target_name"],
                        p["target_type"],
                        p["target_detail"]
                    ))
            logger.info("Pointers exported to: %s", output_path)
            logger.info("Pointers Summary:")
            logger.info("  Data xref hits: %d", dref_hits)
            logger.info("  Raw pointer hits: %d", raw_hits)
            logger.info("  Unique pointer references exported: %d", len(records))
        except Exception as e:
            logger.error("Failed to write pointers: %s", str(e))
    else:
        logger.info("No pointers found or no data segments scanned.")




def do_export_sync(export_dir=None, skip_auto_analysis=False, worker_count=None, force_reexport=False):
    """同步阻塞导出，适用于 `idat -A -S...` 批处理模式。"""
    global WORKER_COUNT

    if worker_count is not None:
        WORKER_COUNT = max(1, worker_count)

    logger.info("=" * 60)
    logger.info("IDA Export for AI Analysis (blocking batch mode)")
    logger.info("=" * 60)
    logger.info("Using %d worker threads for parallel I/O", WORKER_COUNT)

    clear_undo_buffer()
    disable_undo()

    try:
        if export_dir is None:
            export_dir = get_default_export_dir()

        ensure_dir(export_dir)
        logger.info("Export directory: %s", export_dir)

        if not skip_auto_analysis:
            logger.info("Waiting for auto-analysis to complete...")
            ida_auto.auto_wait()
            logger.info("Auto-analysis completed")

        if ida_hexrays is None:
            logger.warning("ida_hexrays module not available, decompilation will fall back to disassembly")
        else:
            try:
                if ida_hexrays.init_hexrays_plugin():
                    logger.info("Hex-Rays decompiler initialized")
                else:
                    logger.warning("Hex-Rays decompiler not available, decompilation will fall back to disassembly")
            except Exception as e:
                logger.warning("Failed to initialize Hex-Rays: %s", str(e))

        export_strings(export_dir)
        export_imports(export_dir)
        export_exports(export_dir)
        export_pointers(export_dir)
        export_memory(export_dir)
        export_decompiled_functions_sync(export_dir, skip_existing=True, force_reexport=force_reexport)

        logger.info("Blocking export completed: %s", export_dir)
    finally:
        enable_undo()




# ============================================================================
# Standalone Script Entry Point — run via: idat -A -SINP.py <binary>
# ============================================================================

if __name__ == "__main__":
    import idc as _idc

    # Parse arguments from IDC ARGV
    # ARGV[0] = script path, ARGV[1] = export_dir (optional), ARGV[2] = skip_analysis (optional, "1"=skip)
    argc = int(_idc.eval_idc("ARGV.count"))
    export_dir = None
    skip_analysis = False
    force_reexport = False

    if argc >= 2:
        export_dir = _idc.eval_idc("ARGV[1]")
    if argc >= 3:
        skip_analysis = (_idc.eval_idc("ARGV[2]") == "1")
    if argc >= 4:
        force_reexport = (_idc.eval_idc("ARGV[3]") == "1")

    do_export_sync(export_dir, skip_auto_analysis=skip_analysis, force_reexport=force_reexport)

    if argc >= 2:
        ida_pro.qexit(0)
