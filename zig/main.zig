// nginx main 格式日志统计, 支持 macOS / Linux。
// 线程各自解析完整的行, 缓存常见字段。请求按哈希分片汇总次数和流量。
// 整文件模式保留 mmap 切片, 复用输入缓冲区前只复制不同的键。

const std = @import("std");
const builtin = @import("builtin");

const ca = std.heap.c_allocator;
const STDOUT: c_int = 1;
const STDERR: c_int = 2;

inline fn sysRead(fd: c_int, buf: []u8) usize {
    const n = std.c.read(fd, buf.ptr, buf.len);
    if (n <= 0) return 0;
    return @intCast(n);
}

inline fn sysWrite(fd: c_int, buf: []const u8) void {
    var off: usize = 0;
    while (off < buf.len) {
        const n = std.c.write(fd, buf.ptr + off, buf.len - off);
        if (n <= 0) return;
        off += @intCast(n);
    }
}

// ==================== 键的哈希与比较 ====================

inline fn readU64(p: [*]const u8) u64 {
    return std.mem.readInt(u64, @as(*const [8]u8, @ptrCast(p)), .little);
}

inline fn hashKey(s: []const u8) u32 {
    if (s.len >= 8 and s.len <= 16) {
        const a = readU64(s.ptr);
        const b = readU64(s.ptr + s.len - 8);
        return @truncate(((a *% 0xa0761d6478bd642f) ^ (b *% 0xe7037ed1a0b428db)) >> 32);
    }
    return @truncate(@call(.always_inline, std.hash.Wyhash.hash, .{ 0, s }));
}

// ==================== 哈希表 ====================

const Slot = struct {
    key_ptr: ?[*]const u8 = null,
    hcode: u32 = 0,
    key_len: u32 = 0,
    value: u64 = 0,
    value2: u64 = 0, // 请求的累计发送字节
};

inline fn slotKey(s: Slot) []const u8 {
    return s.key_ptr.?[0..s.key_len];
}

// 短字段常见于 IP、日期等。首尾两次读取即可比较 8..16 字节。
inline fn equal(a: []const u8, b: []const u8) bool {
    if (a.len != b.len) return false;
    if (b.len >= 8 and b.len <= 16) {
        return ((readU64(a.ptr) ^ readU64(b.ptr)) |
            (readU64(a.ptr + a.len - 8) ^ readU64(b.ptr + a.len - 8))) == 0;
    }
    if (b.len > 16 and b.len <= 32) {
        const x = @as(Bytes, a[0..16].*) ^ @as(Bytes, b[0..16].*);
        const y = @as(Bytes, a[a.len - 16 ..][0..16].*) ^ @as(Bytes, b[b.len - 16 ..][0..16].*);
        return !@reduce(.Or, (x | y) != @as(Bytes, @splat(0)));
    }
    if (b.len > 32) {
        var i: usize = 0;
        const V = @Vector(32, u8);
        while (i + 32 < a.len) : (i += 32) {
            if (@reduce(.Or, @as(V, a[i..][0..32].*) != @as(V, b[i..][0..32].*))) return false;
        }
        const j = a.len - 32;
        return !@reduce(.Or, @as(V, a[j..][0..32].*) != @as(V, b[j..][0..32].*));
    }
    return std.mem.eql(u8, a, b);
}

const Table = struct {
    arr: []Slot = &.{},
    count: usize = 0,
    // 按位遍历非空槽, 扩容、合并、排名都不必逐槽判断。
    used: []u64 = &.{},

    fn zeroSlots(cap: usize) []Slot {
        const raw = std.c.calloc(cap, @sizeOf(Slot)) orelse @panic("out of memory");
        return @as([*]Slot, @ptrCast(@alignCast(raw)))[0..cap];
    }

    fn init(cap: usize) Table {
        const bits = ca.alloc(u64, cap / 64) catch @panic("out of memory");
        @memset(bits, 0);
        return .{ .arr = zeroSlots(cap), .used = bits };
    }

    fn deinit(self: *Table) void {
        ca.free(self.arr);
        ca.free(self.used);
        self.* = .{};
    }

    const Iterator = struct {
        table: *const Table,
        word: usize = 0,
        bits: u64 = 0,

        inline fn next(it: *Iterator) ?*const Slot {
            while (it.bits == 0) {
                if (it.word == it.table.used.len) return null;
                it.bits = it.table.used[it.word];
                it.word += 1;
            }
            const i = (it.word - 1) * 64 + @ctz(it.bits);
            it.bits &= it.bits - 1;
            return &it.table.arr[i];
        }
    };

    fn iterator(self: *const Table) Iterator {
        return .{ .table = self };
    }

    fn ensureCap(self: *Table, need: usize) void {
        if (need == 0) return;
        var cap = @max(self.arr.len, 64);
        while (cap * 4 < need * 5) cap *= 2;
        if (cap == self.arr.len) return;
        var dst = Table.init(cap);
        var it = self.iterator();
        while (it.next()) |s| {
            var h = s.hcode & (cap - 1);
            while (dst.arr[h].key_ptr != null) h = (h + 1) & (cap - 1);
            dst.add(h, s.*);
        }
        self.deinit();
        self.* = dst;
    }

    inline fn add(self: *Table, i: usize, slot: Slot) void {
        self.arr[i] = slot;
        self.used[i / 64] |= @as(u64, 1) << @truncate(i);
        self.count += 1;
    }

    // 仅在新建槽位且输入即将被回收时复制键。
    inline fn insert(self: *Table, key: []const u8, hc: u32, n: u64, bytes: u64, arena: ?*KeyArena) *Slot {
        const mask = self.arr.len - 1;
        var h = hc & mask;
        while (self.arr[h].key_ptr != null) : (h = (h + 1) & mask) {
            const s = &self.arr[h];
            if (s.hcode == hc and equal(slotKey(s.*), key)) {
                s.value += n;
                s.value2 += bytes;
                return s;
            }
        }
        self.add(h, .{
            .key_ptr = if (arena) |a| a.intern(key) else key.ptr,
            .key_len = @intCast(key.len),
            .hcode = hc,
            .value = n,
            .value2 = bytes,
        });
        return &self.arr[h];
    }

    inline fn put(self: *Table, key: []const u8, hc: u32, arena: ?*KeyArena) *Slot {
        if (self.arr.len * 4 < (self.count + 1) * 5) {
            @branchHint(.unlikely);
            self.ensureCap(self.count + 1);
        }
        return self.insert(key, hc, 1, 0, arena);
    }
};

// ==================== 数字格式化 ====================

// 将 v 的十进制写入 tb[20-n..20], 返回 n
fn u64ToBuf(v: u64, tb: *[20]u8) usize {
    if (v == 0) {
        tb[19] = '0';
        return 1;
    }
    var x = v;
    var n: usize = 0;
    while (x > 0) {
        n += 1;
        tb[20 - n] = '0' + @as(u8, @intCast(x % 10));
        x /= 10;
    }
    return n;
}

// ==================== 行解析 ====================

const Fields = struct {
    remote_addr: []const u8 = &.{},
    remote_user: []const u8 = &.{},
    time_local: []const u8 = &.{},
    request_line: []const u8 = &.{},
    status_code: []const u8 = &.{},
    referer: []const u8 = &.{},
    ua: []const u8 = &.{},
    xff: []const u8 = &.{},
    body_bytes: u64 = 0,
};

inline fn skipSpaces(line: []const u8, i: *usize) void {
    const n = line.len;
    while (i.* < n and line[i.*] == ' ') i.* += 1;
}

inline fn readUntilSpace(line: []const u8, i: *usize) ?[]const u8 {
    skipSpaces(line, i);
    const start = i.*;
    const n = line.len;
    while (i.* < n and line[i.*] != ' ') i.* += 1;
    if (i.* == start) return null;
    return line[start..i.*];
}

inline fn readWrap(line: []const u8, i: *usize, left: u8, right: u8) ?[]const u8 {
    skipSpaces(line, i);
    if (i.* >= line.len or line[i.*] != left) return null;
    i.* += 1;
    const start = i.*;
    const j = std.mem.findScalarPos(u8, line, i.*, right) orelse return null;
    i.* = j + 1;
    return line[start..j];
}

fn parseDigits(s: []const u8) u64 {
    var v: u64 = 0;
    for (s) |c| {
        if (c < '0' or c > '9') break;
        v = v *% 10 +% (c - '0');
    }
    return v;
}

// 解析一行 (不含结尾换行), 成功返回 true 并填充 f
fn parseLine(line: []const u8, f: *Fields) bool {
    var i: usize = 0;
    const n = line.len;

    f.remote_addr = readUntilSpace(line, &i) orelse return false;

    // remote_user: 跳过前导 '-' (nginx 固定的 ident 字段), 再读取
    skipSpaces(line, &i);
    while (i < n and line[i] == '-') i += 1;
    f.remote_user = readUntilSpace(line, &i) orelse return false;

    f.time_local = readWrap(line, &i, '[', ']') orelse return false;
    f.request_line = readWrap(line, &i, '"', '"') orelse return false;

    f.status_code = readUntilSpace(line, &i) orelse return false;
    if (f.status_code.len != 3) return false;

    const bytes = readUntilSpace(line, &i) orelse return false;
    f.body_bytes = parseDigits(bytes);

    f.referer = readWrap(line, &i, '"', '"') orelse return false;
    f.ua = readWrap(line, &i, '"', '"') orelse return false;
    f.xff = readWrap(line, &i, '"', '"') orelse return false;
    return true;
}

// ==================== 工作区 ====================

const F_REMOTE_ADDR = 0;
const F_REMOTE_USER = 1;
const F_TIME_LOCAL = 2;
const F_STATUS = 3;
const F_REFERER = 4;
const F_UA = 5;
const F_XFF = 6;
const NFIELDS = 7;

// 高频请求与流量共用一张表。按哈希高位分片, 合并时各片可由不同线程独立处理。
const SHARD_BITS = 6;
const SHARDS = 1 << SHARD_BITS;
const NSTATUS = 1000;
const NTABLES = NFIELDS + NSTATUS;

const Requests = struct {
    // 每个哈希位置缓存一个完整键。碰撞时先写入对应分片, 合并时仍比较原始键。
    cache: []Slot = &.{},
    shards: [SHARDS]std.ArrayList(Slot) = @splat(.empty),

    inline fn push(self: *Requests, slot: Slot) void {
        self.shards[slot.hcode >> (32 - SHARD_BITS)].append(ca, slot) catch @panic("out of memory");
    }

    inline fn record(self: *Requests, key: []const u8, h: u32, bytes: u64) void {
        const s = &self.cache[h & (self.cache.len - 1)];
        if (s.key_ptr != null) {
            if (s.hcode == h and equal(slotKey(s.*), key)) {
                @branchHint(.likely);
                s.value += 1;
                s.value2 += bytes;
                return;
            }
            self.push(s.*);
        }
        s.* = .{ .key_ptr = key.ptr, .hcode = h, .key_len = @intCast(key.len), .value = 1, .value2 = bytes };
    }

    fn flush(self: *Requests) void {
        for (self.cache) |*s| if (s.key_ptr != null) {
            self.push(s.*);
            s.key_ptr = null;
        };
    }
};

const Workspace = struct {
    requests: Requests = .{},
    tables: [NTABLES]Table = @splat(.{}),

    total_lines: u64 = 0,
    total_bytes: u64 = 0,
    arena: KeyArena = .{},
    // 上次命中的指针仅在本表扩容前有效, 本表每次插入都要同步更新。
    last: [NFIELDS]?*Slot = @splat(null),

    // 常见占位符和 200 状态码按窗口累计, 窗口结束时再写入表。
    defaults: [NFIELDS]u64 = @splat(0),

    inline fn put(self: *Workspace, comptime fi: usize, key: []const u8, arena: ?*KeyArena) void {
        if (self.last[fi]) |s| {
            if (equal(slotKey(s.*), key)) {
                @branchHint(.likely);
                s.value += 1;
                return;
            }
        }
        self.last[fi] = self.tables[fi].put(key, hashKey(key), arena);
    }

    inline fn countDefault(self: *Workspace, comptime fi: usize, key: []const u8, arena: ?*KeyArena) void {
        if (key.len == 1 and key[0] == '-') {
            self.defaults[fi] += 1;
        } else {
            self.put(fi, key, arena);
        }
    }

    fn flushDefaults(self: *Workspace) void {
        for (&self.defaults, 0..) |*count, i| {
            if (count.* == 0) continue;
            const key: []const u8 = if (i == F_STATUS) "200" else "-";
            self.tables[i].put(key, hashKey(key), null).value += count.* - 1;
            self.last[i] = null;
            count.* = 0;
        }
    }

    inline fn record(self: *Workspace, f: *const Fields, arena: ?*KeyArena) void {
        const h = hashKey(f.request_line);
        @prefetch(&self.requests.cache[h & (self.requests.cache.len - 1)], .{ .rw = .write, .locality = 3, .cache = .data });
        self.total_lines += 1;
        self.total_bytes += f.body_bytes;
        self.put(F_REMOTE_ADDR, f.remote_addr, arena);
        self.countDefault(F_REMOTE_USER, f.remote_user, arena);
        self.put(F_TIME_LOCAL, f.time_local, arena);
        self.countDefault(F_REFERER, f.referer, arena);
        self.put(F_UA, f.ua, arena);
        self.countDefault(F_XFF, f.xff, arena);

        self.requests.record(f.request_line, h, f.body_bytes);
        if (std.mem.eql(u8, f.status_code, "200")) {
            @branchHint(.likely);
            self.defaults[F_STATUS] += 1;
        } else {
            self.put(F_STATUS, f.status_code, arena);
            const code = parseDigits(f.status_code);
            _ = self.tables[NFIELDS + code].put(f.request_line, h, arena);
        }
    }
};

const Bytes = @Vector(16, u8);

// ARM NEON 可以用一次窄化移位把 16 个比较结果压成 64 位, 每字节对应 4 位。
inline fn firstMatch(m: @Vector(16, bool)) usize {
    if (builtin.cpu.arch == .aarch64) {
        const bytes = @select(u8, m, @as(Bytes, @splat(255)), @as(Bytes, @splat(0)));
        const halves: @Vector(8, u16) = @bitCast(bytes);
        const packed_bits: @Vector(8, u8) = @truncate(halves >> @splat(4));
        return @ctz(@as(u64, @bitCast(packed_bits))) / 4;
    }
    return @ctz(@as(u16, @bitCast(m)));
}

inline fn findEnd(buf: []const u8, start: usize, comptime quote: bool) usize {
    const nl: Bytes = @splat('\n');
    const dq: Bytes = @splat('"');
    var i = start;
    while (i + 64 <= buf.len) : (i += 64) {
        var hits: [4]@Vector(16, bool) = undefined;
        inline for (0..4) |k| {
            const v: Bytes = buf[i + 16 * k ..][0..16].*;
            hits[k] = if (quote) (v == dq) | (v == nl) else v == nl;
        }
        if (builtin.cpu.arch == .aarch64) {
            // 每个字节给出该位置最早匹配的块, 没有匹配返回哨兵值 64。
            const offsets = std.simd.iota(u8, 16);
            const miss: Bytes = @splat(64);
            const second = @select(u8, hits[1], offsets + @as(Bytes, @splat(16)), miss);
            const fourth = @select(u8, hits[3], offsets + @as(Bytes, @splat(48)), miss);
            const x = @select(u8, hits[0], offsets, second);
            const y = @select(u8, hits[2], offsets + @as(Bytes, @splat(32)), fourth);
            const offset = @reduce(.Min, @min(x, y));
            if (offset < 64) return i + offset;
        } else {
            var mask: u64 = 0;
            inline for (0..4) |k| mask |= @as(u64, @as(u16, @bitCast(hits[k]))) << (k * 16);
            if (mask != 0) return i + @ctz(mask);
        }
    }
    while (i < buf.len) : (i += 1) {
        if (buf[i] == '\n' or (quote and buf[i] == '"')) break;
    }
    return i;
}

// 常规 nginx main 日志。任一分隔符不符合时由通用解析器重新解析整行。
inline fn parseCommon(line: []const u8, f: *Fields) ?usize {
    if (line.len < 64) return null;
    const ip = firstMatch(@as(Bytes, line[0..16].*) == @as(Bytes, @splat(' ')));
    if (ip == 0 or ip == 16 or !std.mem.eql(u8, line[ip..][0..6], " - - [")) return null;
    const date = ip + 6;
    const end_date = date + 26;
    if (!std.mem.eql(u8, line[end_date..][0..3], "] \"")) return null;
    const date_bytes = @as(Bytes, line[date..][0..16].*);
    const more = @as(Bytes, line[date + 10 ..][0..16].*);
    const close: Bytes = @splat(']');
    if (@reduce(.Or, (date_bytes == close) | (more == close))) return null;
    const nl: Bytes = @splat('\n');
    const first: Bytes = line[0..16].*;
    const second: Bytes = line[16..32].*;
    if (@reduce(.Or, (first == nl) | (second == nl) | (more == nl))) return null;
    f.remote_addr = line[0..ip];
    f.remote_user = line[ip + 3 ..][0..1];
    f.time_local = line[date..end_date];
    const req = end_date + 3;
    const end_req = findEnd(line, req, true);
    if (end_req + 16 > line.len or line[end_req] != '"' or line[end_req + 1] != ' ' or line[end_req + 5] != ' ') return null;
    f.request_line = line[req..end_req];
    f.status_code = line[end_req + 2 ..][0..3];
    inline for (0..3) |k| if (f.status_code[k] -% '0' > 9) return null;
    var i = end_req + 6;
    var n: u64 = 0;
    while (i < line.len) : (i += 1) {
        const digit = line[i] -% '0';
        if (digit > 9) break;
        n = n *% 10 +% digit;
    }
    if (i == end_req + 6 or i + 2 > line.len or line[i] != ' ' or line[i + 1] != '"') return null;
    f.body_bytes = n;
    i += 2;
    const end_ref = if (i + 2 <= line.len and std.mem.eql(u8, line[i..][0..2], "-\"")) i + 1 else findEnd(line, i, true);
    if (end_ref + 3 > line.len or !std.mem.eql(u8, line[end_ref..][0..3], "\" \"")) return null;
    f.referer = line[i..end_ref];
    i = end_ref + 3;
    const end_ua = findEnd(line, i, true);
    if (end_ua + 3 > line.len or !std.mem.eql(u8, line[end_ua..][0..3], "\" \"")) return null;
    f.ua = line[i..end_ua];
    i = end_ua + 3;
    const end_xff = if (i + 2 <= line.len and std.mem.eql(u8, line[i..][0..2], "-\"")) i + 1 else findEnd(line, i, true);
    if (end_xff == line.len or line[end_xff] != '"') return null;
    f.xff = line[i..end_xff];
    return findEnd(line, end_xff + 1, false);
}

fn processSpan(w: *Workspace, buf: []const u8, arena: ?*KeyArena) void {
    var i: usize = 0;
    var f: Fields = undefined;
    while (i < buf.len) {
        if (parseCommon(buf[i..], &f)) |n| {
            @branchHint(.likely);
            i += n + 1;
        } else {
            const j = findEnd(buf, i, false);
            const line = buf[i..j];
            i = j + 1;
            if (!parseLine(line, &f)) {
                sysWrite(STDERR, line);
                sysWrite(STDERR, "\n");
                continue;
            }
        }
        w.record(&f, arena);
    }
}

// ==================== 输出 ====================

const pad_spaces: [256]u8 = @splat(' ');

const Out = struct {
    buf: [32768]u8 = undefined,
    pos: usize = 0,

    fn flush(self: *Out) void {
        if (self.pos > 0) {
            sysWrite(STDOUT, self.buf[0..self.pos]);
            self.pos = 0;
        }
    }

    fn write(self: *Out, s: []const u8) void {
        if (self.pos + s.len > self.buf.len) self.flush();
        if (s.len > self.buf.len) {
            sysWrite(STDOUT, s);
            return;
        }
        @memcpy(self.buf[self.pos..][0..s.len], s);
        self.pos += s.len;
    }

    fn byte(self: *Out, c: u8) void {
        if (self.pos >= self.buf.len) self.flush();
        self.buf[self.pos] = c;
        self.pos += 1;
    }

    fn pad(self: *Out, k: usize) void {
        var rem = k;
        while (rem > 0) {
            const c = if (rem <= pad_spaces.len) rem else pad_spaces.len;
            self.write(pad_spaces[0..c]);
            rem -= c;
        }
    }

    fn u64d(self: *Out, v: u64) void {
        var tb: [20]u8 = undefined;
        const n = u64ToBuf(v, &tb);
        self.write(tb[20 - n .. 20]);
    }

    // 右对齐数字, 宽度 w (等同 %6d)
    fn numW(self: *Out, v: u64, w: usize) void {
        var tb: [20]u8 = undefined;
        const n = u64ToBuf(v, &tb);
        if (w > n) self.pad(w - n);
        self.write(tb[20 - n .. 20]);
    }

    // 左对齐, 最小宽度 w, 最多 maxc 个字符 (等同 %-N.*s)
    fn field(self: *Out, s: []const u8, w: usize, maxc: usize) void {
        const n = if (s.len <= maxc) s.len else maxc;
        self.write(s[0..n]);
        if (w > n) self.pad(w - n);
    }

    // 浮点数四舍五入到 2 位小数 (与 printf %.2f 的舍入一致, 严格按 f64 精确值进行 half-even)
    fn round2(d: f64) u64 {
        const bits = @as(u64, @bitCast(d));
        const exp = (bits >> 52) & 0x7FF;
        const mant = bits & 0xFFFFFFFFFFFFF;
        const m: u128 = if (exp == 0) mant else (mant | (@as(u64, 1) << 52));
        const e: i32 = if (exp == 0) -1074 else (@as(i32, @intCast(exp)) - 1023 - 52);
        const M: u128 = m * 100;
        if (e >= 0) return @intCast(M << @as(u7, @intCast(e)));
        if (e <= -128) return 0;
        const shift: u7 = @intCast(-e);
        const q = M >> shift;
        const r = M & ((@as(u128, 1) << shift) - 1);
        const half = @as(u128, 1) << (shift - 1);
        if (r > half) return @intCast(q + 1);
        if (r == half) return @intCast(q + (q & 1));
        return @intCast(q);
    }

    // 打印 N/100 的两位小数形式 (N = 值x100)
    fn writeScaled(self: *Out, N: u64) void {
        self.u64d(N / 100);
        self.byte('.');
        const frac = N % 100;
        self.byte('0' + @as(u8, @intCast(frac / 10)));
        self.byte('0' + @as(u8, @intCast(frac % 10)));
    }

    // num/denom*100, 保留两位小数
    fn pct(self: *Out, num: u64, denom: u64) void {
        if (denom == 0) {
            self.write("0.00");
            return;
        }
        const d = @as(f64, @floatFromInt(num)) / @as(f64, @floatFromInt(denom)) * 100.0;
        self.writeScaled(round2(d));
    }

    // (num*100)/denom, 保留两位小数
    fn pctMul100(self: *Out, num: u64, denom: u64) void {
        if (denom == 0) {
            self.write("0.00");
            return;
        }
        const d = @as(f64, @floatFromInt(100 * num)) / @as(f64, @floatFromInt(denom));
        self.writeScaled(round2(d));
    }
};

// 字节数格式化, 写入 buf, 返回长度 (等同 C 版 byteFormat + sprintf %.2f %cB)
fn byteFormatToBuf(buf: *[64]u8, pos: *usize, v: u64) void {
    if (v < 1024) {
        var tb: [20]u8 = undefined;
        const n = u64ToBuf(v, &tb);
        @memcpy(buf.*[pos.* .. pos.* + n], tb[20 - n .. 20]);
        pos.* += n;
        buf.*[pos.*] = ' ';
        pos.* += 1;
        buf.*[pos.*] = 'B';
        pos.* += 1;
        return;
    }
    var n: f64 = @floatFromInt(v);
    const units = "KMGTPEZY";
    var u: usize = 0;
    while (n >= 1024) {
        n /= 1024;
        u += 1;
    }
    const N: u64 = Out.round2(n);
    {
        var tb: [20]u8 = undefined;
        const ln = u64ToBuf(N / 100, &tb);
        @memcpy(buf.*[pos.* .. pos.* + ln], tb[20 - ln .. 20]);
        pos.* += ln;
    }
    buf.*[pos.*] = '.';
    pos.* += 1;
    const frac = N % 100;
    buf.*[pos.*] = '0' + @as(u8, @intCast(frac / 10));
    pos.* += 1;
    buf.*[pos.*] = '0' + @as(u8, @intCast(frac % 10));
    pos.* += 1;
    buf.*[pos.*] = ' ';
    pos.* += 1;
    buf.*[pos.*] = units[u - 1]; // C 版 unit-- 起始, 每次除法后 unit++, 故 K 对应 1 次除法
    pos.* += 1;
    buf.*[pos.*] = 'B';
    pos.* += 1;
}

// ==================== top-K 选择 ====================

const K = 100;

fn siftUp(comptime field: []const u8, heap: *[K]Slot, i: usize) void {
    var c = i;
    while (c > 0) {
        const p = (c - 1) / 2;
        if (@field(heap[c], field) < @field(heap[p], field)) {
            const t = heap[c];
            heap[c] = heap[p];
            heap[p] = t;
            c = p;
        } else break;
    }
}

fn siftDown(comptime field: []const u8, heap: *[K]Slot, size: usize, i: usize) void {
    var c = i;
    while (true) {
        const l = 2 * c + 1;
        const r = 2 * c + 2;
        var sml = c;
        if (l < size and @field(heap[l], field) < @field(heap[sml], field)) sml = l;
        if (r < size and @field(heap[r], field) < @field(heap[sml], field)) sml = r;
        if (sml == c) break;
        const t = heap[c];
        heap[c] = heap[sml];
        heap[sml] = t;
        c = sml;
    }
}

fn LessDesc(comptime field: []const u8) type {
    return struct {
        fn less(_: void, a: Slot, b: Slot) bool {
            return @field(a, field) > @field(b, field);
        }
    };
}

// 每个请求只属于一个分片，因此全局前 K 项一定可以从各片的前 K 项中选出。
const Ranking = struct {
    heap: [K]Slot = undefined,
    size: usize = 0,
    count: usize = 0,

    inline fn consider(self: *Ranking, comptime field: []const u8, s: Slot) void {
        if (self.size < K) {
            @branchHint(.unlikely);
            self.heap[self.size] = s;
            self.size += 1;
            siftUp(field, &self.heap, self.size - 1);
        } else if (@field(s, field) > @field(self.heap[0], field)) {
            @branchHint(.unlikely);
            self.heap[0] = s;
            siftDown(field, &self.heap, self.size, 0);
        }
    }

    fn sorted(self: *Ranking, comptime field: []const u8) []const Slot {
        const rows = self.heap[0..self.size];
        std.sort.block(Slot, rows, {}, LessDesc(field).less);
        return rows;
    }

    fn top(t: *const Table) Ranking {
        var r = Ranking{ .count = t.count };
        var it = t.iterator();
        while (it.next()) |slot| r.consider("value", slot.*);
        return r;
    }
};

const RequestRanking = struct {
    hits: Ranking = .{},
    bytes: Ranking = .{},

    fn collect(self: *RequestRanking, t: *const Table) void {
        self.hits.count = t.count;
        self.bytes.count = t.count;
        var it = t.iterator();
        while (it.next()) |s| {
            self.hits.consider("value", s.*);
            self.bytes.consider("value2", s.*);
        }
    }

    fn combine(shards: []const RequestRanking) RequestRanking {
        var r = RequestRanking{};
        for (shards) |*shard| {
            r.hits.count += shard.hits.count;
            r.bytes.count += shard.bytes.count;
            for (shard.hits.heap[0..shard.hits.size]) |s| r.hits.consider("value", s);
            for (shard.bytes.heap[0..shard.bytes.size]) |s| r.bytes.consider("value2", s);
        }
        return r;
    }
};

// ==================== 统计打印 ====================

const Width = struct {
    tw: usize, // 统计表 key 列宽
    tp: usize, // 统计表 key 最大字符数
    sw: usize, // 流量表 key 列宽
    sp: usize, // 流量表 key 最大字符数
};

fn getTerminalWidth() u16 {
    var ws: std.posix.winsize = .{ .row = 0, .col = 0, .xpixel = 0, .ypixel = 0 };
    const fds = [_]c_int{ 0, 1, 2 };
    for (fds) |fd| {
        const r = std.c.ioctl(fd, @as(c_int, @intCast(std.c.T.IOCGWINSZ)), @as(*anyopaque, @ptrCast(&ws)));
        if (r != -1) return ws.col;
    }
    return 0;
}

fn makeWidth(col: u16) Width {
    const ws: usize = col;
    if (ws >= 23) {
        return .{ .tw = ws - 16, .tp = ws - 16, .sw = ws - 22, .sp = ws - 22 };
    }
    if (ws >= 17) {
        return .{ .tw = ws - 16, .tp = ws - 16, .sw = 22, .sp = std.math.maxInt(usize) };
    }
    // 输出重定向时 C 版的 %d 溢出技巧最终等价于: 宽度 16/22, 不截断
    return .{ .tw = 16, .tp = std.math.maxInt(usize), .sw = 22, .sp = std.math.maxInt(usize) };
}

// 写入 "a/b" 形式
fn writeFraction(buf: *[64]u8, pos: *usize, a: u64, b: u64) void {
    var tb: [20]u8 = undefined;
    const la = u64ToBuf(a, &tb);
    @memcpy(buf.*[pos.* .. pos.* + la], tb[20 - la .. 20]);
    pos.* += la;
    buf.*[pos.*] = '/';
    pos.* += 1;
    const lb = u64ToBuf(b, &tb);
    @memcpy(buf.*[pos.* .. pos.* + lb], tb[20 - lb .. 20]);
    pos.* += lb;
}

fn printStat(out: *Out, name: []const u8, ranking: Ranking, denom: u64, w: Width) void {
    out.write("\n\x1b[1;34m");
    out.write(name);
    out.write("\x1b[00m\n");

    var rows = ranking;
    var n: u64 = 0;
    for (rows.sorted("value")) |s| {
        out.field(slotKey(s), w.tw, w.tp);
        out.write(" ");
        out.numW(s.value, 6);
        out.write(" ");
        out.pct(s.value, denom);
        out.write("%\n");
        n += s.value;
    }

    var tmp: [64]u8 = undefined;
    var pos: usize = 0;
    writeFraction(&tmp, &pos, n, denom);

    out.write("前");
    out.u64d(K);
    out.write("项占比\n");
    out.field(tmp[0..pos], w.tw, w.tp);
    out.write(" ");
    out.numW(rows.count, 6);
    out.write(" ");
    out.pct(n, denom);
    out.write("%\n\n");
}

fn printSent(out: *Out, name: []const u8, ranking: Ranking, total_bytes: u64, w: Width) void {
    out.write("\n\x1b[1;34m");
    out.write(name);
    out.write("\x1b[00m\n");

    var rows = ranking;
    var n: u64 = 0;
    for (rows.sorted("value2")) |s| {
        out.field(slotKey(s), w.sw, w.sp);
        out.write(" ");
        var tb: [64]u8 = undefined;
        var tp: usize = 0;
        byteFormatToBuf(&tb, &tp, s.value2);
        if (12 > tp) out.pad(12 - tp);
        out.write(tb[0..tp]);
        out.write(" ");
        out.pct(s.value2, total_bytes);
        out.write("%\n");
        n += s.value2;
    }

    var b1: [64]u8 = undefined;
    var b1l: usize = 0;
    byteFormatToBuf(&b1, &b1l, n);
    var b2: [64]u8 = undefined;
    var b2l: usize = 0;
    byteFormatToBuf(&b2, &b2l, total_bytes);

    var tmp: [160]u8 = undefined;
    var pos: usize = 0;
    @memcpy(tmp[pos .. pos + b1l], b1[0..b1l]);
    pos += b1l;
    tmp[pos] = '/';
    pos += 1;
    @memcpy(tmp[pos .. pos + b2l], b2[0..b2l]);
    pos += b2l;

    out.write("前");
    out.u64d(K);
    out.write("项占比\n");
    out.field(tmp[0..pos], w.sw, w.sp);
    out.write(" ");
    out.numW(rows.count, 12);
    out.write(" ");
    out.pct(n, total_bytes);
    out.write("%\n\n");
}

fn printCode(out: *Out, code: u32, t: *const Table, total_lines: u64, w: Width) void {
    var total: u64 = 0;
    var it = t.iterator();
    while (it.next()) |slot| total += slot.value;
    out.write("\n\x1b[1;34m状态码");
    out.u64d(code);
    out.write(",共");
    out.u64d(total);
    out.write("次,占比");
    out.pctMul100(total, total_lines);
    out.write("%\x1b[00m\n");

    var rows = Ranking.top(t);
    var n: u64 = 0;
    for (rows.sorted("value")) |s| {
        out.field(slotKey(s), w.tw, w.tp);
        out.write(" ");
        out.numW(s.value, 6);
        out.write(" ");
        out.pct(s.value, total);
        out.write("%\n");
        n += s.value;
    }

    var tmp: [64]u8 = undefined;
    var pos: usize = 0;
    writeFraction(&tmp, &pos, n, total);

    out.write("前");
    out.u64d(K);
    out.write("项占比\n");
    out.field(tmp[0..pos], w.tw, w.tp);
    out.write(" ");
    out.numW(t.count, 6);
    out.write(" ");
    out.pct(n, total);
    out.write("%\n\n");
}

// ==================== 合并 ====================

const Result = struct {
    rankings: []RequestRanking,
    arenas: [SHARDS]KeyArena = @splat(.{}),
    tables: [NTABLES]Table = @splat(.{}),

    total_lines: u64 = 0,
    total_bytes: u64 = 0,

    requests: [SHARDS]Table = @splat(.{}),
};

const Merge = struct {
    work: []Workspace,
    result: *Result,
    windowed: bool,
    last: bool,
    tasks: [NTABLES]usize = undefined,
    len: usize = 0,
    next: std.atomic.Value(usize) = .init(0),

    fn worker(self: *Merge) void {
        setWorkerQoS();
        // 整文件只有一轮。每个线程复用一张临时表, 只保留分片的前 K 项。
        var scratch = Table{};
        defer scratch.deinit();
        while (true) {
            const k = self.next.fetchAdd(1, .monotonic);
            if (k >= self.len + SHARDS) break;
            if (k < self.len) {
                self.mergeTable(self.tasks[k]);
            } else {
                const shard = k - self.len;
                if (self.windowed) {
                    self.mergeRequests(shard, &self.result.requests[shard]);
                } else {
                    if (scratch.count != 0) {
                        @memset(scratch.arr, .{});
                        @memset(scratch.used, 0);
                        scratch.count = 0;
                    }
                    self.mergeRequests(shard, &scratch);
                }
            }
        }
    }

    fn mergeRequests(self: *Merge, shard: usize, dst: *Table) void {
        const arena = if (self.windowed) &self.result.arenas[shard] else null;
        var total: usize = 0;
        for (self.work) |*w| total += w.requests.shards[shard].items.len;
        dst.ensureCap(dst.count + total);
        for (self.work) |*w| {
            const list = &w.requests.shards[shard];
            for (list.items, 0..) |s, j| {
                if (j + 8 < list.items.len) {
                    const next = list.items[j + 8];
                    @prefetch(&dst.arr[next.hcode & (dst.arr.len - 1)], .{ .rw = .write, .locality = 3, .cache = .data });
                }
                _ = dst.insert(slotKey(s), s.hcode, s.value, s.value2, arena);
            }
            list.clearRetainingCapacity();
        }
        // 即使最后一个窗口没有此分片的请求, 也要纳入前面窗口的结果。
        if (self.last) self.result.rankings[shard].collect(dst);
    }

    fn mergeTable(self: *Merge, i: usize) void {
        var total: usize = 0;
        var largest = &self.work[0].tables[i];
        for (self.work) |*w| {
            const src = &w.tables[i];
            total += src.count;
            if (src.count > largest.count) largest = src;
        }
        if (total == 0) return;
        const dst = &self.result.tables[i];
        dst.* = largest.*;
        largest.* = .{};
        dst.ensureCap(total);
        for (self.work) |*w| {
            const src = &w.tables[i];
            if (src == largest) continue;
            var it = src.iterator();
            while (it.next()) |s| {
                _ = dst.insert(slotKey(s.*), s.hcode, s.value, s.value2, null);
            }
        }
    }
};

fn mergeWindow(work: []Workspace, result: *Result, windowed: bool, last: bool) void {
    var merge: Merge = .{ .work = work, .result = result, .windowed = windowed, .last = last };
    if (last) {
        for (work) |*w| {
            result.total_lines += w.total_lines;
            result.total_bytes += w.total_bytes;
        }
        for (0..NTABLES) |i| {
            for (work) |*w| {
                if (w.tables[i].count == 0) continue;
                merge.tasks[merge.len] = i;
                merge.len += 1;
                break;
            }
        }
    }
    var threads: [MAX_THREADS]std.Thread = undefined;
    var spawned: usize = 0;
    while (spawned + 1 < work.len) : (spawned += 1) {
        threads[spawned] = std.Thread.spawn(.{}, Merge.worker, .{&merge}) catch break;
    }
    merge.worker();
    for (threads[0..spawned]) |t| t.join();
}

// ==================== 主流程 ====================

const MAX_THREADS = 16;

// macOS 在性能核与能效核之间调度本次前台分析任务。
fn setWorkerQoS() void {
    if (builtin.os.tag == .macos) _ = std.c.pthread_set_qos_class_self_np(.USER_INITIATED, 0);
}

const ParseQueue = struct {
    data: []const u8,
    windowed: bool,
    next: std.atomic.Value(usize) = .init(0),
    const chunk = 2 * 1024 * 1024;

    // 每个分界点只向后查找, 两侧线程得到相同的完整行边界。
    fn boundary(self: *ParseQueue, offset: usize) usize {
        if (offset == 0) return 0;
        if (offset >= self.data.len) return self.data.len;
        const nl = std.mem.findScalarPos(u8, self.data, offset - 1, '\n') orelse return self.data.len;
        return nl + 1;
    }

    fn worker(self: *ParseQueue, w: *Workspace) void {
        setWorkerQoS();
        const arena = if (self.windowed) &w.arena else null;
        defer w.flushDefaults();
        if (w.requests.cache.len == 0) w.requests.cache = Table.zeroSlots(8192);
        defer w.requests.flush();
        while (true) {
            const offset = self.next.fetchAdd(chunk, .monotonic);
            if (offset >= self.data.len) break;
            // 映射区按块预取, 让各线程分摊缺页开销。管道缓冲区不需要预取。
            if (builtin.os.tag == .macos and !self.windowed) {
                const addr = self.data.ptr + offset;
                if (@intFromPtr(addr) % std.heap.page_size_min == 0)
                    _ = std.c.madvise(@ptrCast(@alignCast(@constCast(addr))), @min(chunk, self.data.len - offset), std.c.MADV.WILLNEED);
            }
            const start = self.boundary(offset);
            const end = self.boundary(offset + chunk);
            processSpan(w, self.data[start..end], arena);
        }
    }
};

fn parseChunk(work: []Workspace, buf: []const u8, windowed: bool) void {
    if (buf.len == 0) return;
    var queue: ParseQueue = .{ .data = buf, .windowed = windowed };
    var threads: [MAX_THREADS]std.Thread = undefined;
    var spawned: usize = 0;
    // 预留分片容量仅用于减少扩容, 实际请求数没有上限。
    for (work) |*w| {
        if (buf.len / work.len >= 1024 * 1024) {
            for (&w.requests.shards) |*list| list.ensureTotalCapacity(ca, buf.len / work.len / (SHARDS * 1024)) catch @panic("out of memory");
        }
    }
    const workers = @min(work.len, (buf.len + ParseQueue.chunk - 1) / ParseQueue.chunk);
    for (work[1..workers]) |*w| {
        threads[spawned] = std.Thread.spawn(.{}, ParseQueue.worker, .{ &queue, w }) catch break;
        spawned += 1;
    }
    queue.worker(&work[0]);
    for (threads[0..spawned]) |t| t.join();
}

// 异步预读文件区间 (不阻塞): Linux 用 posix_fadvise, macOS 用 fcntl(F_RDADVISE)
// 目的: 当前窗口解析的同时让内核把下一窗口读进 page cache
fn adviseReadahead(fd: c_int, off: u64, len: u64) void {
    if (len == 0) return;
    switch (builtin.os.tag) {
        .linux => {
            _ = posix_fadvise(fd, @intCast(off), @intCast(len), POSIX_FADV_WILLNEED);
        },
        .macos => {
            var ra = Radvisory{ .offset = @intCast(off), .count = @intCast(@min(len, std.math.maxInt(i32))) };
            _ = std.c.fcntl(fd, F_RDADVISE, &ra);
        },
        else => {},
    }
}

const F_RDADVISE: c_int = 0x2c; // macOS fcntl 命令: 读预取
const POSIX_FADV_WILLNEED: c_int = 3; // Linux: 预读进 page cache
const Radvisory = extern struct { offset: i64, count: c_int };

// 仅在 Linux 分支被引用 (comptime switch 会裁剪), macOS 上不参与链接
extern "c" fn posix_fadvise(fd: c_int, offset: i64, len: i64, advice: c_int) c_int;

// 取文件大小 (lseek 方式, 跨 macOS/Linux; std.c.fstat 在 Linux 上不可用)
fn fileSize(fd: c_int) !u64 {
    const sz = std.c.lseek(fd, 0, 2); // SEEK_END
    if (sz < 0) return error.SeekFailed;
    _ = std.c.lseek(fd, 0, 0); // 复位
    return @intCast(sz);
}

// 管道使用双缓冲。读取下一批数据时, 工作线程正在解析当前批次。
// 未换行的尾部留给下一批。超长行单独扩容, 文件末尾不要求换行。
const StdinBlock = struct {
    buf: std.ArrayList(u8) = .empty,
    end: usize = 0,
    eof: bool = false,
    const block_size = 32 * 1024 * 1024;

    fn fill(self: *StdinBlock) void {
        while (true) {
            const target = @max(block_size, self.buf.items.len + 1);
            self.buf.ensureTotalCapacityPrecise(ca, target) catch @panic("out of memory");
            while (self.buf.items.len < self.buf.capacity) {
                const n = sysRead(0, self.buf.unusedCapacitySlice());
                if (n == 0) {
                    self.end = self.buf.items.len;
                    self.eof = true;
                    return;
                }
                self.buf.items.len += n;
            }
            if (std.mem.findScalarLast(u8, self.buf.items, '\n')) |nl| {
                self.end = nl + 1;
                return;
            }
            self.buf.ensureTotalCapacity(ca, self.buf.capacity * 2) catch @panic("out of memory");
        }
    }
};

fn readStdin(work: []Workspace, result: *Result) void {
    var blocks = [_]StdinBlock{ .{}, .{} };
    defer for (&blocks) |*b| b.buf.deinit(ca);
    var current = &blocks[0];
    var next = &blocks[1];
    current.fill();
    while (true) {
        var reader: ?std.Thread = null;
        if (!current.eof) {
            next.buf.clearRetainingCapacity();
            next.buf.appendSlice(ca, current.buf.items[current.end..]) catch @panic("out of memory");
            reader = std.Thread.spawn(.{}, StdinBlock.fill, .{next}) catch null;
        }
        parseChunk(work, current.buf.items[0..current.end], true);
        mergeWindow(work, result, true, current.eof);
        if (current.eof) return;
        if (reader) |t| t.join() else next.fill();
        std.mem.swap(*StdinBlock, &current, &next);
    }
}

fn mapInput(fd: c_int, size: usize) ![]const u8 {
    if (size == 0) return &.{};
    const m = std.posix.mmap(null, size, .{ .READ = true }, .{ .TYPE = .SHARED }, fd, 0) catch {
        const buf = try ca.alloc(u8, size);
        var off: usize = 0;
        while (off < size) {
            const n = sysRead(fd, buf[off..]);
            if (n == 0) break;
            off += n;
        }
        return buf[0..off];
    };

    return m;
}

pub fn main(init: std.process.Init.Minimal) !void {
    var args = std.process.Args.Iterator.init(init.args);
    _ = args.next();
    const path = args.next();

    const fd = if (path) |p| std.c.open(p.ptr, .{ .ACCMODE = .RDONLY }, @as(c_uint, 0)) else 0;
    if (fd < 0) {
        sysWrite(STDERR, "cannot open file: ");
        sysWrite(STDERR, path.?);
        sysWrite(STDERR, "\n");
        return;
    }
    defer if (path != null) {
        _ = std.c.close(fd);
    };

    // 从文件重定向的 stdin 也可直接映射。已经读过部分数据时从当前偏移继续。
    const size: ?u64 = if (path != null) fileSize(fd) catch {
        sysWrite(STDERR, "cannot stat file\n");
        return;
    } else if (std.c.lseek(fd, 0, 1) == 0) blk: {
        const n = fileSize(fd) catch break :blk null;
        break :blk if (n > 0) n else null;
    } else null;

    var result = Result{ .rankings = try ca.alloc(RequestRanking, SHARDS) };
    for (result.rankings) |*r| r.* = .{};
    const nthreads = if (size != null and size.? <= ParseQueue.chunk)
        1
    else
        std.math.clamp(std.Thread.getCpuCount() catch 1, 1, MAX_THREADS);
    const work = try ca.alloc(Workspace, nthreads);
    for (work) |*w| w.* = .{};

    if (size) |len| {
        if (len <= WINDOW_THRESHOLD) {
            const data = mapInput(fd, len) catch {
                sysWrite(STDERR, "mmap failed\n");
                return;
            };
            parseChunk(work, data, false);
            mergeWindow(work, &result, false, true);
        } else {
            runWindowed(fd, len, work, &result) catch {
                sysWrite(STDERR, "mmap failed\n");
                return;
            };
        }
        if (path == null) _ = std.c.lseek(fd, 0, 2);
    } else {
        readStdin(work, &result);
    }

    const total_lines = result.total_lines;
    const total_bytes = result.total_bytes;
    // ---------- 输出 ----------
    var out = Out{};
    const col = getTerminalWidth();
    const w = makeWidth(col);

    {
        var tb: [64]u8 = undefined;
        var tp: usize = 0;
        byteFormatToBuf(&tb, &tp, total_bytes);
        out.write("\n共计\x1b[1;34m");
        out.u64d(total_lines);
        out.write("\x1b[00m次访问\n发送总流量\x1b[1;32m");
        out.write(tb[0..tp]);
        out.write("\x1b[00m\n独立IP数\x1b[1;31m");
        out.u64d(result.tables[F_REMOTE_ADDR].count);
        out.write("\x1b[00m\n");
    }

    if (total_lines > 0) {
        const top = RequestRanking.combine(result.rankings);
        printStat(&out, "来访IP统计", Ranking.top(&result.tables[F_REMOTE_ADDR]), total_lines, w);
        printStat(&out, "用户统计", Ranking.top(&result.tables[F_REMOTE_USER]), total_lines, w);
        printStat(&out, "代理IP统计", Ranking.top(&result.tables[F_XFF]), total_lines, w);
        printStat(&out, "HTTP请求统计", top.hits, total_lines, w);
        printStat(&out, "User-Agent统计", Ranking.top(&result.tables[F_UA]), total_lines, w);
        printStat(&out, "HTTP REFERER 统计", Ranking.top(&result.tables[F_REFERER]), total_lines, w);
        printStat(&out, "请求时间统计", Ranking.top(&result.tables[F_TIME_LOCAL]), total_lines, w);
        printStat(&out, "HTTP响应状态统计", Ranking.top(&result.tables[F_STATUS]), total_lines, w);
        printSent(&out, "HTTP流量占比统计", top.bytes, total_bytes, w);
        for (0..NSTATUS) |c| {
            if (result.tables[NFIELDS + c].count > 0) printCode(&out, @intCast(c), &result.tables[NFIELDS + c], total_lines, w);
        }
    }
    out.flush();
}

// ==================== 解析执行 ====================

const WINDOW_THRESHOLD: u64 = 1 * 1024 * 1024 * 1024; // 超过 1G 走窗口模式
const WINDOW_SIZE: usize = 512 * 1024 * 1024; // 每窗口 512MB
const MAXLINE: usize = 16 * 1024 * 1024; // 单行最大容忍长度

fn runWindowed(fd: c_int, size: u64, work: []Workspace, result: *Result) !void {
    const ps = std.heap.pageSize();
    var pos: u64 = 0;
    while (pos < size) {
        const map_start = pos / ps * ps;
        const len: usize = @intCast(@min(size - map_start, WINDOW_SIZE + MAXLINE));
        const m = try std.posix.mmap(null, len, .{ .READ = true }, .{ .TYPE = .SHARED }, fd, @intCast(map_start));
        defer std.posix.munmap(m);

        var end = len;
        if (map_start + len < size) {
            const next = map_start + len;
            adviseReadahead(fd, next, @min(size - next, WINDOW_SIZE + MAXLINE));
            if (std.mem.findScalarPos(u8, m, WINDOW_SIZE, '\n')) |nl| end = nl + 1;
        }

        // 跳过页对齐带来的重叠, 由当前窗口处理分界线上的完整日志行。
        parseChunk(work, m[pos - map_start .. end], true);
        pos = map_start + end;
        mergeWindow(work, result, true, pos == size);
    }
}

// 为每个工作线程和请求分片单独保存跨窗口使用的键。
const KeyArena = struct {
    arena: std.heap.ArenaAllocator = .init(ca),

    noinline fn intern(self: *KeyArena, key: []const u8) [*]const u8 {
        const saved = self.arena.allocator().dupe(u8, key) catch @panic("out of memory");
        return saved.ptr;
    }
};

test "SIMD delimiter scan finds the first quote or newline without reading past the slice" {
    var buf: [197]u8 = @splat('x');
    for (0..buf.len) |i| {
        buf[i] = '"';
        try std.testing.expectEqual(i, findEnd(&buf, 0, true));
        try std.testing.expectEqual(buf.len, findEnd(&buf, 0, false));
        buf[i] = '\n';
        try std.testing.expectEqual(i, findEnd(&buf, 0, false));
        try std.testing.expectEqual(i, findEnd(&buf, 0, true));
        buf[i] = 'x';
    }
}

test "fast parser agrees with generic parser including at truncated row boundaries" {
    @setEvalBranchQuota(5000);
    const line = "127.0.0.1 - - [01/Jan/2025:12:13:14 +0800] \"GET /abc HTTP/1.1\" 403 32768 \"https://example.org\" \"test agent\" \"-\"";
    var fast: Fields = undefined;
    var generic: Fields = undefined;
    const data = line ++ " extra\r\n" ++ line;
    const n = parseCommon(data, &fast) orelse return error.ExpectedFastPath;
    try std.testing.expectEqual(line.len + 7, n);
    try std.testing.expect(parseLine(data[0..n], &generic));
    inline for (.{ "remote_addr", "remote_user", "time_local", "request_line", "status_code", "referer", "ua", "xff" }) |name| {
        try std.testing.expectEqualStrings(@field(generic, name), @field(fast, name));
    }
    try std.testing.expectEqual(generic.body_bytes, fast.body_bytes);
    var broken = data.*;
    for (0..line.len) |i| {
        broken[i] = '\n';
        try std.testing.expect(parseCommon(&broken, &fast) == null);
        broken[i] = line[i];
    }
    try std.testing.expectEqual(line.len, parseCommon(line, &fast).?);
    try std.testing.expect(parseLine("2001:db8::1   -  alice [x] \"\" 404 - \"\" \"agent\" \"proxy\"", &generic));
    try std.testing.expectEqualStrings("alice", generic.remote_user);
    try std.testing.expectEqual(0, generic.body_bytes);
}

test "request cache collisions retain both keys and both rankings" {
    var requests = Requests{ .cache = Table.zeroSlots(1) };
    defer ca.free(requests.cache);
    defer for (&requests.shards) |*list| list.deinit(ca);
    // 强制让两个等长请求的哈希完全相同。
    requests.record("/a", 7, 1);
    requests.record("/b", 7, 60);
    requests.record("/a", 7, 3);
    requests.flush();
    var table = Table{};
    defer table.deinit();
    table.ensureCap(3);
    for (requests.shards[0].items) |s| {
        _ = table.insert(slotKey(s), s.hcode, s.value, s.value2, null);
    }
    var top = RequestRanking{};
    top.collect(&table);
    try std.testing.expectEqual(2, top.hits.count);
    const hits = top.hits.sorted("value");
    const bytes = top.bytes.sorted("value2");
    try std.testing.expectEqualStrings("/a", slotKey(hits[0]));
    try std.testing.expectEqual(2, hits[0].value);
    try std.testing.expectEqual(4, hits[0].value2);
    try std.testing.expectEqualStrings("/b", slotKey(bytes[0]));
    try std.testing.expectEqual(60, bytes[0].value2);
}

test "window keys survive buffer reuse and table growth" {
    var arena = KeyArena{};
    defer arena.arena.deinit();
    var t = Table{};
    defer t.deinit();
    var buf: [16]u8 = undefined;
    for (0..500) |i| {
        const s = try std.fmt.bufPrint(&buf, "/{d}", .{i});
        _ = t.put(s, hashKey(s), &arena);
    }
    @memset(&buf, 'x');
    const slot = t.put("/0", hashKey("/0"), &arena);
    try std.testing.expectEqual(2, slot.value);
    try std.testing.expectEqual(500, t.count);
    var top = Ranking.top(&t);
    try std.testing.expectEqual(K, top.size);
    try std.testing.expectEqualStrings("/0", slotKey(top.sorted("value")[0]));
}
