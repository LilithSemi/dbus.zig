//! Synchronous D-Bus client over a std.Io Unix stream. Method calls are
//! serialized and this transport does not negotiate Unix file descriptors.

const std = @import("std");
const auth = @import("auth.zig");
const marshal = @import("marshal.zig");
const message = @import("message.zig");
const match = @import("match.zig");

pub const endian = @import("builtin").cpu.arch.endian();

pub const Frame = struct {
    bytes: []u8,
    message: message.Message,

    pub fn deinit(self: Frame, gpa: std.mem.Allocator) void {
        std.crypto.secureZero(u8, self.bytes);
        gpa.free(self.bytes);
    }
};

pub const SignalHandler = struct {
    rule: match.MatchRule,
    callback: *const fn (*anyopaque, *const message.Message) void,
    context: *anyopaque,
};

pub const Bus = struct {
    gpa: std.mem.Allocator,
    io: std.Io,
    stream: std.Io.net.Stream,
    next_serial: u32 = 1,
    buffered: [4096]u8 = undefined,
    start: usize = 0,
    end: usize = 0,

    pub fn connect(
        gpa: std.mem.Allocator,
        io: std.Io,
        address: std.Io.net.UnixAddress,
        uid: u32,
        timeout: std.Io.Timeout,
    ) !Bus {
        if (address.isAbstract()) return error.AddressFamilyUnsupported;
        var self: Bus = .{ .gpa = gpa, .io = io, .stream = try address.connect(io) };
        errdefer self.deinit();
        const deadline = timeout.toDeadline(io);
        try self.authenticate(uid, deadline);
        const hello = try self.call(.{
            .msg_type = .method_call,
            .serial = 0,
            .path = "/org/freedesktop/DBus",
            .interface = "org.freedesktop.DBus",
            .destination = "org.freedesktop.DBus",
            .member = "Hello",
        }, deadline, null);
        defer hello.deinit(gpa);
        if (hello.message.msg_type != .method_return or
            !std.mem.eql(u8, hello.message.body_signature orelse "", "s")) return error.HelloFailed;
        return self;
    }

    pub fn deinit(self: *Bus) void {
        self.stream.close(self.io);
        std.crypto.secureZero(u8, &self.buffered);
    }

    fn authenticate(self: *Bus, uid: u32, timeout: std.Io.Timeout) !void {
        var client: auth.Client = .{ .gpa = self.gpa, .io = self.io, .uid = uid };
        defer client.deinit();
        var outgoing: std.ArrayList(u8) = .empty;
        defer outgoing.deinit(self.gpa);
        try client.begin(&outgoing);
        try self.write(outgoing.items, timeout);

        var line: [1024]u8 = undefined;
        var len: usize = 0;
        while (len < line.len) {
            try self.readAll(line[len..][0..1], timeout);
            len += 1;
            if (!std.mem.endsWith(u8, line[0..len], "\r\n")) continue;
            outgoing.clearRetainingCapacity();
            const status = try client.feedLine(line[0 .. len - 2], &outgoing);
            try self.write(outgoing.items, timeout);
            switch (status) {
                .authenticated => return,
                .rejected, .failed => return error.AuthFailed,
                .need_more => len = 0,
            }
        }
        return error.AuthFailed;
    }

    fn readAll(self: *Bus, output: []u8, timeout: std.Io.Timeout) !void {
        var remaining = output;
        while (remaining.len != 0) {
            if (self.start == self.end) {
                var buffers = [_][]u8{&self.buffered};
                const result = try self.io.operateTimeout(.{ .net_read = .{
                    .socket_handle = self.stream.socket.handle,
                    .data = &buffers,
                } }, timeout);
                self.end = (try result.net_read).data_len;
                self.start = 0;
                if (self.end == 0) return error.EndOfStream;
            }
            const count = @min(remaining.len, self.end - self.start);
            @memcpy(remaining[0..count], self.buffered[self.start..][0..count]);
            self.start += count;
            remaining = remaining[count..];
        }
    }

    fn write(self: *Bus, bytes: []const u8, timeout: std.Io.Timeout) !void {
        var remaining = bytes;
        while (remaining.len != 0) {
            const result = try self.io.operateTimeout(.{ .net_write = .{
                .socket_handle = self.stream.socket.handle,
                .data = &.{remaining},
            } }, timeout);
            const count = try result.net_write;
            if (count == 0) return error.EndOfStream;
            remaining = remaining[count..];
        }
    }

    fn receive(self: *Bus, timeout: std.Io.Timeout) !Frame {
        var header: [16]u8 = undefined;
        try self.readAll(&header, timeout);
        const length = message.wireLength(&header) orelse return error.InvalidMessage;
        if (length > message.max_message_len) return error.MessageTooLong;
        const bytes = try self.gpa.alloc(u8, length);
        errdefer {
            std.crypto.secureZero(u8, bytes);
            self.gpa.free(bytes);
        }
        @memcpy(bytes[0..header.len], &header);
        try self.readAll(bytes[header.len..], timeout);
        const decoded = try message.Message.deserialize(self.gpa, bytes);
        if ((decoded.unix_fds orelse 0) != 0) return error.UnexpectedUnixFds;
        return .{ .bytes = bytes, .message = decoded };
    }

    pub fn call(
        self: *Bus,
        request: message.Message,
        timeout: std.Io.Timeout,
        signals: ?SignalHandler,
    ) !Frame {
        const deadline = timeout.toDeadline(self.io);
        var msg = request;
        msg.serial = self.next_serial;
        self.next_serial +%= 1;
        if (self.next_serial == 0) self.next_serial = 1;
        var bytes: std.ArrayList(u8) = .empty;
        defer {
            std.crypto.secureZero(u8, bytes.items);
            bytes.deinit(self.gpa);
        }
        try msg.serialize(self.gpa, &bytes, endian);
        try self.write(bytes.items, deadline);

        while (true) {
            const frame = try self.receive(deadline);
            if (frame.message.reply_serial == msg.serial and
                (frame.message.msg_type == .method_return or frame.message.msg_type == .error_))
                return frame;
            defer frame.deinit(self.gpa);
            if (signals) |handler| deliver(handler, &frame.message);
        }
    }

    pub fn addMatch(self: *Bus, rule: match.MatchRule, timeout: std.Io.Timeout) !void {
        const text = try rule.toString(self.gpa);
        defer self.gpa.free(text);
        var body: std.ArrayList(u8) = .empty;
        defer body.deinit(self.gpa);
        var writer = marshal.Writer.init(self.gpa, &body, endian);
        try writer.string(text);
        const reply = try self.call(.{
            .msg_type = .method_call,
            .serial = 0,
            .path = "/org/freedesktop/DBus",
            .interface = "org.freedesktop.DBus",
            .destination = "org.freedesktop.DBus",
            .member = "AddMatch",
            .body_signature = "s",
            .body = body.items,
        }, timeout, null);
        defer reply.deinit(self.gpa);
        if (reply.message.msg_type != .method_return) return error.AddMatchFailed;
    }

    pub fn dispatchSignal(self: *Bus, timeout: std.Io.Timeout, handler: SignalHandler) !void {
        const frame = try self.receive(timeout.toDeadline(self.io));
        defer frame.deinit(self.gpa);
        deliver(handler, &frame.message);
    }

    fn deliver(handler: SignalHandler, msg: *const message.Message) void {
        if (msg.msg_type == .signal and handler.rule.matches(msg)) handler.callback(handler.context, msg);
    }
};
