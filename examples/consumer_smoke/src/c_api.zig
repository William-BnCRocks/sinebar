threadlocal var tls_counter: u32 = 0;

pub const demo_point = extern struct {
    x: i32,
    y: i32,
};

pub export fn consumer_smoke_add(a: u32, b: u32) callconv(.c) u32 {
    return a +% b;
}

pub export fn consumer_smoke_tls_bump(delta: u32) callconv(.c) u32 {
    tls_counter +%= delta;
    return tls_counter;
}

pub export fn consumer_smoke_point_sum(point: *const demo_point) callconv(.c) i64 {
    return @as(i64, point.x) + point.y;
}
