threadlocal var tls_counter: u32 = 0;

pub export fn consumer_smoke_add(a: u32, b: u32) callconv(.c) u32 {
    return a +% b;
}

pub export fn consumer_smoke_tls_bump(delta: u32) callconv(.c) u32 {
    tls_counter +%= delta;
    return tls_counter;
}
