# echo_chamber

## Description
What if we just... disabled the tcache entirely?

## Analysis
In this challenge we are given an HTTP server written in C which replies to POST requests with the data we sent. So it seems that this is glibc pwn challenge.
Problem description also hints at disabled tcache.
Indeed, in `run.sh` there is a line:
``` bash
export GLIBC_TUNABLES="glibc.malloc.tcache_count=0:glibc.malloc.tcache_max=0:glibc.malloc.arena_max=8"
```
which sets maximum number of chunks in each tcache bin to 0, as well as the maximum chunk size which can be tcach-ed to 0.
As the server uses threads, it also sets maximum number of per-thread arenas to 8.

### Vulnerability
The code reads requests into big buffers and properly handles the headers, but there is an integer sign vulnerability in reading POST body content.
The server malloc's a chunk of size `body_len + 1`, and reads `body_len` bytes to data to the chunk,  which if `body_len = -1`, achieves arbitrary sized 
heap overflows. 
``` C
size_t body_len = strtoll(content_length->val, &end, 10);
...
body = malloc(body_len + 1);
size_t nbytes = readn(self->fd, body, body_len);
```
This is quite a strong bug, but far from the whole solution.

## Exploit plan
Glibc version is 2.43, which disabled fastbins entirely, so achieving arbitrary write and RIP seems really hard given the problem setting without tcache. 
Therefore the plan is to enable tcache and pivot from there.

### Information leaks
The first practical goal is getting libc and heap leaks. It is done by allocating a chunk `A` of normal size bigger than `0x10`, writing `0x10` characters,
and then overwriting the written characters with libc and heap addresses before sending the rest `0x20` characters.
That can be achieved with chunk consolidation. Without fastbin/tcache, all chunks go straight to unsorted bin/smallbin/largebin,
so by consolidating a chunk after `A` with a chunk before `A`, we can with an additional allocation write libc and heap addresses instead of the written `0x10` characters.

### Enabling the tcache
Struct `malloc_par` (https://elixir.bootlin.com/glibc/glibc-2.43/source/malloc/malloc.c#L1821) is located in glibc memory and holds current tcache parameters (among other things) and increasing `tcache_count` and `tcache_max_bytes` allows enabling tcache. 
Thus `malloc_par` is the target for overwrite.
After information leaks, the next step is controlling a per-thread arena. The goal of controlling per-thread arena is to increase `system_mem` and `max_system_mem`(https://elixir.bootlin.com/glibc/glibc-2.43/source/malloc/malloc.c#L1724)
to be able to craft an arbitrary sized top chunk in the arena. With that primitive, we can write large values in place of `tcache_count` and `tcache_max_bytes` to enable tcache.
Controlling per-thread arena is achieved through writing request header chunks until we hit close to the next arena in memory. After that with overflow we can overwrite next arena 
with our values. If this is too finnicky, refer to the official SekaiCTF repo, they have a cleaner solution to this part.

### Achieving RIP and executing ROP chain
After enabling tcache most of the work is done but there are still a few steps left. First, we need to execute a ROP chain because the usual FSOP route is unavailable,
since all the communication is done through sockets. I haven't found a way to leak thread stack address, so I used libc GOT overwrite. After trying a few addresses, one worked 
I used this gadget to pivot the stack:
```
0x0014b21d: push rdi; pop rsp; lea rsi, [rdi+0x48]; mov rdi, rax; mov rcx, [rcx+0x18]; jmp rcx;
```
since rdi and rcx point to user controlled areas. The final chain uses `dup2` to dup socket fds to stdin and stdout fds and calls `execve("/bin/sh")`


## Conclusion
This was a pain to code, so I don't know why I didn't slop this once I had the solution.
