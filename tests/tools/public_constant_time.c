/* The machine that public_constant_time.capt translates a program for. Every register, flag, byte of memory and byte of a vector
   has a mark beside it. The generated file defines END, COUNT, SEED, name, pieces and fixes and includes this. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#define LOW 0x100000000ull
#define IMPORTS 0x200000000ull
#define STACK 0x7000000000ull
#define DEEP (1 << 22)
static uint8_t image[END], imagemark[END], stack[DEEP], stackmark[DEEP], other[65536], othermark[65536];
static uint32_t writer[DEEP / 8]; static uint64_t now; static uint64_t x[32], pc, frame = STACK + DEEP, steps, secrets; static int t[32], F, N, Z, C, V, u[32];
static unsigned __int128 q[32]; static uint64_t entropy = SEED;
static uint32_t hits[4][COUNT];
/* Main calls a procedure of the library. How far below the frame of Main does it write? */
static uint64_t callee; static uint32_t deep[COUNT];
static uint64_t lowest = ~0ull, points;
static void call(uint64_t at) { frame = x[31]; callee = at - LOW < 4ull * COUNT ? (at - LOW) / 4 : 0; }
static void found(void) { for (int k = 0; k < 4; k++) for (long i = 0; i < COUNT; i++) if (hits[k][i]) printf("hit %d %llx %u\n", k, LOW + 4 * i, hits[k][i]); }
/* The program itself failed. What was found up to here is still told. */
static void die(uint64_t at, const char *why) { printf("stopped %llx %s\n", at, why); found(); exit(9); }
/* The path: every branch taken, every address and every operand of a division, in one number. It needs no mark. */
static uint64_t trail;
static void step(uint64_t v) { trail = (trail ^ v) * 0x9e3779b97f4a7c15ull; trail ^= trail >> 29; }
static void hot(int m, uint64_t at, int kind) { steps++; step(at); now = at; if (m) hits[kind][(at - LOW) / 4]++; }
static uint8_t *place(uint64_t a, int n, uint8_t **m) {
    step(a);
    if (a >= LOW && a + n <= LOW + END) { *m = imagemark + (a - LOW); return image + (a - LOW); }
    if (a >= STACK && a + n <= STACK + DEEP) { *m = stackmark + (a - STACK); return stack + (a - STACK); }
    if (a >= IMPORTS && a + n <= IMPORTS + sizeof other) { *m = othermark + (a - IMPORTS); return other + (a - IMPORTS); }
    die(a, "no memory there"); return 0; }
static int get(uint64_t a, int n, void *d) { uint8_t *m, *p = place(a, n, &m); int k = 0; memcpy(d, p, n); while (n) k |= m[--n]; return k; }
static void put(uint64_t a, int n, const void *d, int k) { uint8_t *m, *p = place(a, n, &m); memcpy(p, d, n); memset(m, k != 0, n);
    if (a >= STACK && a < frame && frame - a > deep[callee]) deep[callee] = frame - a;
    if (a >= STACK && a < frame && a < lowest) lowest = a;
    if (a >= STACK) for (int i = 0; i < n; i += 4) writer[(a - STACK + i) / 8] = (a >= STACK ? now - LOW : 0); }
/* The client calls Point(n), which is sysconf and does nothing, after each call of the library. Which marked bytes are then in the part of the
   stack below its frame that was written since the last point? A later call would write over them, so the end of the program does not show them.
   Told once for each point and each instruction that wrote some: how many bytes, how far below the frame the highest lies, and its value. */
static void point(int number) {
    static uint32_t bytes[COUNT], seen[4096]; static uint64_t at[COUNT], told[1 << 16]; int many = 0; frame = x[31]; points++;
    for (uint64_t a = lowest & ~7ull; a < frame; a += 8) { int k = 0; for (int i = 0; i < 8; i++) k += stackmark[a - STACK + i] != 0; if (!k) continue;
        uint32_t w = writer[(a - STACK) / 8] / 4; if (w >= COUNT) w = 0; if (!bytes[w]) { if (many == 4096) die(LOW + 4ull * w, "too many places"); seen[many++] = w; } bytes[w] += k; at[w] = a; }
    while (many) { uint32_t w = seen[--many], n = bytes[w]; uint64_t v, key = ((uint64_t)w << 32 | (uint32_t)number) + 1, h = key * 0x9e3779b97f4a7c15ull >> 48; bytes[w] = 0;
        while (told[h] && told[h] != key) h = (h + 1) % (1 << 16);
        if (!told[h]) { told[h] = key; memcpy(&v, stack + (at[w] - STACK), 8); printf("after %d %u %llu %llx %016llx\n", number, n, (unsigned long long)(frame - at[w]), LOW + 4ull * w, (unsigned long long)v); } }
    lowest = ~0ull; }
/* The same for a vector: bit i of the mark is for byte i. A copy of a record so keeps the secret bytes apart from the others. */
static uint32_t getv(uint64_t a, int n, void *d) { uint8_t *m, *p = place(a, n, &m); uint32_t k = 0; memcpy(d, p, n); while (n) { n--; k |= (uint32_t)(m[n] != 0) << n; } return k; }
static void putv(uint64_t a, int n, const void *d, uint32_t k) { uint8_t *m; put(a, n, d, 0); place(a, n, &m); for (int i = 0; i < n; i++) m[i] = k >> i & 1; }
/* Numbers of size bytes: when one byte of a number is marked, all of it is. */
static uint32_t whole(uint32_t k, int size) { uint32_t r = 0, one = (1u << size) - 1; for (int i = 0; i < 16; i += size) if (k >> i & one) r |= one << i; return r; }
static uint32_t wider(uint32_t k, int size, int upper) { uint32_t r = 0, one = (1u << size) - 1; if (upper) k >>= 8; for (int i = 0; i < 8; i += size) if (k >> i & one) r |= ((1u << 2 * size) - 1) << 2 * i; return r; }
static uint64_t ror(uint64_t v, int n, int bits) {
    if (bits == 32) v = (uint32_t)v; n %= bits; if (!n) return v;
    v = v >> n | v << (bits - n); return bits == 32 ? (uint32_t)v : v; }
static uint64_t flags(uint64_t a, uint64_t b, int sub, int bits) {
    if (bits == 32) { a = (uint32_t)a; b = (uint32_t)b; }
    uint64_t mask = bits == 64 ? ~0ull : 0xffffffffull, c = (sub ? ~b : b) & mask;
    unsigned __int128 s = (unsigned __int128)a + c + sub; uint64_t r = (uint64_t)s & mask;
    N = r >> (bits - 1) & 1; Z = r == 0; C = (int)(s >> bits & 1); V = (~(a ^ c) & (a ^ r)) >> (bits - 1) & 1; return r; }
/* Vectors of two numbers of 64 bits, and vectors with each number widened. */
static unsigned __int128 pair(uint64_t low, uint64_t high) { return (unsigned __int128)high << 64 | low; }
static unsigned __int128 twice(uint64_t v) { return pair(v, v); }
static unsigned __int128 lanes(unsigned __int128 a, unsigned __int128 b, int sub) {
    uint64_t c = b, d = b >> 64; if (sub) { c = 0 - c; d = 0 - d; }
    return pair((uint64_t)a + c, (uint64_t)(a >> 64) + d); }
static unsigned __int128 below(unsigned __int128 a) { return pair((int64_t)a < 0 ? ~0ull : 0, (int64_t)(a >> 64) < 0 ? ~0ull : 0); }
static unsigned __int128 widen(unsigned __int128 a, int bits, int upper, int shift) {
    uint64_t half = upper ? a >> 64 : a; unsigned __int128 r = 0;
    for (int i = 0; i < 64 / bits; i++) r |= (unsigned __int128)((half >> i * bits & ((1ull << bits) - 1)) << shift) << 2 * bits * i;
    return r; }
static void external(uint64_t at) {
    const char *f = name[(pc - IMPORTS) / 16]; uint8_t *m, *p, *km, *k; uint64_t i, n;
    if (!strcmp(f, "_bzero")) { n = x[1]; step(n); hot(t[0] | t[1], at, 1); if (n) { p = place(x[0], n, &m); memset(p, 0, n); memset(m, 0, n); } }
    else if (!strcmp(f, "_memmove") || !strcmp(f, "_memcpy")) {
        n = x[2]; step(n); hot(t[0] | t[1] | t[2], at, 1);
        if (n) { p = place(x[0], n, &m); k = place(x[1], n, &km); memmove(p, k, n); memmove(m, km, n); } }
    else if (!strcmp(f, "_sysconf")) { point((int32_t)x[0]); x[0] = 0; t[0] = 0; }
    else if (!strcmp(f, "_getentropy")) {
        p = place(x[0], x[1], &m); for (i = 0; i < x[1]; i++) { entropy = entropy * 6364136223846793005ull + 1442695040888963407ull; p[i] = entropy >> 56; m[i] = 1; secrets++; }
        x[0] = 0; t[0] = 0; }
    else die(at, f);
    pc = x[30]; }
/* The program as the system would load it. The marks begin at zero. */
static void load(const char *app) {
    FILE *in = fopen(app, "rb"); if (!in) die(0, "no program");
    for (int i = 0; i < PIECES; i++)
        if (pieces[i].at + pieces[i].size > END || fseek(in, pieces[i].from, SEEK_SET) || fread(image + pieces[i].at, 1, pieces[i].size, in) != (size_t)pieces[i].size) die(0, "program too short");
    for (int i = 0; i < FIXES; i++) memcpy(image + fixes[i].at, &fixes[i].value, 8);
    fclose(in); }
/* What public_constant_time.capt reads. */
static int report(void) {
    printf("points %llu\n", (unsigned long long)points); printf("exit %lld %lld %llu %llx\n", (long long)(int32_t)x[0], (long long)steps, (unsigned long long)secrets, (unsigned long long)trail);
    found();
    for (uint64_t a = STACK; a < frame; a += 8) { int k = 0; for (int i = 0; i < 8; i++) k |= stackmark[a - STACK + i];
        if (k) { uint64_t v; memcpy(&v, stack + (a - STACK), 8); printf("left %lld %016llx %llx\n", (long long)(frame - a), v, LOW + writer[(a - STACK) / 8]); } }
    for (long a = 0; a < END; a += 8) { int k = 0; for (int i = 0; i < 8; i++) k |= imagemark[a + i]; if (k) printf("data %llx\n", LOW + a); }
    for (long i = 0; i < COUNT; i++) if (deep[i]) printf("stack %llx %u\n", LOW + 4 * i, deep[i]);
    return 0; }
