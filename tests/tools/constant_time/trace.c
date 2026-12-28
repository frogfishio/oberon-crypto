/* The recorder and the small part of the Oberon runtime that a heap-free client needs. See trace.capt. */
#define _GNU_SOURCE
#include <math.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct site { int kind, base, index, extend, shift; const char *text; };
#ifdef PLAIN
static const struct site sites[1];
#else
#include "sites.h"
#endif

enum { MOST = 1 << 25 };
/* One event: 24 bits for the place and 40 for a hash of the address or the operands, so that long records stay small.
   Two different events look the same once in 2^40. */
struct event { uint64_t site : 24, hash : 40; };
static struct event *first;
static size_t count, length;
static const char *name;
static int on, round_, failures, runs, found, open_;
static uint64_t seed = 88172645463325252ull;

/* STRING and BYTES values live here one after the other. Each run makes new ones, at other places. So an address in here counts as the value it lies in and how far
   from its start: the number of the value within this run, or, for one made before, its length only. */
static uint8_t values[1 << 26] __attribute__((aligned(16)));
static struct { size_t start; int64_t n; } made[1 << 18];
static size_t used, many, before;
static uint64_t place_of(uint64_t a) {
  if (a < (uintptr_t)values || a >= (uintptr_t)values + used) return a;
  size_t at = a - (uintptr_t)values, low = 0, high = many;
  while (high - low > 1) { size_t m = (low + high) / 2; if (made[m].start <= at) low = m; else high = m; }
  uint64_t which = low >= before ? 1ull << 30 | (low - before) : (uint64_t)made[low].n;
  return 1ull << 63 | which << 32 | (at - made[low].start);
}

/* r holds x0 to x30, then sp. */
void ct_record(uint32_t n, const uint64_t *r) {
  if (!on) return;
  const struct site *s = sites + n;
  uint64_t base = s->base == 32 ? 0 : r[s->base], index = s->index == 32 ? 0 : r[s->index];
  uint64_t a = 0, b = 0;
  if (s->kind == 1) {
    if (s->extend == 1) index = (uint32_t)index;
    if (s->extend == 2) index = (int64_t)(int32_t)index;
    a = place_of(base + (index << s->shift));
  } else if (s->kind == 2) { a = base; b = index; }
  else if (s->kind == 3) { a = place_of(r[0]); b = strstr(s->text, "bzero") ? r[1] : place_of(r[1]) ^ r[2] << 1; }
  struct event e = {n, ((a * 0x9e3779b97f4a7c15ull ^ b) * 0xd6e8feb86659fd93ull) >> 24};
  if (count >= MOST) { fprintf(stderr, "%s: record too long\n", name); exit(3); }
  if (round_ == 0) first[count] = e;
  else if (on == 1 && (count >= length || memcmp(first + count, &e, sizeof e))) {
    on = 2; if (found++ == 0) printf("FOLLOWS A SECRET  %s, run %d, event %zu\n  %s\n", name, round_, count, s->text);
    if (found == 1 && count < length) printf("  first run: %s\n", sites[first[count].site].text);
  }
  count++;
}

#ifndef PLAIN
__asm__(".globl _ct_site\n.p2align 2\n_ct_site:\n"
  "sub sp, sp, #784\n"
  "stp x0, x1, [sp]\nstp x2, x3, [sp, #16]\nstp x4, x5, [sp, #32]\nstp x6, x7, [sp, #48]\n"
  "stp x8, x9, [sp, #64]\nstp x10, x11, [sp, #80]\nstp x12, x13, [sp, #96]\nstp x14, x15, [sp, #112]\n"
  "ldr x0, [sp, #784]\nstp x0, x17, [sp, #128]\nstp x18, x19, [sp, #144]\nstp x20, x21, [sp, #160]\n"
  "stp x22, x23, [sp, #176]\nstp x24, x25, [sp, #192]\nstp x26, x27, [sp, #208]\nstp x28, x29, [sp, #224]\n"
  "ldr x0, [sp, #792]\nadd x1, sp, #928\nstp x0, x1, [sp, #240]\n"
  "mrs x0, nzcv\nstr x30, [sp, #256]\nstr x0, [sp, #264]\n"
  "stp q0, q1, [sp, #272]\nstp q2, q3, [sp, #304]\nstp q4, q5, [sp, #336]\nstp q6, q7, [sp, #368]\n"
  "stp q8, q9, [sp, #400]\nstp q10, q11, [sp, #432]\nstp q12, q13, [sp, #464]\nstp q14, q15, [sp, #496]\n"
  "stp q16, q17, [sp, #528]\nstp q18, q19, [sp, #560]\nstp q20, q21, [sp, #592]\nstp q22, q23, [sp, #624]\n"
  "stp q24, q25, [sp, #656]\nstp q26, q27, [sp, #688]\nstp q28, q29, [sp, #720]\nstp q30, q31, [sp, #752]\n"
  "mov w0, w16\nmov x1, sp\nbl _ct_record\n"
  "ldp q0, q1, [sp, #272]\nldp q2, q3, [sp, #304]\nldp q4, q5, [sp, #336]\nldp q6, q7, [sp, #368]\n"
  "ldp q8, q9, [sp, #400]\nldp q10, q11, [sp, #432]\nldp q12, q13, [sp, #464]\nldp q14, q15, [sp, #496]\n"
  "ldp q16, q17, [sp, #528]\nldp q18, q19, [sp, #560]\nldp q20, q21, [sp, #592]\nldp q22, q23, [sp, #624]\n"
  "ldp q24, q25, [sp, #656]\nldp q26, q27, [sp, #688]\nldp q28, q29, [sp, #720]\nldp q30, q31, [sp, #752]\n"
  "ldr x30, [sp, #256]\nldr x0, [sp, #264]\nmsr nzcv, x0\n"
  "ldp x0, x1, [sp]\nldp x2, x3, [sp, #16]\nldp x4, x5, [sp, #32]\nldp x6, x7, [sp, #48]\n"
  "ldp x8, x9, [sp, #64]\nldp x10, x11, [sp, #80]\nldp x12, x13, [sp, #96]\nldp x14, x15, [sp, #112]\n"
  "ldr x17, [sp, #136]\nadd sp, sp, #784\nret\n");
#endif

/* The client brackets each run of an operation with these and draws its secrets between runs. */
/* What was found and never reported counts as well. */
static void settle(void) { if (open_ && found) { failures++; printf("UNEXPECTED  %s was never reported\n", name); } open_ = 0; }
void ct_begin(const char *operation) {
  if (!first) first = malloc(sizeof *first * MOST);
  if (!name || strcmp(name, operation)) { settle(); name = strdup(operation); round_ = 0; found = 0; runs++; }
  count = 0; before = many; on = 1; open_ = 1;
}
void ct_end(void) {
  if (round_ == 0) { length = count; }
  else if (on == 1 && count != length) { found++; printf("FOLLOWS A SECRET  %s: record is shorter\n", name); }
  on = 0; round_++;
}
/* Round 0 is all zeros, round 1 all ones, the rest random. The client passes the round. */
void ct_secret(int64_t round, uint8_t *data, size_t n) {
  for (size_t i = 0; i < n; i++) {
    seed ^= seed << 13; seed ^= seed >> 7; seed ^= seed << 17;
    data[i] = round == 0 ? 0 : round == 1 ? 255 : (uint8_t)(seed >> 32);
  }
}
/* A control must be found out, everything else must not. */
void ct_report(int32_t control) {
#ifndef PLAIN
  if (round_) printf("%-28s %7zu events, %d runs\n", name, length, round_);
  /* Nothing recorded, or nothing to compare it with, is no result. */
  if (length == 0 || round_ < 2) { failures++; printf("UNEXPECTED  nothing was compared\n"); }
#endif
#ifdef PLAIN
  control = 0;
#endif
  open_ = 0;
  if (control ? !found : found) { failures++; printf("UNEXPECTED\n"); }
}

/* How many pieces of the secret does the stack still hold, live or dead, outside the array itself?
   Looks for any 8 bytes in a row, also reversed, for its 32-bit words, alone or widened to 64 bits,
   and for the two forms in which HMAC hashes a key. */
/* With wide, data is an array of 64-bit numbers instead, and two of them side by side are looked for. */
struct search { const uint8_t *copy, *low, *data; size_t size, n; int64_t hits; int32_t wide; };
static void *search(void *argument) {
  struct search *q = argument;
  for (size_t o = 0; o + 8 <= q->size; o++) {
    const uint8_t *p = q->low + o;
    uint64_t seen, want[6];
    if (p + 8 > q->data && p < q->data + q->n) continue;
    if (q->wide) {
      if ((uintptr_t)p % 8 || o + 16 > q->size) continue;
      for (size_t i = 0; i + 16 <= q->n; i += 8) if (!memcmp(q->copy + o, q->data + i, 16)) q->hits++;
      continue;
    }
    memcpy(&seen, q->copy + o, 8);
    for (size_t i = 0; i + 8 <= q->n; i++) {
      uint32_t w;
      memcpy(want, q->data + i, 8); memcpy(&w, q->data + i, 4);
      want[1] = __builtin_bswap64(want[0]); want[2] = w; want[3] = __builtin_bswap32(w);
      want[4] = want[0] ^ 0x3636363636363636ull; want[5] = want[0] ^ 0x5c5c5c5c5c5c5c5cull;
      if (seen == want[0] || seen == want[1] || seen == want[4] || seen == want[5] || ((uintptr_t)p % 8 == 0 && (seen == want[2] || seen == want[3]))
        || ((uintptr_t)p % 4 == 0 && i % 4 == 0 && ((uint32_t)seen == w || (uint32_t)seen == __builtin_bswap32(w))))
        q->hits++;
    }
  }
  return 0;
}
/* The stack is copied away and searched on another one, so that the search never finds its own variables. The room for
   the copy is made before the program starts, and ct_residue does nothing before it copies: every call would write over
   the evidence. Its own frame hides the few bytes that it stands on.
   Only the plain program does this: the recorder saves registers on the stack and would be found. */
#ifdef PLAIN
static uint8_t *room, *top;
__attribute__((constructor(500))) static void prepare(void) {
  room = malloc(1 << 23);
#ifdef __APPLE__
  top = pthread_get_stackaddr_np(pthread_self());
#else
  pthread_attr_t a; void *low; size_t size;
  pthread_getattr_np(pthread_self(), &a); pthread_attr_getstack(&a, &low, &size); top = (uint8_t *)low + size;
#endif
  if (!room) { fprintf(stderr, "no room for a copy of the stack\n"); exit(3); }
  memset(room, 1, 1 << 23); /* so that the pages are there */
}
__attribute__((noinline)) static void look(const uint8_t *low, const uint8_t *data, size_t n, int32_t control, int32_t wide) {
  pthread_t thread;
  struct search q = {room, low, data, top - low, n, 0, wide};
  pthread_create(&thread, 0, search, &q); pthread_join(thread, 0);
  if (control ? !q.hits : q.hits != 0) {
    failures++; printf("UNEXPECTED  %s left %lld pieces of a secret on the stack\n", name ? name : "the program", (long long)q.hits);
  }
}
#endif
void ct_residue(const uint8_t *data, size_t n, int32_t control) {
#ifdef PLAIN
  const uint8_t *low = (uint8_t *)__builtin_frame_address(0) - 100000;
  memcpy(room, low, top - low);
  look(low, data, n, control, 0);
#endif
}

/* The same for numbers of 64 bits that are secret one by one. None may be zero, or every zeroed place would be a hit. */
void ct_numbers(const uint8_t *data, size_t n, int32_t control) {
#ifdef PLAIN
  const uint8_t *low = (uint8_t *)__builtin_frame_address(0) - 100000;
  memcpy(room, low, top - low);
  look(low, data, n, control, 1);
#endif
}

/* Is the state that lived there all zero, now that its procedure has returned? The bytes are copied away first, because
   every call writes over the stack. The client puts room between the state and the frames of this. */
static const uint8_t *place; static size_t place_size;
void ct_place(int64_t at, int64_t size) { place = (const uint8_t *)at; place_size = size; }
void ct_gone(int32_t control) {
#ifdef PLAIN
  memcpy(room, place, place_size);
  size_t left = 0;
  for (size_t i = 0; i < place_size; i++) left += room[i] != 0;
  if (control ? !left : left != 0) { failures++; printf("UNEXPECTED  %s left %zu of %zu bytes that are not zero\n", name, left, place_size); }
  else if (control) printf("%s: %zu of %zu bytes found, as it must be\n", name, left, place_size);
#endif
}

/* The optimizer cannot look in here, so the array must be written before. */
void ct_use(uint8_t *data, size_t n) {}

const void *rt_location;
static void die(const char *what) { on = 0; fprintf(stderr, "%s near %.80s\n", what, (const char *)rt_location); _Exit(9); }
void rt_trap(int code) { die("trap"); }
void rt_bounds(long i, long n) { die("bounds"); }
void rt_shape(long i, long n) { die("shape"); }
void rt_live(void *p) {}
/* A heap for clients that need one: always the same places, and a freed record must be all zero.
   A STRING or BYTES value never moves and is never freed, so it is only fit for a short run. Its own code is not followed. */
static uint8_t pool[64][65536]; static int taken[64];
void rt_heap_start(void) {}
void *rt_new(int64_t size, int64_t align, int64_t kind, void *drop) {
  for (int i = 0; i < 64 && size <= 65536; i++) if (!taken[i]) { taken[i] = 1; memset(pool[i], 0, 65536); return pool[i]; }
  die("no memory for the heap"); return 0;
}
void rt_free(void *p) {
  long i = ((uint8_t *)p - pool[0]) / 65536;
  for (int j = 0; j < 65536; j++) if (pool[i][j]) { failures++; printf("UNEXPECTED  %s freed a page that still holds data\n", name); break; }
  taken[i] = 0;
}
void *rt_resolve_checked(void *p, int64_t kind, void *type) { return p; }
void rt_check(void *p, int64_t kind, void *type) {}
void rt_retain(void *p) {}
void rt_release(void *p) {}
/* Code of Oberon 1.3.1 reads the length, 8 bytes from the start, and the items, 32 bytes from it, without a call: 4 bytes for a character, one for a byte. */
typedef struct { int64_t unused, n, bytes, more; uint8_t item[]; } Value;
static uint32_t get(const Value *v, int64_t i) { return v->bytes ? v->item[i] : ((const uint32_t *)v->item)[i]; }
static void put(Value *v, int64_t i, uint32_t x) { if (v->bytes) v->item[i] = (uint8_t)x; else ((uint32_t *)v->item)[i] = x; }
static Value *value(int64_t n, int bytes) {
  size_t size = (sizeof(Value) + (size_t)n * 4 + 15) & ~(size_t)15;
  if (used + size > sizeof values || many >= sizeof made / sizeof *made) die("no memory for values");
  Value *v = (Value *)(values + used); made[many].start = used; made[many].n = n; many++; used += size;
  v->n = n; v->bytes = bytes; return v;
}
void *rt_literal(const uint8_t *p, int64_t n) {
  if (n == 0) return 0;
  Value *v = value(n, 0); for (int64_t i = 0; i < n; i++) { if (p[i] > 127) die("a literal that is not ASCII"); put(v, i, p[i]); }
  return v;
}
void *rt_char(uint32_t c) { Value *v = value(1, 0); put(v, 0, c); return v; }
int64_t rt_len(const Value *v) { return v ? v->n : 0; }
uint32_t rt_at(const Value *v, int64_t i) { if (i < 0 || i >= rt_len(v)) die("index"); return get(v, i); }
void *rt_concat(Value *a, Value *b) {
  if (!a) return b;
  if (!b) return a;
  if (a->bytes != b->bytes) die("STRING and BYTES");
  Value *v = value(a->n + b->n, a->bytes); for (int64_t i = 0; i < v->n; i++) put(v, i, i < a->n ? get(a, i) : get(b, i - a->n));
  return v;
}
void *rt_append_literal(Value *a, const uint8_t *p, int64_t n) { return rt_concat(a, rt_literal(p, n)); }
int64_t rt_compare(const Value *a, const Value *b) {
  for (int64_t i = 0; i < rt_len(a) && i < rt_len(b); i++) if (get(a, i) != get(b, i)) return get(a, i) < get(b, i) ? -1 : 1;
  return (rt_len(a) > rt_len(b)) - (rt_len(a) < rt_len(b));
}
/* Oberon 1.3.1 asks this where 1.2.0 asked rt_compare. */
double rt_frexp(double x, int32_t *exponent) { return frexp(x, exponent); }
int64_t rt_equal(const Value *a, const Value *b) { return rt_compare(a, b) == 0; }
void *rt_buffer(const void *p, int64_t n, int chars) {
  int64_t used = n; if (chars) for (used = 0; used < n && ((const uint32_t *)p)[used]; used++) {}
  if (used == 0) return 0;
  Value *v = value(used, !chars); for (int64_t i = 0; i < used; i++) put(v, i, chars ? ((const uint32_t *)p)[i] : ((const uint8_t *)p)[i]);
  return v;
}
/* Writing numbers as text needs these. No client does it. */
double rt_floor(double x) { die("a real number"); return 0; }
double rt_ldexp(double x, int64_t n) { die("a real number"); return 0; }
int rt_stack_install(void) { return 1; }
void rt_stack_failure(void) { die("stack"); }
int64_t rt_frame(void) { return 0; }
void rt_leave(int64_t f) {}
/* An address is only ever filled here, so the plain one will do. */
int64_t rt_stack_adr(void *a, uint8_t *p, void *c, int64_t n, void *e) { return (int64_t)p; }
int64_t rt_adr(void *a, uint8_t *p, void *c, int64_t n) { return (int64_t)p; }
void rt_fill(int64_t p, uint8_t b, int64_t n) { memset((void *)p, b, n); }

#ifdef __APPLE__
int start(void) __asm__("_ob.private.main");
#else
int start(void) __asm__("main");
#endif
static int all(void) {
  int status = start();
  settle(); if (!runs) failures++;
  printf("%d operations, %d unexpected results, client status %d\n", runs, failures, status);
  return failures != 0 || status != 0;
}
#ifdef __APPLE__
int main(void) { return all(); }
#else
/* On Linux the client itself has the name main, so this runs before it and never lets it start again. */
__attribute__((constructor(1000))) static void instead(void) { exit(all()); }
#endif
