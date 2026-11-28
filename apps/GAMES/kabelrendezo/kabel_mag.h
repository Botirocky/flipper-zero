#pragma once
#include <stdbool.h>
#include <stdint.h>
#include <string.h>

#define KABEL_MAX_SZ 9
#define KABEL_MAX_M  5
#define KABEL_MAX    (KABEL_MAX_SZ * KABEL_MAX_M)

typedef struct {
    uint8_t sz;
    uint8_t m;
    uint8_t szerver;
    uint8_t mezo[KABEL_MAX];
    bool aram[KABEL_MAX];
} Kabel;

static const int8_t kabel_dx[4] = {0, 1, 0, -1};
static const int8_t kabel_dy[4] = {-1, 0, 1, 0};

static inline uint8_t kabel_forgat(uint8_t m) {
    return ((m << 1) | (m >> 3)) & 15;
}

static inline int kabel_szomszed(const Kabel* k, int i, int irany) {
    int x = i % k->sz + kabel_dx[irany], y = i / k->sz + kabel_dy[irany];
    if(x < 0 || y < 0 || x >= k->sz || y >= k->m) return -1;
    return y * k->sz + x;
}

static inline bool kabel_aram(Kabel* k) {
    uint8_t sor[KABEL_MAX];
    int eleje = 0, vege = 0, db = k->sz * k->m;
    memset(k->aram, 0, sizeof(k->aram));
    k->aram[k->szerver] = true;
    sor[vege++] = k->szerver;
    while(eleje < vege) {
        int i = sor[eleje++];
        for(int d = 0; d < 4; d++) {
            if(!(k->mezo[i] & (1 << d))) continue;
            int n = kabel_szomszed(k, i, d);
            if(n < 0 || k->aram[n] || !(k->mezo[n] & (1 << ((d + 2) % 4)))) continue;
            k->aram[n] = true;
            sor[vege++] = n;
        }
    }
    return vege == db;
}

static inline void kabel_fa(Kabel* k, uint8_t sz, uint8_t m, uint32_t (*veletlen)(void)) {
    uint8_t hatar[KABEL_MAX];
    bool kesz[KABEL_MAX] = {false};
    int hatar_db = 0;
    k->sz = sz;
    k->m = m;
    k->szerver = (m / 2) * sz + sz / 2;
    memset(k->mezo, 0, sizeof(k->mezo));
    kesz[k->szerver] = true;
    hatar[hatar_db++] = k->szerver;
    while(hatar_db) {
        int h = veletlen() % hatar_db;
        int i = hatar[h];
        int jelolt[4], jelolt_db = 0;
        for(int d = 0; d < 4; d++) {
            int n = kabel_szomszed(k, i, d);
            if(n >= 0 && !kesz[n]) jelolt[jelolt_db++] = d;
        }
        int foka = 0;
        for(int d = 0; d < 4; d++) foka += (k->mezo[i] >> d) & 1;
        if(!jelolt_db || foka >= 3) {
            hatar[h] = hatar[--hatar_db];
            continue;
        }
        int d = jelolt[veletlen() % jelolt_db];
        int n = kabel_szomszed(k, i, d);
        k->mezo[i] |= 1 << d;
        k->mezo[n] |= 1 << ((d + 2) % 4);
        kesz[n] = true;
        hatar[hatar_db++] = n;
    }
}

static inline void kabel_general(Kabel* k, uint8_t sz, uint8_t m, uint32_t (*veletlen)(void)) {
    kabel_fa(k, sz, m, veletlen);
    do {
        for(int i = 0; i < sz * m; i++) {
            int f = veletlen() % 4;
            while(f--) k->mezo[i] = kabel_forgat(k->mezo[i]);
        }
    } while(kabel_aram(k));
}
