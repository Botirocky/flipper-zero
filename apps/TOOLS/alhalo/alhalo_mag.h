#pragma once
#include <stdint.h>

typedef struct {
    uint32_t maszk;
    uint32_t halozat;
    uint32_t szoro;
    uint32_t elso;
    uint32_t utolso;
    uint32_t gepek;
} Alhalo;

static inline void alhalo_szamol(uint32_t ip, uint8_t elotag, Alhalo* a) {
    a->maszk = elotag ? 0xFFFFFFFFu << (32 - elotag) : 0;
    a->halozat = ip & a->maszk;
    a->szoro = a->halozat | ~a->maszk;
    if(elotag >= 31) {
        a->elso = a->halozat;
        a->utolso = a->szoro;
        a->gepek = elotag == 32 ? 1 : 2;
    } else {
        a->elso = a->halozat + 1;
        a->utolso = a->szoro - 1;
        a->gepek = (a->szoro - a->halozat) - 1;
    }
}

static inline const char* alhalo_tipus(uint32_t ip) {
    uint8_t a = ip >> 24, b = (ip >> 16) & 0xFF;
    if(a == 0) return "Ez a halozat";
    if(a == 10) return "Privat";
    if(a == 100 && b >= 64 && b <= 127) return "CGNAT";
    if(a == 127) return "Loopback";
    if(a == 169 && b == 254) return "Link-local";
    if(a == 172 && b >= 16 && b <= 31) return "Privat";
    if(a == 192 && b == 168) return "Privat";
    if(a >= 240) return "Fenntartott";
    if(a >= 224) return "Multicast";
    return "Publikus";
}

static inline char alhalo_osztaly(uint32_t ip) {
    uint8_t a = ip >> 24;
    return a < 128 ? 'A' : (a < 192 ? 'B' : (a < 224 ? 'C' : (a < 240 ? 'D' : 'E')));
}
