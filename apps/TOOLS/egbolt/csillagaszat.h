#pragma once
#include <stdbool.h>
#include <stdint.h>

#define CS_PI  3.14159265f
#define CS_RAD 0.017453293f

typedef enum {
    TestNap,
    TestHold,
    TestMerkur,
    TestVenusz,
    TestMars,
    TestJupiter,
    TestSzaturnusz,
    TestUranusz,
    TestNeptunusz,
    TestDb,
} Test;

typedef struct {
    float ra;
    float dec;
    float tav;
} Egi;

typedef enum {
    KelVan = 1,
    NyugszikVan = 2,
    MindigFent = 4,
    MindigLent = 8,
} KelJelzo;

double cs_napszam(int ev, int ho, int nap, float ut_ora);
void cs_hely(Test t, double d, bool j2000, Egi* ki);
float cs_lst(double d, float hossz_fok);
void cs_horizont(const Egi* e, Test t, float lst, float szel_fok, float* mag, float* az);
float cs_holdkor(double d, float* megvilagitas);
int cs_kel_nyugszik(
    Test t,
    double d0,
    float szel_fok,
    float hossz_fok,
    float h0_fok,
    float* kel,
    float* nyugszik);
bool cs_nyari_ido(int ev, int ho, int nap, int ora);
