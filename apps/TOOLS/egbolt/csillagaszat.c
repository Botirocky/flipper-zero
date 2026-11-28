#include "csillagaszat.h"
#include <math.h>

typedef struct {
    double n0, n1, i0, i1, w0, w1, a0, a1, e0, e1, m0, m1;
} Elem;

static const Elem elem[TestDb] = {
    {0.0L, 0.0L, 0.0L, 0.0L, 282.9404L, 4.70935E-5L, 1.0L, 0.0L, 0.016709L, -1.151E-9L, 356.0470L, 0.9856002585L},
    {125.1228L, -0.0529538083L, 5.1454L, 0.0L, 318.0634L, 0.1643573223L, 60.2666L, 0.0L, 0.0549L, 0.0L, 115.3654L,
     13.0649929509L},
    {48.3313L, 3.24587E-5L, 7.0047L, 5.00E-8L, 29.1241L, 1.01444E-5L, 0.387098L, 0.0L, 0.205635L, 5.59E-10L,
     168.6562L, 4.0923344368L},
    {76.6799L, 2.46590E-5L, 3.3946L, 2.75E-8L, 54.8910L, 1.38374E-5L, 0.723330L, 0.0L, 0.006773L, -1.302E-9L,
     48.0052L, 1.6021302244L},
    {49.5574L, 2.11081E-5L, 1.8497L, -1.78E-8L, 286.5016L, 2.92961E-5L, 1.523688L, 0.0L, 0.093405L, 2.516E-9L,
     18.6021L, 0.5240207766L},
    {100.4542L, 2.76854E-5L, 1.3030L, -1.557E-7L, 273.8777L, 1.64505E-5L, 5.20256L, 0.0L, 0.048498L,
     4.469E-9L, 19.8950L, 0.0830853001L},
    {113.6634L, 2.38980E-5L, 2.4886L, -1.081E-7L, 339.3939L, 2.97661E-5L, 9.55475L, 0.0L, 0.055546L,
     -9.499E-9L, 316.9670L, 0.0334442282L},
    {74.0005L, 1.3978E-5L, 0.7733L, 1.9E-8L, 96.6612L, 3.0565E-5L, 19.18171L, -1.55E-8L, 0.047318L, 7.45E-9L,
     142.5905L, 0.011725806L},
    {131.7806L, 3.0173E-5L, 1.7700L, -2.55E-7L, 272.8461L, -6.027E-6L, 30.05826L, 3.313E-8L, 0.008606L,
     2.15E-9L, 260.2471L, 0.005995147L},
};

static float szog(double fok) {
    fok -= 360.0L * (double)(int32_t)(fok / 360.0L);
    if(fok < 0) fok += 360.0L;
    return (float)fok * CS_RAD;
}

double cs_napszam(int ev, int ho, int nap, float ut_ora) {
    int d = 367 * ev - (7 * (ev + ((ho + 9) / 12))) / 4 + (275 * ho) / 9 + nap - 730530;
    return (double)d + (double)ut_ora / 24.0L;
}

static float kozep_anomalia(Test t, double d) {
    return szog(elem[t].m0 + elem[t].m1 * d);
}

static void palya(Test t, double d, float* x, float* y, float* z) {
    const Elem* el = &elem[t];
    float n = szog(el->n0 + el->n1 * d);
    float i = (float)(el->i0 + el->i1 * d) * CS_RAD;
    float w = szog(el->w0 + el->w1 * d);
    float a = (float)(el->a0 + el->a1 * d);
    float e = (float)(el->e0 + el->e1 * d);
    float m = kozep_anomalia(t, d);
    float ea = m + e * sinf(m) * (1.0f + e * cosf(m));
    for(int k = 0; k < 6; k++) ea -= (ea - e * sinf(ea) - m) / (1.0f - e * cosf(ea));
    float xv = a * (cosf(ea) - e);
    float yv = a * sqrtf(1.0f - e * e) * sinf(ea);
    float v = atan2f(yv, xv);
    float r = sqrtf(xv * xv + yv * yv);
    float vw = v + w;
    *x = r * (cosf(n) * cosf(vw) - sinf(n) * sinf(vw) * cosf(i));
    *y = r * (sinf(n) * cosf(vw) + cosf(n) * sinf(vw) * cosf(i));
    *z = r * sinf(vw) * sinf(i);
}

static void zavar(float* x, float* y, float* z, float dlon_fok, float dlat_fok, float dr) {
    float r = sqrtf(*x * *x + *y * *y + *z * *z);
    float lon = atan2f(*y, *x) + dlon_fok * CS_RAD;
    float lat = asinf(*z / r) + dlat_fok * CS_RAD;
    r += dr;
    *x = r * cosf(lat) * cosf(lon);
    *y = r * cosf(lat) * sinf(lon);
    *z = r * sinf(lat);
}

static void ekliptikai(Test t, double d, float* x, float* y, float* z) {
    float xs, ys, zs;
    palya(TestNap, d, &xs, &ys, &zs);
    if(t == TestNap) {
        *x = xs;
        *y = ys;
        *z = 0;
        return;
    }
    palya(t, d, x, y, z);
    if(t == TestHold) {
        float ms = kozep_anomalia(TestNap, d);
        float mm = kozep_anomalia(TestHold, d);
        float nm = szog(elem[TestHold].n0 + elem[TestHold].n1 * d);
        float ls = szog(elem[TestNap].m0 + elem[TestNap].m1 * d + elem[TestNap].w0 +
                        elem[TestNap].w1 * d);
        float lm = szog(elem[TestHold].m0 + elem[TestHold].m1 * d + elem[TestHold].w0 +
                        elem[TestHold].w1 * d + elem[TestHold].n0 + elem[TestHold].n1 * d);
        float dd = lm - ls;
        float f = lm - nm;
        float dlon = -1.274f * sinf(mm - 2 * dd) + 0.658f * sinf(2 * dd) - 0.186f * sinf(ms) -
                     0.059f * sinf(2 * mm - 2 * dd) - 0.057f * sinf(mm - 2 * dd + ms) +
                     0.053f * sinf(mm + 2 * dd) + 0.046f * sinf(2 * dd - ms) +
                     0.041f * sinf(mm - ms) - 0.035f * sinf(dd) - 0.031f * sinf(mm + ms) -
                     0.015f * sinf(2 * f - 2 * dd) + 0.011f * sinf(mm - 4 * dd);
        float dlat = -0.173f * sinf(f - 2 * dd) - 0.055f * sinf(mm - f - 2 * dd) -
                     0.046f * sinf(mm + f - 2 * dd) + 0.033f * sinf(f + 2 * dd) +
                     0.017f * sinf(2 * mm + f);
        float dr = -0.58f * cosf(mm - 2 * dd) - 0.46f * cosf(2 * dd);
        zavar(x, y, z, dlon, dlat, dr);
        return;
    }
    if(t == TestJupiter || t == TestSzaturnusz || t == TestUranusz) {
        float mj = kozep_anomalia(TestJupiter, d);
        float ms = kozep_anomalia(TestSzaturnusz, d);
        float mu = kozep_anomalia(TestUranusz, d);
        float dlon = 0, dlat = 0;
        if(t == TestJupiter) {
            dlon = -0.332f * sinf(2 * mj - 5 * ms - 67.6f * CS_RAD) -
                   0.056f * sinf(2 * mj - 2 * ms + 21 * CS_RAD) +
                   0.042f * sinf(3 * mj - 5 * ms + 21 * CS_RAD) - 0.036f * sinf(mj - 2 * ms) +
                   0.022f * cosf(mj - ms) + 0.023f * sinf(2 * mj - 3 * ms + 52 * CS_RAD) -
                   0.016f * sinf(mj - 5 * ms - 69 * CS_RAD);
        } else if(t == TestSzaturnusz) {
            dlon = 0.812f * sinf(2 * mj - 5 * ms - 67.6f * CS_RAD) -
                   0.229f * cosf(2 * mj - 4 * ms - 2 * CS_RAD) +
                   0.119f * sinf(mj - 2 * ms - 3 * CS_RAD) +
                   0.046f * sinf(2 * mj - 6 * ms - 69 * CS_RAD) +
                   0.014f * sinf(mj - 3 * ms + 32 * CS_RAD);
            dlat = -0.020f * cosf(2 * mj - 4 * ms - 2 * CS_RAD) +
                   0.018f * sinf(2 * mj - 6 * ms - 49 * CS_RAD);
        } else {
            dlon = 0.040f * sinf(ms - 2 * mu + 6 * CS_RAD) +
                   0.035f * sinf(ms - 3 * mu + 33 * CS_RAD) -
                   0.015f * sinf(mj - mu + 20 * CS_RAD);
        }
        zavar(x, y, z, dlon, dlat, 0);
    }
    *x += xs;
    *y += ys;
}

void cs_hely(Test t, double d, bool j2000, Egi* ki) {
    float x, y, z;
    ekliptikai(t, d, &x, &y, &z);
    if(j2000) {
        float k = (float)(-3.82394E-5L * d) * CS_RAD;
        float xn = x * cosf(k) - y * sinf(k);
        y = x * sinf(k) + y * cosf(k);
        x = xn;
    }
    float ecl = (float)(23.4393L - 3.563E-7L * d) * CS_RAD;
    float ye = y * cosf(ecl) - z * sinf(ecl);
    float ze = y * sinf(ecl) + z * cosf(ecl);
    ki->ra = atan2f(ye, x);
    ki->dec = atan2f(ze, sqrtf(x * x + ye * ye));
    ki->tav = sqrtf(x * x + y * y + z * z);
}

float cs_lst(double d, float hossz_fok) {
    double tort = d - (double)(int32_t)d;
    if(tort < 0) tort += 1.0L;
    return szog(elem[TestNap].m0 + elem[TestNap].m1 * d + elem[TestNap].w0 +
                elem[TestNap].w1 * d + 180.0L + 360.0L * tort + (double)hossz_fok);
}

void cs_horizont(const Egi* e, Test t, float lst, float szel_fok, float* mag, float* az) {
    float h = lst - e->ra;
    float f = szel_fok * CS_RAD;
    float sm = sinf(f) * sinf(e->dec) + cosf(f) * cosf(e->dec) * cosf(h);
    float m = asinf(sm);
    if(t == TestHold) m -= asinf(1.0f / e->tav) * cosf(m);
    *mag = m;
    float a = atan2f(sinf(h), cosf(h) * sinf(f) - tanf(e->dec) * cosf(f)) + CS_PI;
    if(a >= 2 * CS_PI) a -= 2 * CS_PI;
    *az = a;
}

float cs_holdkor(double d, float* megvilagitas) {
    float xs, ys, zs, xm, ym, zm;
    ekliptikai(TestNap, d, &xs, &ys, &zs);
    ekliptikai(TestHold, d, &xm, &ym, &zm);
    float el = atan2f(ym, xm) - atan2f(ys, xs);
    while(el < 0)
        el += 2 * CS_PI;
    while(el >= 2 * CS_PI)
        el -= 2 * CS_PI;
    if(megvilagitas) *megvilagitas = (1.0f - cosf(el)) / 2.0f;
    return el / (2 * CS_PI);
}

int cs_kel_nyugszik(
    Test t,
    double d0,
    float szel_fok,
    float hossz_fok,
    float h0_fok,
    float* kel,
    float* nyugszik) {
    int jelzo = 0;
    float elozo = 0;
    bool fent = false, lent = false;
    for(int k = 0; k <= 144; k++) {
        double d = d0 + k / 144.0L;
        Egi e;
        float m, az;
        cs_hely(t, d, false, &e);
        cs_horizont(&e, t, cs_lst(d, hossz_fok), szel_fok, &m, &az);
        float f = m / CS_RAD - h0_fok;
        if(f > 0)
            fent = true;
        else
            lent = true;
        if(k > 0) {
            float ora = ((k - 1) + elozo / (elozo - f)) / 6.0f;
            if(elozo <= 0 && f > 0 && !(jelzo & KelVan)) {
                *kel = ora;
                jelzo |= KelVan;
            }
            if(elozo > 0 && f <= 0 && !(jelzo & NyugszikVan)) {
                *nyugszik = ora;
                jelzo |= NyugszikVan;
            }
        }
        elozo = f;
    }
    if(!lent) jelzo |= MindigFent;
    if(!fent) jelzo |= MindigLent;
    return jelzo;
}

static int het_napja(int ev, int ho, int nap) {
    static const int t[] = {0, 3, 2, 5, 0, 3, 5, 1, 4, 6, 2, 4};
    if(ho < 3) ev--;
    return (ev + ev / 4 - ev / 100 + ev / 400 + t[ho - 1] + nap) % 7;
}

bool cs_nyari_ido(int ev, int ho, int nap, int ora) {
    if(ho < 3 || ho > 10) return false;
    if(ho > 3 && ho < 10) return true;
    int utolso_vas = 31 - het_napja(ev, ho, 31);
    if(ho == 3) return nap > utolso_vas || (nap == utolso_vas && ora >= 2);
    return nap < utolso_vas || (nap == utolso_vas && ora < 3);
}
