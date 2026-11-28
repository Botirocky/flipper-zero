#include <furi.h>
#include <furi_hal.h>
#include <gui/gui.h>
#include <gui/elements.h>
#include <input/input.h>
#include <storage/storage.h>
#include <datetime/datetime.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

#include "csillagaszat.h"
#include "csillagok.h"

#define BEALLITAS_FAJL APP_DATA_PATH("beallitas.bin")
#define JEL            0x45474231
#define ZONA_AUTO      99
#define EGYS           32767.0f

typedef enum {
    KepMenu,
    KepTerkep,
    KepEjjel,
    KepBolygok,
    KepBeallitas,
    KepSugo,
} Kepernyo;

typedef struct {
    const char* nev;
    int16_t szel;
    int16_t hossz;
} Varos;

static const Varos varosok[] = {
    {"Budapest", 475, 190},      {"Debrecen", 475, 216},   {"Szeged", 463, 201},
    {"Miskolc", 481, 208},       {"Pecs", 461, 182},       {"Gyor", 477, 176},
    {"Nyiregyhaza", 480, 217},   {"Kecskemet", 469, 197},  {"Szekesfehervar", 472, 184},
    {"Szombathely", 472, 166},   {"Szolnok", 472, 202},    {"Eger", 479, 204},
    {"Veszprem", 471, 179},      {"Sopron", 477, 166},     {"Zalaegerszeg", 468, 168},
    {"Kaposvar", 464, 178},      {"Bekescsaba", 467, 211}, {"Tatabanya", 476, 184},
    {"Salgotarjan", 481, 198},   {"Szekszard", 463, 187},  {"Nagykanizsa", 465, 170},
    {"Dunaujvaros", 470, 189},   {"Baja", 462, 190},       {"Hodmezovasarhely", 464, 203},
};
#define VAROS_DB ((uint8_t)COUNT_OF(varosok))

typedef struct {
    uint32_t jel;
    int16_t szel;
    int16_t hossz;
    int8_t zona;
    uint8_t varos;
} Beallitas;

typedef struct {
    int jelzo;
    float kel;
    float nyug;
} KelNy;

typedef struct {
    float r[3], u[3], f[3], fel[3];
    float nr[3], nu[3], nf[3];
    float s;
} Vetites;

typedef struct {
    FuriMessageQueue* sor;
    ViewPort* vp;
    Gui* gui;
    FuriMutex* zar;
    Beallitas b;
    Kepernyo kep;
    uint8_t menu;
    uint8_t mezo;
    uint8_t gorget;
    float az0;
    float mag0;
    uint8_t zoom;
    bool ido_mod;
    int32_t eltolas;
    DateTime helyi;
    double d;
    float lst;
    int zona;
    Egi test[TestDb];
    float tmag[TestDb];
    float taz[TestDb];
    float holdkor;
    float holdfeny;
    DateTime ejjel_nap;
    KelNy nap, sotet, hold;
    float ejjel_kor, ejjel_feny;
    KelNy bolygo[TestDb];
    int bolygo_alap;
} App;

static const char* const menu_elemek[] = {"Csillagterkep", "Ma ejjel", "Bolygok", "Beallitas", "Sugo"};
static const char* const test_nev[TestDb] =
    {"Nap", "Hold", "Merkur", "Venusz", "Mars", "Jupiter", "Szaturnusz", "Uranusz", "Neptunusz"};
static const char* const test_rov[TestDb] = {"", "", "Me", "V", "Ma", "J", "Sz", "U", "N"};
static const char* const egtaj[] = {"E", "EK", "K", "DK", "D", "DNy", "Ny", "ENy"};
static const float zoom_fov[] = {120.0f, 70.0f, 35.0f};
static const uint8_t zoom_mag[] = {58, 64, 68};
static const uint8_t zoom_rang[] = {1, 2, 3};

static float szel(const App* a) {
    return a->b.szel / 10.0f;
}

static float hossz(const App* a) {
    return a->b.hossz / 10.0f;
}

static int zona_szamol(const App* a, const DateTime* dt) {
    if(a->b.zona != ZONA_AUTO) return a->b.zona;
    return cs_nyari_ido(dt->year, dt->month, dt->day, dt->hour) ? 2 : 1;
}

static void ido_frissit(App* a) {
    DateTime most;
    furi_hal_rtc_get_datetime(&most);
    int64_t ts = (int64_t)datetime_datetime_to_timestamp(&most) + (int64_t)a->eltolas * 60;
    datetime_timestamp_to_datetime((uint32_t)ts, &a->helyi);
    a->zona = zona_szamol(a, &a->helyi);
    float ut = a->helyi.hour + a->helyi.minute / 60.0f + a->helyi.second / 3600.0f - a->zona;
    a->d = cs_napszam(a->helyi.year, a->helyi.month, a->helyi.day, ut);
    a->lst = cs_lst(a->d, hossz(a));
    for(int t = 0; t < TestDb; t++) {
        cs_hely(t, a->d, true, &a->test[t]);
        cs_horizont(&a->test[t], t, a->lst, szel(a), &a->tmag[t], &a->taz[t]);
    }
    a->holdkor = cs_holdkor(a->d, &a->holdfeny);
}

static void ejjel_szamol(App* a) {
    DateTime del = a->helyi;
    del.hour = 12;
    del.minute = 0;
    del.second = 0;
    uint32_t ts = datetime_datetime_to_timestamp(&del);
    if(a->helyi.hour < 12) ts -= 86400;
    datetime_timestamp_to_datetime(ts, &del);
    a->ejjel_nap = del;
    double d0 = cs_napszam(del.year, del.month, del.day, 12.0f - zona_szamol(a, &del));
    a->nap.jelzo =
        cs_kel_nyugszik(TestNap, d0, szel(a), hossz(a), -0.833f, &a->nap.kel, &a->nap.nyug);
    a->sotet.jelzo =
        cs_kel_nyugszik(TestNap, d0, szel(a), hossz(a), -18.0f, &a->sotet.kel, &a->sotet.nyug);
    a->hold.jelzo =
        cs_kel_nyugszik(TestHold, d0, szel(a), hossz(a), -0.833f, &a->hold.kel, &a->hold.nyug);
    a->ejjel_kor = cs_holdkor(d0 + 0.5L, &a->ejjel_feny);
}

static void bolygo_szamol(App* a) {
    a->bolygo_alap = a->helyi.hour * 60 + a->helyi.minute;
    for(int t = 0; t < TestDb; t++) {
        a->bolygo[t].jelzo = cs_kel_nyugszik(
            t,
            a->d,
            szel(a),
            hossz(a),
            t <= TestHold ? -0.833f : -0.567f,
            &a->bolygo[t].kel,
            &a->bolygo[t].nyug);
    }
}

static void beallitas_tolt(App* a) {
    a->b.jel = JEL;
    a->b.szel = varosok[0].szel;
    a->b.hossz = varosok[0].hossz;
    a->b.zona = ZONA_AUTO;
    a->b.varos = 0;
    Storage* s = furi_record_open(RECORD_STORAGE);
    File* f = storage_file_alloc(s);
    if(storage_file_open(f, BEALLITAS_FAJL, FSAM_READ, FSOM_OPEN_EXISTING)) {
        Beallitas b;
        if(storage_file_read(f, &b, sizeof(b)) == sizeof(b) && b.jel == JEL && b.szel >= -900 &&
           b.szel <= 900 && b.hossz >= -1800 && b.hossz <= 1800 && b.varos <= VAROS_DB &&
           (b.zona == ZONA_AUTO || (b.zona >= -12 && b.zona <= 14)))
            a->b = b;
    }
    storage_file_close(f);
    storage_file_free(f);
    furi_record_close(RECORD_STORAGE);
}

static void beallitas_ment(App* a) {
    Storage* s = furi_record_open(RECORD_STORAGE);
    File* f = storage_file_alloc(s);
    if(storage_file_open(f, BEALLITAS_FAJL, FSAM_WRITE, FSOM_CREATE_ALWAYS))
        storage_file_write(f, &a->b, sizeof(a->b));
    storage_file_close(f);
    storage_file_free(f);
    furi_record_close(RECORD_STORAGE);
}

static void vetites_keszit(Vetites* v, const App* a) {
    float fi = szel(a) * CS_RAD;
    float sl = sinf(a->lst), cl = cosf(a->lst), sf = sinf(fi), cf = cosf(fi);
    float n[3] = {-sf * cl, -sf * sl, cf};
    float e[3] = {-sl, cl, 0};
    float f[3] = {cf * cl, cf * sl, sf};
    float sa = sinf(a->az0), ca = cosf(a->az0), sm = sinf(a->mag0), cm = cosf(a->mag0);
    v->nf[0] = cm * ca;
    v->nf[1] = cm * sa;
    v->nf[2] = sm;
    v->nr[0] = -sa;
    v->nr[1] = ca;
    v->nr[2] = 0;
    v->nu[0] = -sm * ca;
    v->nu[1] = -sm * sa;
    v->nu[2] = cm;
    for(int j = 0; j < 3; j++) {
        v->r[j] = v->nr[0] * n[j] + v->nr[1] * e[j] + v->nr[2] * f[j];
        v->u[j] = v->nu[0] * n[j] + v->nu[1] * e[j] + v->nu[2] * f[j];
        v->f[j] = v->nf[0] * n[j] + v->nf[1] * e[j] + v->nf[2] * f[j];
        v->fel[j] = f[j];
    }
    v->s = 64.0f / tanf(zoom_fov[a->zoom] * CS_RAD / 4.0f);
}

static bool vetit_sik(
    const float* r,
    const float* u,
    const float* f,
    float s,
    float x,
    float y,
    float z,
    float egys,
    float* sx,
    float* sy) {
    float n = egys + f[0] * x + f[1] * y + f[2] * z;
    if(n < egys * 0.25f) return false;
    *sx = 64.0f + s * (r[0] * x + r[1] * y + r[2] * z) / n;
    *sy = 32.0f - s * (u[0] * x + u[1] * y + u[2] * z) / n;
    return true;
}

static bool vetit(const Vetites* v, float x, float y, float z, float egys, float* sx, float* sy) {
    return vetit_sik(v->r, v->u, v->f, v->s, x, y, z, egys, sx, sy);
}

static bool vag(float* x0, float* y0, float* x1, float* y1) {
    float t0 = 0, t1 = 1, dx = *x1 - *x0, dy = *y1 - *y0;
    float p[4] = {-dx, dx, -dy, dy};
    float q[4] = {*x0, 127.0f - *x0, *y0, 63.0f - *y0};
    for(int i = 0; i < 4; i++) {
        if(fabsf(p[i]) < 1e-6f) {
            if(q[i] < 0) return false;
        } else {
            float t = q[i] / p[i];
            if(p[i] < 0) {
                if(t > t1) return false;
                if(t > t0) t0 = t;
            } else {
                if(t < t0) return false;
                if(t < t1) t1 = t;
            }
        }
    }
    *x1 = *x0 + t1 * dx;
    *y1 = *y0 + t1 * dy;
    *x0 += t0 * dx;
    *y0 += t0 * dy;
    return true;
}

static void vonal(Canvas* c, float x0, float y0, float x1, float y1, int minta) {
    if(!vag(&x0, &y0, &x1, &y1)) return;
    int ax = lroundf(x0), ay = lroundf(y0), bx = lroundf(x1), by = lroundf(y1);
    int n = MAX(abs(bx - ax), abs(by - ay));
    for(int i = 0; i <= n; i++) {
        if(minta > 1 && ((i % minta) != 0 || i < 3 || i > n - 3)) continue;
        int x = n ? ax + (bx - ax) * i / n : ax;
        int y = n ? ay + (by - ay) * i / n : ay;
        canvas_draw_dot(c, x, y);
    }
}

static void cimke(Canvas* c, int x, int y, Align vizsz, const char* s, bool sotet) {
    int w = canvas_string_width(c, s);
    int bx = vizsz == AlignLeft ? x : (vizsz == AlignRight ? x - w : x - w / 2);
    canvas_set_color(c, sotet ? ColorBlack : ColorWhite);
    canvas_draw_box(c, bx - 1, y - 8, w + 2, 9);
    canvas_set_color(c, sotet ? ColorWhite : ColorBlack);
    canvas_draw_str(c, bx, y - 1, s);
}

static void hold_rajz(Canvas* c, int cx, int cy, int r, float kor, float feny) {
    for(int dy = -r; dy <= r; dy++) {
        int w = lroundf(sqrtf((float)(r * r - dy * dy)));
        int hatar = lroundf(w * (1.0f - 2.0f * feny));
        int xa = kor < 0.5f ? hatar : -w;
        int xb = kor < 0.5f ? w : -hatar;
        if(xb >= xa) canvas_draw_line(c, cx + xa, cy + dy, cx + xb, cy + dy);
    }
    canvas_draw_circle(c, cx, cy, r);
}

static void csillag_rajz(Canvas* c, int x, int y, uint8_t m, uint8_t zoom) {
    int k = (m < 23 ? 4 : (m < 32 ? 3 : (m < 42 ? 2 : (m < 52 ? 1 : 0)))) + zoom;
    if(k >= 5) {
        canvas_draw_disc(c, x, y, 3);
        if(k >= 6) {
            canvas_draw_dot(c, x - 5, y);
            canvas_draw_dot(c, x + 5, y);
            canvas_draw_dot(c, x, y - 5);
            canvas_draw_dot(c, x, y + 5);
        }
    } else if(k == 4) {
        canvas_draw_disc(c, x, y, 2);
    } else if(k == 3) {
        canvas_draw_box(c, x - 1, y - 1, 3, 3);
    } else if(k == 2) {
        canvas_draw_dot(c, x, y);
        canvas_draw_dot(c, x - 1, y);
        canvas_draw_dot(c, x + 1, y);
        canvas_draw_dot(c, x, y - 1);
        canvas_draw_dot(c, x, y + 1);
    } else if(k == 1) {
        canvas_draw_dot(c, x, y);
        canvas_draw_dot(c, x + 1, y);
    } else {
        canvas_draw_dot(c, x, y);
    }
}

static void terkep_rajz(Canvas* c, App* a) {
    Vetites v;
    vetites_keszit(&v, a);
    char sor[40];
    const char* kozel_nev = NULL;
    float kozel_tav = 50.0f;
    float kozel_mag = 0;
    bool kozel_van_mag = false;

    canvas_set_color(c, ColorBlack);
    canvas_draw_box(c, 0, 0, 128, 64);
    canvas_set_color(c, ColorWhite);
    canvas_set_font(c, FontSecondary);

    int p = 0;
    for(int l = 0; l < VONAL_DB; l++) {
        float ex = 0, ey = 0;
        bool evan = false, efent = false;
        for(int k = 0; k < vonal_hossz[l]; k++, p++) {
            float x = vonal_xyz[p][0], y = vonal_xyz[p][1], z = vonal_xyz[p][2];
            float sx, sy;
            bool van = vetit(&v, x, y, z, EGYS, &sx, &sy);
            bool fent = (v.fel[0] * x + v.fel[1] * y + v.fel[2] * z) > 0;
            if(van && evan && (fent || efent)) vonal(c, ex, ey, sx, sy, 3);
            ex = sx;
            ey = sy;
            evan = van;
            efent = fent;
        }
    }

    for(int i = 0; i < CSILLAG_DB; i++) {
        if(csillag_mag[i] > zoom_mag[a->zoom]) break;
        float x = csillag_xyz[i][0], y = csillag_xyz[i][1], z = csillag_xyz[i][2];
        float fent = v.fel[0] * x + v.fel[1] * y + v.fel[2] * z;
        if(fent < 0) continue;
        float sx, sy;
        if(!vetit(&v, x, y, z, EGYS, &sx, &sy)) continue;
        if(sx < -2 || sx > 130 || sy < -2 || sy > 66) continue;
        csillag_rajz(c, lroundf(sx), lroundf(sy), csillag_mag[i], a->zoom);
        float t = (sx - 64) * (sx - 64) + (sy - 32) * (sy - 32);
        if(t < kozel_tav) {
            for(int n = 0; n < CSILLAGNEV_DB; n++) {
                if(csillagnev[n].i == i) {
                    kozel_tav = t;
                    kozel_nev = csillagnev[n].nev;
                    kozel_mag = asinf(fent / EGYS);
                    kozel_van_mag = true;
                    break;
                }
            }
        }
    }

    const char* kep_nev = NULL;
    float kep_tav = 900.0f;
    for(int i = 0; i < CSILLAGKEP_DB; i++) {
        float x = csillagkep[i].x, y = csillagkep[i].y, z = csillagkep[i].z;
        if(v.fel[0] * x + v.fel[1] * y + v.fel[2] * z < 0) continue;
        float sx, sy;
        if(!vetit(&v, x, y, z, EGYS, &sx, &sy)) continue;
        if(sx < 0 || sx > 127 || sy < 0 || sy > 63) continue;
        float t = (sx - 64) * (sx - 64) + (sy - 32) * (sy - 32);
        if(t < kep_tav) {
            kep_tav = t;
            kep_nev = csillagkep[i].nev;
        }
        if(csillagkep[i].rang > zoom_rang[a->zoom]) continue;
        canvas_draw_str_aligned(
            c, lroundf(sx), lroundf(sy), AlignCenter, AlignCenter, csillagkep[i].rov);
    }

    for(int t = 0; t < TestDb; t++) {
        if(a->tmag[t] < 0 || (t >= TestUranusz && a->zoom == 0)) continue;
        float cd = cosf(a->test[t].dec);
        float sx, sy;
        if(!vetit(
               &v,
               cd * cosf(a->test[t].ra),
               cd * sinf(a->test[t].ra),
               sinf(a->test[t].dec),
               1.0f,
               &sx,
               &sy))
            continue;
        if(sx < -4 || sx > 132 || sy < -4 || sy > 68) continue;
        int x = lroundf(sx), y = lroundf(sy);
        canvas_set_color(c, ColorBlack);
        canvas_draw_disc(c, x, y, t <= TestHold ? 5 : 3);
        canvas_set_color(c, ColorWhite);
        if(t == TestNap) {
            canvas_draw_circle(c, x, y, 3);
            canvas_draw_dot(c, x, y);
            for(int k = 0; k < 4; k++) {
                static const int8_t ix[] = {5, -5, 0, 0}, iy[] = {0, 0, 5, -5};
                canvas_draw_dot(c, x + ix[k], y + iy[k]);
            }
        } else if(t == TestHold) {
            hold_rajz(c, x, y, 4, a->holdkor, a->holdfeny);
        } else {
            canvas_draw_circle(c, x, y, 2);
            canvas_draw_str(c, x + 4, y + 3, test_rov[t]);
        }
        float tav = (sx - 64) * (sx - 64) + (sy - 32) * (sy - 32);
        if(tav < 64.0f && (tav < kozel_tav || kozel_tav > 16.0f)) {
            kozel_tav = MIN(tav, 16.0f);
            kozel_nev = test_nev[t];
            kozel_mag = a->tmag[t];
            kozel_van_mag = true;
        }
    }

    float ex = 0, ey = 0;
    bool evan = false;
    for(int k = 0; k <= 72; k++) {
        float az = k * 5.0f * CS_RAD;
        float sx, sy;
        bool van = vetit_sik(v.nr, v.nu, v.nf, v.s, cosf(az), sinf(az), 0, 1.0f, &sx, &sy);
        if(van && evan) vonal(c, ex, ey, sx, sy, 0);
        ex = sx;
        ey = sy;
        evan = van;
    }
    for(int k = 0; k < 8; k++) {
        float az = k * 45.0f * CS_RAD;
        float sx, sy;
        if(!vetit_sik(v.nr, v.nu, v.nf, v.s, cosf(az), sinf(az), 0, 1.0f, &sx, &sy)) continue;
        if(sx < 4 || sx > 123 || sy < 0 || sy > 56) continue;
        cimke(c, lroundf(sx), lroundf(sy) + 10, AlignCenter, egtaj[k], true);
    }

    canvas_draw_dot(c, 64, 29);
    canvas_draw_dot(c, 64, 35);
    canvas_draw_dot(c, 61, 32);
    canvas_draw_dot(c, 67, 32);

    if(a->eltolas == 0) {
        snprintf(sor, sizeof(sor), "%02d:%02d", a->helyi.hour, a->helyi.minute);
    } else {
        snprintf(
            sor,
            sizeof(sor),
            "%02d.%02d. %02d:%02d",
            a->helyi.month,
            a->helyi.day,
            a->helyi.hour,
            a->helyi.minute);
    }
    cimke(c, 1, 8, AlignLeft, sor, !a->ido_mod);
    int fok = lroundf(a->az0 / CS_RAD);
    snprintf(
        sor,
        sizeof(sor),
        "%s %d",
        egtaj[((fok * 2 + 45) / 90) % 8],
        (int)lroundf(a->mag0 / CS_RAD));
    cimke(c, 127, 8, AlignRight, sor, true);

    if(kozel_nev && kozel_van_mag) {
        snprintf(sor, sizeof(sor), "%s %+d", kozel_nev, (int)lroundf(kozel_mag / CS_RAD));
        cimke(c, 64, 64, AlignCenter, sor, false);
    } else if(kep_nev) {
        cimke(c, 64, 64, AlignCenter, kep_nev, true);
    }
}

static void ora_szoveg(char* ki, size_t n, int alap_perc, float ora) {
    int perc = (alap_perc + (int)lroundf(ora * 60.0f)) % 1440;
    if(perc < 0) perc += 1440;
    snprintf(ki, n, "%02d:%02d", perc / 60, perc % 60);
}

static void ejjel_rajz(Canvas* c, App* a) {
    char s[48], t1[8], t2[8];
    canvas_set_font(c, FontPrimary);
    snprintf(s, sizeof(s), "Ma ejjel  %02d.%02d.", a->ejjel_nap.month, a->ejjel_nap.day);
    canvas_draw_str(c, 0, 9, s);
    canvas_draw_line(c, 0, 11, 127, 11);
    canvas_set_font(c, FontSecondary);

    if(a->nap.jelzo & NyugszikVan)
        ora_szoveg(t1, sizeof(t1), 720, a->nap.nyug);
    else
        strlcpy(t1, "--:--", sizeof(t1));
    if(a->nap.jelzo & KelVan)
        ora_szoveg(t2, sizeof(t2), 720, a->nap.kel);
    else
        strlcpy(t2, "--:--", sizeof(t2));
    snprintf(s, sizeof(s), "Nap le %s  fel %s", t1, t2);
    canvas_draw_str(c, 0, 21, s);

    if((a->sotet.jelzo & NyugszikVan) && (a->sotet.jelzo & KelVan)) {
        ora_szoveg(t1, sizeof(t1), 720, a->sotet.nyug);
        ora_szoveg(t2, sizeof(t2), 720, a->sotet.kel);
        snprintf(s, sizeof(s), "Sotet eg %s - %s", t1, t2);
    } else if(a->sotet.jelzo & MindigFent) {
        strlcpy(s, "Nincs teljes sotetseg", sizeof(s));
    } else {
        strlcpy(s, "Sotet eg: egesz ejjel", sizeof(s));
    }
    canvas_draw_str(c, 0, 31, s);

    if(a->hold.jelzo & KelVan)
        ora_szoveg(t1, sizeof(t1), 720, a->hold.kel);
    else
        strlcpy(t1, "--:--", sizeof(t1));
    if(a->hold.jelzo & NyugszikVan)
        ora_szoveg(t2, sizeof(t2), 720, a->hold.nyug);
    else
        strlcpy(t2, "--:--", sizeof(t2));
    snprintf(s, sizeof(s), "Hold kel %s", t1);
    canvas_draw_str(c, 0, 43, s);
    snprintf(s, sizeof(s), "Hold le  %s", t2);
    canvas_draw_str(c, 0, 53, s);

    const char* fazis;
    float k = a->ejjel_kor;
    if(k < 0.03f || k > 0.97f)
        fazis = "ujhold";
    else if(k < 0.22f)
        fazis = "novo sarlo";
    else if(k < 0.28f)
        fazis = "elso negyed";
    else if(k < 0.47f)
        fazis = "novo hold";
    else if(k < 0.53f)
        fazis = "telihold";
    else if(k < 0.72f)
        fazis = "fogyo hold";
    else if(k < 0.78f)
        fazis = "utolso negyed";
    else
        fazis = "fogyo sarlo";
    snprintf(s, sizeof(s), "%d%% %s", (int)lroundf(a->ejjel_feny * 100.0f), fazis);
    canvas_draw_str(c, 0, 63, s);
    hold_rajz(c, 108, 44, 12, a->ejjel_kor, a->ejjel_feny);
}

static void bolygok_rajz(Canvas* c, App* a) {
    char s[32];
    canvas_set_font(c, FontPrimary);
    canvas_draw_str(c, 0, 9, "Bolygok");
    canvas_set_font(c, FontSecondary);
    snprintf(s, sizeof(s), "%02d:%02d", a->helyi.hour, a->helyi.minute);
    canvas_draw_str_aligned(c, 127, 9, AlignRight, AlignBottom, s);
    canvas_draw_line(c, 0, 11, 127, 11);
    int most = a->bolygo_alap;
    for(int i = 0; i < 5; i++) {
        int t = a->gorget + i;
        if(t >= TestDb) break;
        int y = 21 + i * 10;
        bool fent = a->tmag[t] > 0;
        if(fent) canvas_draw_box(c, 0, y - 6, 2, 5);
        canvas_draw_str(c, 4, y, test_nev[t]);
        snprintf(s, sizeof(s), "%+d", (int)lroundf(a->tmag[t] / CS_RAD));
        canvas_draw_str_aligned(c, 70, y, AlignRight, AlignBottom, s);
        int fok = lroundf(a->taz[t] / CS_RAD);
        canvas_draw_str(c, 73, y, egtaj[((fok * 2 + 45) / 90) % 8]);
        KelNy* k = &a->bolygo[t];
        if(fent && (k->jelzo & NyugszikVan)) {
            ora_szoveg(s, sizeof(s), most, k->nyug);
            canvas_draw_line(c, 95, y - 6, 95, y - 1);
            canvas_draw_line(c, 93, y - 3, 95, y - 1);
            canvas_draw_line(c, 97, y - 3, 95, y - 1);
            canvas_draw_str_aligned(c, 123, y, AlignRight, AlignBottom, s);
        } else if(!fent && (k->jelzo & KelVan)) {
            ora_szoveg(s, sizeof(s), most, k->kel);
            canvas_draw_line(c, 95, y - 6, 95, y - 1);
            canvas_draw_line(c, 93, y - 4, 95, y - 6);
            canvas_draw_line(c, 97, y - 4, 95, y - 6);
            canvas_draw_str_aligned(c, 123, y, AlignRight, AlignBottom, s);
        }
    }
    elements_scrollbar_pos(c, 127, 13, 50, a->gorget, TestDb - 4);
}

static void tized(char* ki, size_t n, int ertek, const char* poz, const char* neg) {
    int absz = abs(ertek);
    snprintf(ki, n, "%d.%d %s", absz / 10, absz % 10, ertek < 0 ? neg : poz);
}

static void beallitas_rajz(Canvas* c, App* a) {
    char s[4][24];
    static const char* const cim[] = {"Varos", "Szelesseg", "Hosszusag", "Idozona"};
    strlcpy(s[0], a->b.varos < VAROS_DB ? varosok[a->b.varos].nev : "Egyeni", sizeof(s[0]));
    tized(s[1], sizeof(s[1]), a->b.szel, "E", "D");
    tized(s[2], sizeof(s[2]), a->b.hossz, "K", "Ny");
    if(a->b.zona == ZONA_AUTO)
        strlcpy(s[3], "Auto (EU)", sizeof(s[3]));
    else
        snprintf(s[3], sizeof(s[3]), "UTC%+d", a->b.zona);
    canvas_set_font(c, FontPrimary);
    canvas_draw_str(c, 0, 9, "Beallitas");
    canvas_draw_line(c, 0, 11, 127, 11);
    canvas_set_font(c, FontSecondary);
    for(int i = 0; i < 4; i++) {
        int y = 23 + i * 12;
        if(i == a->mezo) {
            canvas_draw_box(c, 0, y - 9, 128, 12);
            canvas_set_color(c, ColorWhite);
        }
        canvas_draw_str(c, 3, y, cim[i]);
        canvas_draw_str_aligned(c, 118, y, AlignRight, AlignBottom, s[i]);
        if(i == a->mezo) {
            canvas_draw_str(c, 121, y, ">");
            canvas_draw_str_aligned(
                c, 116 - canvas_string_width(c, s[i]), y, AlignRight, AlignBottom, "<");
        }
        canvas_set_color(c, ColorBlack);
    }
}

static void rajz(Canvas* c, void* ctx) {
    App* a = ctx;
    furi_check(furi_mutex_acquire(a->zar, FuriWaitForever) == FuriStatusOk);
    canvas_clear(c);
    canvas_set_color(c, ColorBlack);
    switch(a->kep) {
    case KepMenu:
        canvas_set_font(c, FontPrimary);
        canvas_draw_str(c, 0, 9, "Egbolt");
        canvas_set_font(c, FontSecondary);
        canvas_draw_str_aligned(
            c,
            127,
            9,
            AlignRight,
            AlignBottom,
            a->b.varos < VAROS_DB ? varosok[a->b.varos].nev : "Egyeni hely");
        canvas_draw_line(c, 0, 11, 127, 11);
        for(int i = 0; i < 5; i++) {
            int y = 22 + i * 10;
            if(i == a->menu) {
                canvas_draw_box(c, 0, y - 8, 128, 10);
                canvas_set_color(c, ColorWhite);
            }
            canvas_draw_str(c, 4, y, menu_elemek[i]);
            canvas_set_color(c, ColorBlack);
        }
        break;
    case KepTerkep:
        terkep_rajz(c, a);
        break;
    case KepEjjel:
        ejjel_rajz(c, a);
        break;
    case KepBolygok:
        bolygok_rajz(c, a);
        break;
    case KepBeallitas:
        beallitas_rajz(c, a);
        break;
    case KepSugo:
        canvas_set_font(c, FontPrimary);
        canvas_draw_str(c, 0, 9, "Sugo");
        canvas_draw_line(c, 0, 11, 127, 11);
        canvas_set_font(c, FontSecondary);
        {
            static const char* const sugo[] = {
                "Nyilak: forgatas, OK: nagyitas",
                "OK hosszan: ido-mod be/ki",
                "Ido-mod: bal/jobb 10 perc,",
                "fel/le 1 nap, OK: most",
                "Alul: a celkereszt alatti nev",
            };
            for(int i = 0; i < 5; i++) canvas_draw_str(c, 0, 21 + i * 10, sugo[i]);
        }
        break;
    }
    furi_mutex_release(a->zar);
}

static void bevitel(InputEvent* e, void* ctx) {
    App* a = ctx;
    furi_message_queue_put(a->sor, e, FuriWaitForever);
}

static void terkep_gomb(App* a, const InputEvent* e) {
    bool lep = e->type == InputTypePress || e->type == InputTypeRepeat;
    if(e->key == InputKeyOk) {
        if(e->type == InputTypeLong) {
            a->ido_mod = !a->ido_mod;
        } else if(e->type == InputTypeShort) {
            if(a->ido_mod)
                a->eltolas = 0;
            else
                a->zoom = (a->zoom + 1) % 3;
        }
        return;
    }
    if(!lep) return;
    if(a->ido_mod) {
        int gyors = e->type == InputTypeRepeat ? 3 : 1;
        if(e->key == InputKeyLeft) a->eltolas -= 10 * gyors;
        if(e->key == InputKeyRight) a->eltolas += 10 * gyors;
        if(e->key == InputKeyUp) a->eltolas += 1440;
        if(e->key == InputKeyDown) a->eltolas -= 1440;
        a->eltolas = CLAMP(a->eltolas, 1440 * 3650, -1440 * 3650);
        return;
    }
    float lepes = zoom_fov[a->zoom] * CS_RAD / 10.0f;
    if(e->key == InputKeyLeft) a->az0 -= lepes;
    if(e->key == InputKeyRight) a->az0 += lepes;
    if(e->key == InputKeyUp) a->mag0 += lepes;
    if(e->key == InputKeyDown) a->mag0 -= lepes;
    if(a->az0 < 0) a->az0 += 2 * CS_PI;
    if(a->az0 >= 2 * CS_PI) a->az0 -= 2 * CS_PI;
    a->mag0 = CLAMP(a->mag0, 90.0f * CS_RAD, 0.0f);
}

static void beallitas_gomb(App* a, const InputEvent* e) {
    if(e->type != InputTypePress && e->type != InputTypeRepeat) return;
    int ir = e->key == InputKeyRight ? 1 : (e->key == InputKeyLeft ? -1 : 0);
    if(e->key == InputKeyUp) a->mezo = (a->mezo + 3) % 4;
    if(e->key == InputKeyDown) a->mezo = (a->mezo + 1) % 4;
    if(!ir) return;
    int gyors = e->type == InputTypeRepeat ? 5 : 1;
    if(a->mezo == 0) {
        a->b.varos = (a->b.varos >= VAROS_DB ? (ir > 0 ? 0 : VAROS_DB - 1) :
                                               (a->b.varos + VAROS_DB + ir) % VAROS_DB);
        a->b.szel = varosok[a->b.varos].szel;
        a->b.hossz = varosok[a->b.varos].hossz;
    } else if(a->mezo == 1) {
        a->b.szel = CLAMP(a->b.szel + ir * gyors, 900, -900);
        a->b.varos = VAROS_DB;
    } else if(a->mezo == 2) {
        a->b.hossz = CLAMP(a->b.hossz + ir * gyors, 1800, -1800);
        a->b.varos = VAROS_DB;
    } else {
        if(a->b.zona == ZONA_AUTO)
            a->b.zona = ir > 0 ? -12 : 14;
        else if(a->b.zona + ir > 14 || a->b.zona + ir < -12)
            a->b.zona = ZONA_AUTO;
        else
            a->b.zona += ir;
    }
}

int32_t egbolt_app(void* p) {
    UNUSED(p);
    App* a = malloc(sizeof(App));
    memset(a, 0, sizeof(App));
    a->sor = furi_message_queue_alloc(8, sizeof(InputEvent));
    a->zar = furi_mutex_alloc(FuriMutexTypeNormal);
    a->az0 = CS_PI;
    a->mag0 = 32.0f * CS_RAD;
    beallitas_tolt(a);
    ido_frissit(a);

    a->vp = view_port_alloc();
    view_port_draw_callback_set(a->vp, rajz, a);
    view_port_input_callback_set(a->vp, bevitel, a);
    a->gui = furi_record_open(RECORD_GUI);
    gui_add_view_port(a->gui, a->vp, GuiLayerFullscreen);

    bool fut = true;
    while(fut) {
        InputEvent e;
        FuriStatus st = furi_message_queue_get(a->sor, &e, 1000);
        furi_check(furi_mutex_acquire(a->zar, FuriWaitForever) == FuriStatusOk);
        if(st == FuriStatusOk) {
            bool vissza = e.key == InputKeyBack && e.type == InputTypeShort;
            switch(a->kep) {
            case KepMenu:
                if(vissza) fut = false;
                if(e.type == InputTypePress || e.type == InputTypeRepeat) {
                    if(e.key == InputKeyUp) a->menu = (a->menu + 4) % 5;
                    if(e.key == InputKeyDown) a->menu = (a->menu + 1) % 5;
                }
                if(e.key == InputKeyOk && e.type == InputTypeShort) {
                    a->kep = KepTerkep + a->menu;
                    a->gorget = 0;
                    a->mezo = 0;
                    if(a->kep != KepTerkep) {
                        a->eltolas = 0;
                        a->ido_mod = false;
                    }
                    ido_frissit(a);
                    if(a->kep == KepEjjel) ejjel_szamol(a);
                    if(a->kep == KepBolygok) bolygo_szamol(a);
                }
                break;
            case KepTerkep:
                if(vissza) {
                    if(a->ido_mod)
                        a->ido_mod = false;
                    else
                        a->kep = KepMenu;
                } else {
                    terkep_gomb(a, &e);
                }
                break;
            case KepBolygok:
                if(vissza) a->kep = KepMenu;
                if(e.type == InputTypePress || e.type == InputTypeRepeat) {
                    if(e.key == InputKeyUp && a->gorget > 0) a->gorget--;
                    if(e.key == InputKeyDown && a->gorget < TestDb - 5) a->gorget++;
                }
                break;
            case KepBeallitas:
                if(vissza) {
                    beallitas_ment(a);
                    a->kep = KepMenu;
                } else {
                    beallitas_gomb(a, &e);
                }
                break;
            default:
                if(vissza) a->kep = KepMenu;
                break;
            }
        }
        if(a->kep == KepTerkep || a->kep == KepBolygok) ido_frissit(a);
        furi_mutex_release(a->zar);
        view_port_update(a->vp);
    }

    gui_remove_view_port(a->gui, a->vp);
    furi_record_close(RECORD_GUI);
    view_port_free(a->vp);
    furi_message_queue_free(a->sor);
    furi_mutex_free(a->zar);
    free(a);
    return 0;
}
