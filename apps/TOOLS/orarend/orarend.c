#include <furi.h>
#include <furi_hal.h>
#include <gui/gui.h>
#include <gui/elements.h>
#include <input/input.h>
#include <storage/storage.h>
#include <datetime/datetime.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define FAJL        APP_DATA_PATH("orarend.txt")
#define MAX_CSENGO  12
#define MAX_ESEMENY 16
#define NEV_HOSSZ   28
#define TEREM_HOSSZ 12
#define MAX_FAJL    8192

typedef struct {
    char nev[NEV_HOSSZ];
    char terem[TEREM_HOSSZ];
} Ora;

typedef struct {
    uint8_t db;
    Ora ora[MAX_CSENGO][2];
} Nap;

typedef struct {
    int32_t napszam;
    uint8_t ho;
    uint8_t nap;
    char nev[26];
} Esemeny;

typedef enum {
    LapMost,
    LapNap,
    LapEsemeny,
    LapDb,
} Lap;

typedef struct {
    FuriMessageQueue* sor;
    ViewPort* vp;
    Gui* gui;
    FuriMutex* zar;
    uint16_t kezd[MAX_CSENGO];
    uint16_t veg[MAX_CSENGO];
    uint8_t csengo_db;
    Nap nap[7];
    Esemeny esemeny[MAX_ESEMENY];
    uint8_t esemeny_db;
    bool betoltve;
    Lap lap;
    uint8_t valasztott;
    uint8_t gorget;
    DateTime most;
} App;

static const char* const nap_nev[] =
    {"Hetfo", "Kedd", "Szerda", "Csutortok", "Pentek", "Szombat", "Vasarnap"};

static int32_t napszam(int y, int m, int d) {
    y -= m <= 2;
    int era = (y >= 0 ? y : y - 399) / 400;
    int yoe = y - era * 400;
    int doy = (153 * (m + (m > 2 ? -3 : 9)) + 2) / 5 + d - 1;
    int doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    return era * 146097 + doe - 719468;
}

static int het_napja(int32_t n) {
    return (int)(((n + 3) % 7 + 7) % 7);
}

static int iso_het(int32_t n) {
    int32_t csut = n - het_napja(n) + 3;
    DateTime dt;
    datetime_timestamp_to_datetime((uint32_t)csut * 86400u, &dt);
    return (int)(csut - napszam(dt.year, 1, 1)) / 7 + 1;
}

static int32_t ma(const App* a) {
    return napszam(a->most.year, a->most.month, a->most.day);
}

static int valtozat(int32_t n) {
    return iso_het(n) % 2 == 0 ? 0 : 1;
}

static int32_t het_kezdet(const App* a) {
    int32_t n = ma(a);
    int hn = het_napja(n);
    int32_t hetfo = n - hn;
    if(hn >= 5 && !a->nap[5].db && !a->nap[6].db) hetfo += 7;
    return hetfo;
}

static int perc_olvas(const char* s) {
    int o = atoi(s);
    const char* k = strchr(s, ':');
    return k ? o * 60 + atoi(k + 1) : -1;
}

static void ora_olvas(Ora* o, char* s) {
    char* t = strchr(s, ';');
    if(t) *t++ = 0;
    strlcpy(o->nev, strcmp(s, "-") == 0 ? "Lyukas ora" : s, NEV_HOSSZ);
    strlcpy(o->terem, t ? t : "", TEREM_HOSSZ);
}

static void sor_feldolgoz(App* a, char* s, int* nap) {
    if(strlen(s) < 3 || s[1] != ' ') return;
    char* r = s + 2;
    if(s[0] == 'C' && a->csengo_db < MAX_CSENGO) {
        char* masodik = strchr(r, ' ');
        if(!masodik) return;
        *masodik++ = 0;
        int k = perc_olvas(r), v = perc_olvas(masodik);
        if(k < 0 || v <= k) return;
        a->kezd[a->csengo_db] = k;
        a->veg[a->csengo_db] = v;
        a->csengo_db++;
    } else if(s[0] == 'N') {
        *nap = atoi(r) - 1;
    } else if((s[0] == 'O' || s[0] == 'P') && *nap >= 0 && *nap < 7) {
        Nap* n = &a->nap[*nap];
        if(n->db >= MAX_CSENGO) return;
        char* masik = s[0] == 'P' ? strchr(r, '|') : NULL;
        if(masik) *masik++ = 0;
        ora_olvas(&n->ora[n->db][0], r);
        if(masik)
            ora_olvas(&n->ora[n->db][1], masik);
        else
            n->ora[n->db][1] = n->ora[n->db][0];
        n->db++;
    } else if(s[0] == 'E' && a->esemeny_db < MAX_ESEMENY && strlen(r) > 11) {
        Esemeny* e = &a->esemeny[a->esemeny_db];
        int ev = atoi(r), ho = atoi(r + 5), nap_ = atoi(r + 8);
        if(ev < 2000 || ho < 1 || ho > 12 || nap_ < 1 || nap_ > 31) return;
        e->napszam = napszam(ev, ho, nap_);
        e->ho = ho;
        e->nap = nap_;
        strlcpy(e->nev, r + 11, sizeof(e->nev));
        a->esemeny_db++;
    }
}

static void betolt(App* a) {
    Storage* st = furi_record_open(RECORD_STORAGE);
    File* f = storage_file_alloc(st);
    if(storage_file_open(f, FAJL, FSAM_READ, FSOM_OPEN_EXISTING)) {
        size_t meret = MIN((size_t)storage_file_size(f), (size_t)MAX_FAJL);
        char* puffer = malloc(meret + 1);
        meret = storage_file_read(f, puffer, meret);
        puffer[meret] = 0;
        int nap = -1;
        char* s = puffer;
        while(s && *s) {
            char* veg = strchr(s, '\n');
            if(veg) *veg = 0;
            size_t h = strlen(s);
            if(h && s[h - 1] == '\r') s[h - 1] = 0;
            sor_feldolgoz(a, s, &nap);
            s = veg ? veg + 1 : NULL;
        }
        free(puffer);
        a->betoltve = a->csengo_db > 0;
    }
    storage_file_close(f);
    storage_file_free(f);
    furi_record_close(RECORD_STORAGE);
}

static void illeszt(Canvas* c, int x, int y, int szelesseg, const char* s) {
    char t[NEV_HOSSZ + 4];
    strlcpy(t, s, sizeof(t));
    size_t h = strlen(t);
    while(h > 1 && canvas_string_width(c, t) > szelesseg) {
        t[--h] = 0;
        if(h > 1) t[h - 1] = '.';
    }
    canvas_draw_str(c, x, y, t);
}

static void fejlec(Canvas* c, const App* a, const char* cim) {
    char s[24];
    canvas_set_font(c, FontSecondary);
    canvas_draw_str(c, 0, 8, cim);
    snprintf(s, sizeof(s), "%02d:%02d", a->most.hour, a->most.minute);
    canvas_draw_str_aligned(c, 127, 8, AlignRight, AlignBottom, s);
    canvas_draw_line(c, 0, 10, 127, 10);
}

static void most_rajz(Canvas* c, App* a) {
    char s[48];
    int hn = het_napja(ma(a));
    int v = valtozat(ma(a));
    snprintf(s, sizeof(s), "%s %02d.%02d.", nap_nev[hn], a->most.month, a->most.day);
    fejlec(c, a, s);
    int perc = a->most.hour * 60 + a->most.minute;
    int mp = perc * 60 + a->most.second;
    int db = MIN(a->nap[hn].db, a->csengo_db);
    int akt = -1, kov = -1, cel = -1;
    for(int i = 0; i < db; i++) {
        if(perc < a->kezd[i]) {
            kov = i;
            cel = a->kezd[i];
            break;
        }
        if(perc < a->veg[i]) {
            akt = i;
            cel = a->veg[i];
            if(i + 1 < db) kov = i + 1;
            break;
        }
    }
    if(cel < 0) {
        canvas_set_font(c, FontPrimary);
        canvas_draw_str(c, 0, 24, db ? "Mara vege a sulinak" : "Ma nincs tanitas");
        int kn = hn, tav = 0;
        for(int i = 1; i <= 7; i++) {
            kn = (hn + i) % 7;
            tav = i;
            if(a->nap[kn].db) break;
        }
        if(a->nap[kn].db) {
            canvas_set_font(c, FontSecondary);
            int kv = valtozat(ma(a) + tav);
            snprintf(
                s,
                sizeof(s),
                "%s %d:%02d-kor kezdesz:",
                nap_nev[kn],
                a->kezd[0] / 60,
                a->kezd[0] % 60);
            canvas_draw_str(c, 0, 38, s);
            canvas_set_font(c, FontPrimary);
            illeszt(c, 0, 50, 126, a->nap[kn].ora[0][kv].nev);
            canvas_set_font(c, FontSecondary);
            snprintf(s, sizeof(s), "%d ora lesz", a->nap[kn].db);
            canvas_draw_str(c, 0, 62, s);
        }
        return;
    }
    canvas_set_font(c, FontSecondary);
    if(akt >= 0) {
        const Ora* o = &a->nap[hn].ora[akt][v];
        snprintf(
            s,
            sizeof(s),
            "%d. ora  %d:%02d-%d:%02d  %s",
            akt + 1,
            a->kezd[akt] / 60,
            a->kezd[akt] % 60,
            a->veg[akt] / 60,
            a->veg[akt] % 60,
            o->terem);
        canvas_draw_str(c, 0, 20, s);
        canvas_set_font(c, FontPrimary);
        illeszt(c, 0, 31, 126, o->nev);
    } else {
        canvas_draw_str(c, 0, 20, kov == 0 ? "Meg nem kezdodott el" : "Becsengetesig");
        canvas_set_font(c, FontPrimary);
        canvas_draw_str(c, 0, 31, kov == 0 ? "Tanitas elott" : "Szunet");
    }
    int hatra = cel * 60 - mp;
    if(hatra >= 6000)
        snprintf(s, sizeof(s), "%d:%02d", hatra / 3600, (hatra / 60) % 60);
    else
        snprintf(s, sizeof(s), "%02d:%02d", hatra / 60, hatra % 60);
    canvas_set_font(c, FontBigNumbers);
    canvas_draw_str(c, 0, 50, s);
    canvas_set_font(c, FontSecondary);
    if(akt >= 0) {
        canvas_draw_str(c, 66, 41, "kicsengetesig");
        float arany = (float)(mp - a->kezd[akt] * 60) / (float)((a->veg[akt] - a->kezd[akt]) * 60);
        elements_progress_bar(c, 66, 43, 60, arany);
    } else {
        canvas_draw_str(c, 66, 41, hatra >= 6000 ? "ora:perc" : "perc:mp");
        canvas_draw_str(c, 66, 50, "van hatra");
    }
    if(kov >= 0) {
        const Ora* o = &a->nap[hn].ora[kov][v];
        snprintf(s, sizeof(s), "%s: %s", akt >= 0 ? "Utana" : "Jon", o->nev);
        int w = canvas_string_width(c, o->terem);
        illeszt(c, 0, 63, 122 - w, s);
        canvas_draw_str_aligned(c, 127, 63, AlignRight, AlignBottom, o->terem);
    } else {
        canvas_draw_str(c, 0, 63, "Ez az utolso ora!");
    }
}

static void nap_rajz(Canvas* c, App* a) {
    char s[32];
    int32_t nap_n = het_kezdet(a) + a->valasztott;
    int v = valtozat(nap_n);
    snprintf(s, sizeof(s), "< %s >", nap_nev[a->valasztott]);
    canvas_set_font(c, FontSecondary);
    canvas_draw_str(c, 0, 8, s);
    canvas_draw_str_aligned(c, 127, 8, AlignRight, AlignBottom, v == 0 ? "paros het" : "paratlan het");
    canvas_draw_line(c, 0, 10, 127, 10);
    const Nap* n = &a->nap[a->valasztott];
    int perc = a->most.hour * 60 + a->most.minute;
    int db = MIN(n->db, a->csengo_db);
    if(!db) canvas_draw_str(c, 0, 24, "Nincs ora");
    for(int i = 0; i < 5; i++) {
        int k = a->gorget + i;
        if(k >= db) break;
        int y = 21 + i * 10;
        const Ora* o = &n->ora[k][v];
        bool most = nap_n == ma(a) && perc >= a->kezd[k] && perc < a->veg[k];
        if(most) {
            canvas_draw_box(c, 0, y - 8, 124, 10);
            canvas_set_color(c, ColorWhite);
        }
        snprintf(s, sizeof(s), "%d:%02d", a->kezd[k] / 60, a->kezd[k] % 60);
        canvas_draw_str_aligned(c, 24, y, AlignRight, AlignBottom, s);
        int w = canvas_string_width(c, o->terem);
        illeszt(c, 28, y, 92 - w, o->nev);
        canvas_draw_str_aligned(c, 122, y, AlignRight, AlignBottom, o->terem);
        canvas_set_color(c, ColorBlack);
    }
    if(db > 5) elements_scrollbar_pos(c, 127, 13, 50, a->gorget, db - 4);
}

static void esemeny_rajz(Canvas* c, App* a) {
    char s[32];
    fejlec(c, a, "Esemenyek");
    int32_t n = ma(a);
    int sorszam = 0, kirajzolt = 0;
    for(int i = 0; i < a->esemeny_db; i++) {
        const Esemeny* e = &a->esemeny[i];
        int32_t hatra = e->napszam - n;
        if(hatra < 0) continue;
        if(sorszam++ < a->gorget) continue;
        if(kirajzolt >= 5) break;
        int y = 21 + kirajzolt * 10;
        if(hatra == 0)
            strlcpy(s, "MA", sizeof(s));
        else if(hatra == 1)
            strlcpy(s, "holnap", sizeof(s));
        else
            snprintf(s, sizeof(s), "%ld nap", (long)hatra);
        canvas_draw_str_aligned(c, 34, y, AlignRight, AlignBottom, s);
        snprintf(s, sizeof(s), "%02d.%02d.", e->ho, e->nap);
        int w = canvas_string_width(c, s);
        canvas_draw_str_aligned(c, 127, y, AlignRight, AlignBottom, s);
        illeszt(c, 38, y, 86 - w, e->nev);
        kirajzolt++;
    }
    if(!kirajzolt) {
        canvas_draw_str(c, 0, 24, "Nincs kozelgo esemeny.");
        canvas_draw_str(c, 0, 38, "Uj sor az orarend.txt-ben:");
        canvas_draw_str(c, 0, 50, "E 2027-06-15 Nyari szunet");
    }
}

static void rajz(Canvas* c, void* ctx) {
    App* a = ctx;
    furi_check(furi_mutex_acquire(a->zar, FuriWaitForever) == FuriStatusOk);
    canvas_clear(c);
    if(!a->betoltve) {
        canvas_set_font(c, FontPrimary);
        canvas_draw_str(c, 0, 10, "Nincs orarend");
        canvas_set_font(c, FontSecondary);
        canvas_draw_str(c, 0, 24, "Masold az SD-kartyara:");
        canvas_draw_str(c, 0, 36, "apps_data/orarend/");
        canvas_draw_str(c, 0, 46, "orarend.txt");
        canvas_draw_str(c, 0, 60, "Keszito: orarend_gen.py");
    } else if(a->lap == LapMost) {
        most_rajz(c, a);
    } else if(a->lap == LapNap) {
        nap_rajz(c, a);
    } else {
        esemeny_rajz(c, a);
    }
    furi_mutex_release(a->zar);
}

static void bevitel(InputEvent* e, void* ctx) {
    App* a = ctx;
    furi_message_queue_put(a->sor, e, FuriWaitForever);
}

static void nap_igazit(App* a) {
    int perc = a->most.hour * 60 + a->most.minute;
    int db = MIN(a->nap[a->valasztott].db, a->csengo_db);
    a->gorget = 0;
    if(het_kezdet(a) + a->valasztott != ma(a)) return;
    for(int i = 0; i < db; i++) {
        if(perc < a->veg[i]) {
            a->gorget = CLAMP(i - 1, MAX(db - 5, 0), 0);
            break;
        }
    }
}

int32_t orarend_app(void* p) {
    UNUSED(p);
    App* a = malloc(sizeof(App));
    memset(a, 0, sizeof(App));
    a->sor = furi_message_queue_alloc(8, sizeof(InputEvent));
    a->zar = furi_mutex_alloc(FuriMutexTypeNormal);
    furi_hal_rtc_get_datetime(&a->most);
    betolt(a);
    int hn = het_napja(ma(a));
    a->valasztott = a->nap[hn].db ? hn : 0;

    a->vp = view_port_alloc();
    view_port_draw_callback_set(a->vp, rajz, a);
    view_port_input_callback_set(a->vp, bevitel, a);
    a->gui = furi_record_open(RECORD_GUI);
    gui_add_view_port(a->gui, a->vp, GuiLayerFullscreen);

    bool fut = true;
    while(fut) {
        InputEvent e;
        FuriStatus st = furi_message_queue_get(a->sor, &e, 250);
        furi_check(furi_mutex_acquire(a->zar, FuriWaitForever) == FuriStatusOk);
        furi_hal_rtc_get_datetime(&a->most);
        if(st == FuriStatusOk) {
            bool lep = e.type == InputTypePress || e.type == InputTypeRepeat;
            if(e.key == InputKeyBack && e.type == InputTypeShort) fut = false;
            if(e.key == InputKeyOk && e.type == InputTypeShort && a->betoltve) {
                a->lap = (a->lap + 1) % LapDb;
                if(a->lap == LapNap) nap_igazit(a);
                if(a->lap == LapEsemeny) a->gorget = 0;
            }
            if(lep && a->lap == LapNap) {
                int db = MIN(a->nap[a->valasztott].db, a->csengo_db);
                if(e.key == InputKeyLeft || e.key == InputKeyRight) {
                    for(int i = 0; i < 7; i++) {
                        a->valasztott = (a->valasztott + (e.key == InputKeyRight ? 1 : 6)) % 7;
                        if(a->nap[a->valasztott].db) break;
                    }
                    nap_igazit(a);
                }
                if(e.key == InputKeyUp && a->gorget > 0) a->gorget--;
                if(e.key == InputKeyDown && a->gorget + 5 < db) a->gorget++;
            }
            if(lep && a->lap == LapEsemeny) {
                if(e.key == InputKeyUp && a->gorget > 0) a->gorget--;
                if(e.key == InputKeyDown && a->gorget + 5 < a->esemeny_db) a->gorget++;
            }
        }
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
